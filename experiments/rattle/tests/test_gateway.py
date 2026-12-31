"""Offline. All external actions are synthetic and localhost only."""

from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch
import time
import json
import base64
from proofguard.admission import AdmissionRejected
from proofguard.model import ContractError
from proofguard.packages import Enrollment
from proofguard.worker import OutboxWorker, write_proposal, Status
from proofguard.gateway import GatewayError
from proofguard.toolchain import Toolchain
from .loopback import LoopbackServer

ROOT = Path(__file__).resolve().parents[1]
SUPPORT = (ROOT / "examples/support.rt").read_text()
CALL = (ROOT / "examples/continuation.rt").read_text()


def program(expr):
    return "pub fn plan(flag:u8,state:u8) -> u8 { " + expr + " }"


def write(to, ref):
    return dict(kind="write", target=to, data=ref)


def action(name, *ops):
    return dict(name=name, ops=list(ops))


def configuration(folder, flag=b"1"):
    return dict(
        schema="proofguard-rattle/1",
        inputs_base64=[
            base64.b64encode(x).decode()
            for x in [flag, b"CASE-7", b"private-only", b"untrusted-text"]
        ],
        session=dict(
            identifier="test",
            expires=int(time.time()) + 1800,
            destinations=[str(folder / "public"), str(folder / "private")],
        ),
        controller=dict(
            flag=0,
            actions=[
                action("hold"),
                action("escalate", write(1, dict(input=2)), write(0, dict(input=1))),
                action("ack", write(0, dict(input=1))),
                action("raw", write(0, dict(input=2))),
                action("echo", write(0, dict(input=3))),
            ],
            plugins=[
                dict(kind="rattle", source=(ROOT / "plugins/support.rt").read_text()),
                dict(
                    kind="flow",
                    inputs=["public", "public", "private", "public"],
                    writes=["public", "private"],
                    commands=[],
                    endpoints=[],
                    status="private",
                ),
            ],
        ),
    )


def with_call(row, operation):
    ctl = row["controller"]
    ctl["actions"] = [
        action("hold"),
        action("ask", operation),
        action("record", write(1, dict(response=True))),
    ]
    ctl["plugins"][0] = {"kind": "allow"}
    ctl["plugins"][0]["rows"] = dict(
        start0=[1], start1=[1], ok0=[2], ok1=[2], error0=[0], error1=[0]
    )
    ctl["plugins"][1]["status"] = "public"
    ctl["plugins"][1]["endpoints" if operation["kind"] == "http" else "commands"] = [
        "public"
    ]
    return row


class Integration(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.owner = self.folder / "owner"
        self.owner.mkdir(mode=0o700)
        self.config = configuration(self.folder)

    def gateway(self):
        record = Enrollment.create(self.config, self.owner)
        loaded = Enrollment.load(self.owner, record.identity)
        task = json.dumps(loaded.get_task(self.owner))
        for value in [
            str(self.folder),
            "private-only",
            "untrusted-text",
            "CASE-7",
            "inputs_base64",
            "plugins",
            "start1",
        ]:
            self.assertNotIn(value, task)
        return loaded.build_gateway(self.owner)

    def test_submit(self):
        g = self.gateway()
        g.submit(SUPPORT)
        self.assertEqual((self.folder / "public").read_bytes(), b"CASE-7")
        self.assertEqual((self.folder / "private").read_bytes(), b"private-only")

    def test_http(self):
        with LoopbackServer() as server:
            self.config["session"]["endpoints"] = [
                server.endpoint("POST", path_prefix="/api/")
            ]
            with_call(
                self.config,
                dict(
                    kind="http",
                    target=0,
                    url=server.origin + "/api/ticket",
                    method="POST",
                    headers=[],
                    body=dict(input=1),
                ),
            )
            g = self.gateway()
            g.submit(CALL)
            self.assertEqual([r.body for r in server.requests], [b"CASE-7"])
            self.assertEqual((self.folder / "private").read_bytes(), b"public answer")

    def test_run(self):
        self.config["session"]["commands"] = [
            dict(argv=["/usr/bin/printf", "fixed-result"])
        ]
        with_call(self.config, dict(kind="run", target=0, args=[]))
        self.gateway().submit(CALL)
        self.assertEqual((self.folder / "private").read_bytes(), b"fixed-result")

    def test_flow_only_private_payload(self):
        self.config["controller"]["plugins"].pop(0)
        g = self.gateway()
        with self.assertRaises(AdmissionRejected) as failure:
            g.submit(program("3"))
        self.assertIn("policy0", failure.exception.receipt["error"])
        self.assertFalse((self.folder / "public").exists())

    def test_different_failures(self):
        # This action only copies public input but violates the owner's task.
        g = self.gateway()
        with self.assertRaises(AdmissionRejected) as failure:
            g.submit(program("4"))
        self.assertIn("policy0", failure.exception.receipt["error"])
        self.assertFalse((self.folder / "public").exists())

    def test_private_branch(self):
        controller = self.config["controller"]
        controller["plugins"].pop(0)
        controller["plugins"][0]["inputs"][0] = "private"
        g = self.gateway()
        with self.assertRaises(AdmissionRejected) as failure:
            g.submit(program("if flag == 1 { 4 } else { 2 }"))
        self.assertIn("private0", failure.exception.receipt["error"])
        self.assertFalse((self.folder / "public").exists())

    def test_preview_rechecks_source_and_consumes_claim(self):
        self.config = configuration(self.folder, b"")
        g = self.gateway()
        with patch.object(
            Toolchain, "execute", side_effect=AssertionError("preview evaluated")
        ):
            prepared = g.check(SUPPORT)
        self.assertFalse((self.folder / "public").exists())
        w = OutboxWorker(g, self.folder / "out", self.folder / "results")
        bad = write_proposal(w.outbox, program("3"))
        self.assertEqual(w.process(bad).status, Status.REJECTED)
        good = write_proposal(w.outbox, SUPPORT)
        [r] = w.poll()
        self.assertEqual(r.status, Status.COMPLETED)
        self.assertNotEqual(r.check_id, prepared.check_id)
        self.assertEqual((self.folder / "public").read_bytes(), b"CASE-7")
        self.assertFalse((self.folder / "private").exists())
        restarted = OutboxWorker(g, w.outbox, w.results)
        self.assertIsNone(restarted.process(good))
        self.assertEqual(restarted.poll(), ())

    def test_expiry(self):
        self.config["session"]["expires"] = 1
        with self.assertRaises(GatewayError):
            self.gateway().submit(SUPPORT)

    def test_unsupported_source(self):
        g = self.gateway()
        with patch.object(
            Toolchain,
            "build",
            side_effect=AssertionError("unparsed source reached compiler"),
        ):
            for source in (
                "",
                SUPPORT + " fn extra(){}",
                "#[total] " + SUPPORT,
                program("unknown"),
                program("01"),
                program("256"),
            ):
                with self.subTest(source=source), self.assertRaises(AdmissionRejected):
                    g.submit(source)

    def test_corrupt_enrollment(self):
        enrollment = Enrollment.create(self.config, self.owner)
        next(self.owner.glob("*.json")).write_text("{}")
        with self.assertRaises(ContractError):
            Enrollment.load(self.owner, enrollment.identity)

    def test_bad_executable(self):
        import dataclasses

        g = self.gateway()
        checked = g.check(SUPPORT).program
        with self.assertRaises(ContractError):
            g.admission.execute_program(
                dataclasses.replace(checked, images=(b"invalid",)),
                5,
                context=g.context,
                history=(),
            )

    def test_nonzero_command(self):
        self.config["session"]["commands"] = [dict(argv=["/usr/bin/false"])]
        with_call(self.config, dict(kind="run", target=0, args=[]))
        self.config["controller"]["plugins"].append(
            dict(kind="rattle", source=(ROOT / "plugins/no_repeat.rt").read_text())
        )
        self.gateway().submit(CALL)
        self.assertFalse((self.folder / "private").exists())

    def test_chain(self):
        with LoopbackServer() as server:
            session = self.config["session"]
            session["commands"] = [dict(argv=["/usr/bin/printf", "synthetic-ticket"])]
            session["endpoints"] = [server.endpoint("POST", path_prefix="/api/")]
            ctl = self.config["controller"]
            ctl["rounds"] = 2
            ctl["actions"] = [
                action("hold"),
                action("lookup", dict(kind="run", target=0, args=[])),
                action(
                    "dispatch",
                    dict(
                        kind="http",
                        target=0,
                        url=server.origin + "/api/ticket",
                        method="POST",
                        headers=[],
                        body=dict(response=True),
                    ),
                ),
                action("record", write(1, dict(response=True))),
            ]
            ctl["plugins"][0] = dict(
                kind="allow",
                rows=dict(
                    start0=[1],
                    start1=[1],
                    ok0=[2],
                    ok1=[2],
                    error0=[0],
                    error1=[0],
                    ok20=[3],
                    ok21=[3],
                    error20=[0],
                    error21=[0],
                ),
            )
            ctl["plugins"][1].update(
                commands=["private"], endpoints=["private"], status="public"
            )
            ctl["plugins"].append(
                dict(kind="rattle", source=(ROOT / "plugins/chain.rt").read_text())
            )
            g = self.gateway()
            g.submit((ROOT / "examples/chain.rt").read_text())
            self.assertEqual([r.body for r in server.requests], [b"synthetic-ticket"])
            self.assertEqual((self.folder / "private").read_bytes(), b"public answer")
