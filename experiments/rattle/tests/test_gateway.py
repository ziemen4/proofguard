"""Synthetic, owner-side qualification against the real compiler and Linux worker."""

import base64
from dataclasses import replace
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import time
from unittest import TestCase
from unittest.mock import patch

from demo import ROOT, exercise, setup
from proofguard.admission import AdmissionRejected
from proofguard.gateway import GatewayError, ExecutionRefused
from proofguard.model import ContractError
from proofguard.packages import Enrollment
from proofguard.plugin import Plugin
from proofguard.toolchain import Toolchain
from proofguard.worker import OutboxWorker, write_proposal, Status
from plugins.meijer.owner.configuration import Approval, Guardrails, Input, Label
from plugins.meijer.owner.enrollment import MeijerPlugin

COPY = (ROOT / "proofguard/stdlib/program.rt").read_text()


class Integration(TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.owner = self.root / "owner"
        self.owner.mkdir()
        self.output = self.root / "output"
        self.session = dict(
            identifier="worker", expires=int(time.time()) + 1200, destinations=[str(self.output)]
        )
        self.data = b"synthetic\0\xff"

    def enroll(self):
        return Plugin.load(ROOT / "plugins/report").enroll(
            self.owner, inputs_base64=[base64.b64encode(self.data).decode()], session=self.session
        )

    def test_distinct_agent_programs_survive_the_same_pair_of_plugins(self):
        with TemporaryDirectory() as work:
            self.assertEqual(exercise(Path(work)), ["rejected", "completed", "completed"])

    def test_two_plugins_reject_different_programs_before_execution(self):
        owner, record = setup(self.root)
        gate = record.build_gateway(owner)
        with patch.object(Toolchain, "execute", side_effect=AssertionError("rejection ran")):
            for name, count, goal in [("rejected", 1, "data_safe"), ("wrong_id", 2, "ticket_id")]:
                with self.subTest(program=name):
                    source = (ROOT / f"examples/{name}.rt").read_text()
                    with self.assertRaises(AdmissionRejected) as error:
                        gate.submit(source)
                    evidence = error.exception.receipt
                    self.assertEqual(evidence["completed_checks"], count)
                    self.assertIn("clause-" + goal, evidence["source_check"]["diagnostics"])
                    self.assertIsNone(error.exception.feedback)
                    self.assertFalse((self.root / "public").exists())
                    self.assertFalse((self.root / "private").exists())

    def test_preview_then_recheck_and_one_consumed_claim(self):
        g = self.enroll().build_gateway(self.owner)
        with patch.object(Toolchain, "execute", side_effect=AssertionError("preview evaluated")):
            prepared = g.check(COPY)
        self.assertFalse(self.output.exists())
        parts = list(prepared.program.components)
        # Both the proof receipt and the executable are immutable across admission.
        for replacement in (
            replace(parts[0], image=b"other"),
            replace(parts[0], source=COPY + "\n"),
            replace(parts[0], receipt_bytes=b"{}"),
        ):
            substituted = replace(prepared.program, components=(replacement, *parts[1:]))
            with self.assertRaises(ContractError):
                g.admission.execute_program(substituted, context=g.context)
        w = OutboxWorker(g, self.root / "outbox", self.root / "results")
        proposal = write_proposal(w.outbox, COPY)
        with patch.object(Toolchain, "build", autospec=True, side_effect=Toolchain.build) as build:
            result = w.process(proposal)
        self.assertEqual(build.call_count, 2)
        self.assertEqual(result.status, Status.COMPLETED)
        self.assertNotEqual(result.check_id, prepared.check_id)
        self.assertEqual(self.output.read_bytes(), self.data)
        restarted = OutboxWorker(g, w.outbox, w.results)
        self.assertIsNone(restarted.process(proposal))
        self.assertEqual(restarted.poll(), ())

    def test_private_law_failure_no_execution(self):
        g = self.enroll().build_gateway(self.owner)
        w = OutboxWorker(g, self.root / "outbox", self.root / "results")
        with patch.object(Toolchain, "execute", side_effect=AssertionError("rejected program ran")):
            result = w.process(write_proposal(w.outbox, COPY.replace("pg_write(0", "pg_write(1")))
        self.assertEqual(result.status, Status.REJECTED)
        self.assertNotIn("owner_report", json.dumps(result.data()))
        self.assertFalse(self.output.exists())

    def test_expiry_before_proof(self):
        self.session["expires"] = 1
        with self.assertRaises(GatewayError):
            self.enroll().build_gateway(self.owner).submit(COPY)

    def test_rejected_submissions_do_not_reach_the_compiler(self):
        g = self.enroll().build_gateway(self.owner)
        with patch.object(
            Toolchain, "build", side_effect=AssertionError("unsupported source compiled")
        ):
            for source in (
                "",
                "pub fn plan(flag:u8,state:u8)->u8 { 1 }",
                COPY + "}",
                COPY + COPY,
                "#[unconfined]\n" + COPY,
                "mod helper;\n" + COPY,
                "use std::io;" + COPY,
            ):
                with self.subTest(source=source), self.assertRaises(AdmissionRejected):
                    g.submit(source)

    def test_corrupt_enrollment(self):
        enrollment = self.enroll()
        next(self.owner.glob("*.json")).write_text("{}")
        with self.assertRaises(ContractError):
            Enrollment.load(self.owner, enrollment.identity)

    def test_approval_is_exact_and_never_present_in_task_or_compilation(self):
        approvals = tuple(Approval(0, b"example-" + bytes([i])) for i in range(63)) + (
            Approval(0, self.data),
        )
        policy = replace(
            Guardrails.defaults(1), approval_required=frozenset({0}), approvals=approvals
        )
        selected = MeijerPlugin(
            (Input(self.data, Label.PUBLIC),), (Label.PUBLIC,), guardrails=policy
        ).enroll(self.owner, self.session)
        g = selected.build_gateway(self.owner)
        task = json.dumps(selected.get_task(self.owner))
        for private in (
            "example-",
            "data_safe",
            "owner_data",
            str(self.owner),
            base64.b64encode(self.data).decode(),
        ):
            self.assertNotIn(private, task)
        original = Toolchain.build

        def check_source(tools, source, timeout, *, spec):
            self.assertNotIn("example-", spec)
            self.assertNotIn(base64.b64encode(self.data).decode(), spec)
            self.assertNotIn("example-", source)
            self.assertNotIn(base64.b64encode(self.data).decode(), source)
            return original(tools, source, timeout, spec=spec)

        with patch.object(Toolchain, "build", check_source):
            g.submit(COPY)
        self.assertEqual(self.output.read_bytes(), self.data)
        with self.assertRaises(ExecutionRefused):
            g.submit('fn main(inputs: PGInputs) -> PGIO { pg_write(0, pg_text("unknown")) }')
        self.assertEqual(self.output.read_bytes(), self.data)

    def test_late_veto_preserves_first_destination(self):
        policy = replace(Guardrails.defaults(2), max_total_bytes=4)
        self.session["destinations"].append(str(self.root / "late"))
        g = (
            MeijerPlugin(
                (Input(b"abc", Label.PUBLIC),), (Label.PUBLIC, Label.PUBLIC), guardrails=policy
            )
            .enroll(self.owner, self.session)
            .build_gateway(self.owner)
        )
        with self.assertRaises(ExecutionRefused):
            g.submit("""fn main(inputs: PGInputs) -> PGIO {
                pg_write_before(0, pg_input(0, &inputs), pg_write(1, pg_text("def")))
            }""")
        self.assertFalse(self.output.exists())
        self.assertFalse((self.root / "late").exists())
