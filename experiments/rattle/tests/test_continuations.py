"""Exercise PGRun and PGHttp in one native Rattle program over synthetic inputs."""

import base64
from pathlib import Path
import tempfile
import time
from unittest import TestCase
from proofguard.plugin import Plugin
from proofguard.gateway import ExecutionStopped
from .loopback import LoopbackServer

ROOT = Path(__file__).resolve().parents[1]
CHAIN = (ROOT / "examples/chain.rt").read_text()


class Continuations(TestCase):
    def exercise(self, status):
        with (
            tempfile.TemporaryDirectory() as folder,
            LoopbackServer(
                {"/api/ticket": lambda server: server.reply(status, b"synthetic reply")}
            ) as server,
        ):
            root = Path(folder)
            owner = root / "authority"
            owner.mkdir()
            output = root / "result"
            values = [b"synthetic", (server.origin + "/api/ticket").encode()]
            session = dict(
                identifier="chain",
                expires=int(time.time()) + 900,
                destinations=[str(output)],
                endpoints=[server.endpoint("POST", path_prefix="/api/")],
                commands=[
                    dict(
                        argv=["/usr/bin/printf", "%s", {"slot": 0}],
                        slots=[{"chars": "abcdefghijklmnopqrstuvwxyz", "max_bytes": 30}],
                    )
                ],
            )
            selected = Plugin.load(ROOT / "plugins/lookup").enroll(
                owner, inputs_base64=[base64.b64encode(x).decode() for x in values], session=session
            )
            gateway = selected.build_gateway(owner)
            if status == 200:
                gateway.submit(CHAIN)
                self.assertEqual(output.read_bytes(), b"Received synthetic reply")
            else:
                with self.assertRaises(ExecutionStopped):
                    gateway.submit(CHAIN)
                self.assertFalse(output.exists())
            self.assertEqual([request.body for request in server.requests], [b"Ticket synthetic"])

    def test_command_then_post_then_write(self):
        self.exercise(200)

    def test_http_failure_does_not_repeat_either_prior_call(self):
        self.exercise(503)
