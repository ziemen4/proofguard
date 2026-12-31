from tempfile import TemporaryDirectory
from pathlib import Path
from unittest import TestCase
from integrations.pi.owner import PiSession
from .test_gateway import configuration, program, SUPPORT, Enrollment


class OfflineSession(TestCase):
    def test_repair(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            owner = root / "private-state"
            owner.mkdir(mode=0o700)
            enrolled = Enrollment.create(configuration(root), owner)
            turns = [
                dict(toolCalls=[dict(name="write_program", arguments={"program": x})])
                for x in (program("3"), SUPPORT)
            ]
            runner = PiSession(
                owner,
                enrolled.identity,
                root / "agent",
                "Use the support workflow.",
                scenario=dict(schema=1, turns=turns + [dict(text="Done")]),
                deadline=120,
            )
            report = runner.run()
            self.assertTrue(
                report["sdk_completed"], (report["error"], report["guest_exit_code"])
            )
            self.assertFalse(
                report["remote_inference"] or report["reconciliation_required"]
            )
            self.assertCountEqual(
                [o["status"] for o in report["gateway_outcomes"]],
                ["rejected", "completed"],
            )
            self.assertEqual((root / "public").read_bytes(), b"CASE-7")
            for view in [
                root / "agent" / "trace.jsonl",
                root / "agent" / "task" / "task.json",
            ]:
                for value in [
                    b"private-only",
                    b"CASE-7",
                    b"untrusted-text",
                    b"policy0start",
                ]:
                    self.assertNotIn(value, view.read_bytes())
