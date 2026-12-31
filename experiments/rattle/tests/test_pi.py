from pathlib import Path
from tempfile import TemporaryDirectory
from unittest import TestCase
from demo import exercise, outcomes_in_source_order, commitment


class OfflineSession(TestCase):
    def test_receipts_in_reverse_order(self):
        rejected = dict(status="rejected", source_id=commitment("source", b"x"))
        completed = dict(status="completed", source_id=commitment("source", b"y"))
        self.assertEqual(
            outcomes_in_source_order(["x", "y"], [completed, rejected]), ["rejected", "completed"]
        )
        for outcomes in [[completed], [completed, completed], [completed, completed, rejected]]:
            with self.assertRaises(RuntimeError):
                outcomes_in_source_order(["x", "y"], outcomes)

    def test_repair_and_private_inputs_outside_author_view(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            self.assertEqual(exercise(root, pi=True), ["rejected", "completed", "completed"])
            for view in (root / "agent/trace.jsonl", root / "agent/task/task.json"):
                for value in (
                    b"synthetic timeout",
                    b"CASE-7",
                    b"data_safe",
                    b"ticket_id",
                    b"owner/policy",
                ):
                    self.assertNotIn(value, view.read_bytes())
