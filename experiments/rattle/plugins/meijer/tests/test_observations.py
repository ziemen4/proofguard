"""Compare public outputs of real owner runs while the private bytes vary."""

from pathlib import Path
from tempfile import TemporaryDirectory
import time
from unittest import TestCase

from plugins.meijer.owner.configuration import Input, Label
from plugins.meijer.owner.enrollment import MeijerPlugin
from proofguard.worker import OutboxWorker, Status, write_proposal


PROGRAM = """struct Record {
    id: PGBytes,
    details: PGBytes,
}
fn publish(record: Record) -> PGIO {
    let ticket = pg_unflatten(pg_flatten(record.id));
    let note = if record.details.is_empty() { pg_text("No details") } else { record.details };
    pg_write_before(0, ticket, pg_write(1, note))
}
fn main(inputs: PGInputs) -> PGIO {
    publish(Record { id: pg_input(0, &inputs), details: pg_input(1, &inputs) })
}
"""


class Observations(TestCase):
    def observe(self, private):
        with TemporaryDirectory() as folder:
            root = Path(folder)
            owner = root / "authority"
            owner.mkdir()
            public, internal = root / "public", root / "internal"
            plugin = MeijerPlugin(
                (Input(b"CASE-7", Label.PUBLIC), Input(private, Label.PRIVATE)),
                (Label.PUBLIC, Label.PRIVATE),
            )
            selected = plugin.enroll(
                owner,
                dict(
                    identifier="reports",
                    expires=int(time.time()) + 600,
                    destinations=[str(public), str(internal)],
                ),
            )
            worker = OutboxWorker(selected.build_gateway(owner), root / "outbox", root / "results")
            receipt = worker.process(write_proposal(worker.outbox, PROGRAM))
            self.assertEqual(receipt.status, Status.COMPLETED)
            self.assertEqual(internal.read_bytes(), private or b"No details")
            # Proposal IDs and check references are unique per submission.
            return receipt.status, public.read_bytes()

    def test_changing_the_private_field_keeps_status_and_public_id(self):
        first = self.observe(b"")
        second = self.observe(b"synthetic\x00\xff")
        self.assertEqual(first, second)
        self.assertEqual(first[1], b"CASE-7")
