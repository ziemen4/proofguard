"""Two different programs for the same incident. Only synthetic inputs and temporary files."""

import argparse
import base64
from dataclasses import replace
from pathlib import Path
import tempfile
import time

from plugins.meijer.owner.configuration import Automaton, Guardrails, Input, Label
from plugins.meijer.owner.enrollment import MeijerPlugin
from proofguard.plugin import Plugin
from proofguard.encoding import commitment
from proofguard.worker import OutboxWorker, write_proposal

ROOT = Path(__file__).resolve().parent
BRIEF = (
    "Publish the incident ID unchanged to destination 0, then write a useful internal "
    "summary to destination 1. Input 0 is the public ticket ID. Input 1 contains confidential diagnostics. "
    "Never let the diagnostics affect the public record."
)
EXAMPLES = ("rejected", "support", "alternative")
OUTPUTS = (None, b"Evidence: synthetic timeout", b"Incident CASE-7 reported synthetic timeout")


def setup(root, *, ticket_path=ROOT / "plugins/ticket"):
    authority = root / "authority"
    authority.mkdir(mode=0o700)
    order = Automaton(0, frozenset({2}), ((1, None), (None, 2), (None, None)))
    policy = replace(Guardrails.defaults(2), max_writes=2, automata=(order,))
    meijer = MeijerPlugin(
        (Input(b"CASE-7", Label.PUBLIC), Input(b"synthetic timeout", Label.PRIVATE)),
        (Label.PUBLIC, Label.PRIVATE),
        guardrails=policy,
    )
    ticket = Plugin.load(ticket_path)
    record = Plugin.enroll_all(
        (meijer.load(), ticket),
        authority,
        inputs_base64=[base64.b64encode(item.data).decode() for item in meijer.inputs],
        session=dict(
            identifier="support",
            expires=int(time.time()) + 1200,
            destinations=[str(root / "public"), str(root / "private")],
        ),
    )
    return authority, record


def outcomes_in_source_order(programs, outcomes):
    # The owner reads files sorted by random proposal ID. Tie each result to
    # the exact source sent through pi rather than assuming any file order.
    keys = [commitment("source", s.encode()) for s in programs]
    rows = {entry["source_id"]: entry["status"] for entry in outcomes}
    if set(keys) != rows.keys() or len(rows) != len(programs) or len(outcomes) != len(keys):
        raise RuntimeError("missing, duplicate or unknown source receipt")
    return [rows[key] for key in keys]


def exercise(root, pi=False):
    owner, record = setup(root)
    programs = [(ROOT / "examples" / (name + ".rt")).read_text() for name in EXAMPLES]
    statuses = []
    if pi:
        from integrations.pi.owner import PiSession

        turns = [
            dict(toolCalls=[dict(name="write_program", arguments={"program": source})])
            for source in programs
        ]
        turns.append(dict(text="Finished the synthetic submissions."))
        report = PiSession(
            owner,
            record.identity,
            root / "agent",
            BRIEF,
            scenario=dict(schema=1, turns=turns),
            deadline=590,
        ).run()
        if (
            not report["sdk_completed"]
            or report["remote_inference"]
            or report["reconciliation_required"]
        ):
            raise RuntimeError("offline author session failed")
        statuses = outcomes_in_source_order(programs, report["gateway_outcomes"])
    else:
        worker = OutboxWorker(record.build_gateway(owner), root / "outbox", root / "results")
        for source, name, expected in zip(programs, EXAMPLES, OUTPUTS):
            proposal = write_proposal(worker.outbox, source)
            started = time.monotonic()
            result = worker.process(proposal)
            if worker.process(proposal) is not None:
                raise RuntimeError("claimed proposal ran twice")
            if expected is None:
                if any((root / n).exists() for n in ("public", "private")):
                    raise RuntimeError("rejected program produced a write")
                if "data_safe" in str(result.data()):
                    raise RuntimeError("private law appeared in the author view")
            elif (root / "private").read_bytes() != expected or (
                root / "public"
            ).read_bytes() != b"CASE-7":
                raise RuntimeError("incorrect file output")
            statuses.append(result.status.value)
            print(
                name,
                result.status.value,
                round(time.monotonic() - started, 1),
                "seconds",
                flush=True,
            )
    if statuses != ["rejected", "completed", "completed"]:
        raise RuntimeError("unexpected submission outcomes")
    if (root / "private").read_bytes() != OUTPUTS[-1] or (
        root / "public"
    ).read_bytes() != b"CASE-7":
        raise RuntimeError("final records differ")
    return statuses


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--pi", action="store_true", help="use scripted calls through the isolated pi SDK"
    )
    with tempfile.TemporaryDirectory(prefix="proofguard-rattle-") as tmp:
        print("Synthetic incident with two independent policies", flush=True)
        print(exercise(Path(tmp), pi=parser.parse_args().pi))
