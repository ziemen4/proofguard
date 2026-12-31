"""Run the local, synthetic support workflow. All owner data lives in a temporary directory."""

from pathlib import Path
import argparse
import json
import tempfile
import time

from proofguard.packages import enroll_configuration
from proofguard.worker import OutboxWorker, write_proposal

ROOT = Path(__file__).resolve().parent


def setup(root):
    authority = root / "authority"
    authority.mkdir(mode=0o700)
    config = json.loads((ROOT / "examples/support.json").read_text())
    config["session"]["expires"] = int(time.time()) + 600
    config["session"]["destinations"] = [str(root / "public"), str(root / "private")]
    (root / "support.rt").write_bytes((ROOT / "plugins/support.rt").read_bytes())
    path = root / "config.json"
    path.write_text(json.dumps(config))
    return authority, enroll_configuration(path, authority)


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument(
        "--pi",
        action="store_true",
        help="use the isolated offline pi SDK author with scripted tool calls",
    )
    args = ap.parse_args()
    programs = [
        (ROOT / "examples" / file).read_text() for file in ("rejected.rt", "support.rt")
    ]
    with tempfile.TemporaryDirectory(prefix="proofguard-rattle-") as tmp:
        root = Path(tmp)
        owner, record = setup(root)
        print("Synthetic support task · two mandatory policies · offline", flush=True)
        if args.pi:
            from integrations.pi.owner import PiSession

            turns = [
                dict(toolCalls=[dict(name="write_program", arguments=dict(program=s))])
                for s in programs
            ]
            turns.append(dict(text="Submitted the correction."))
            result = PiSession(
                owner,
                record.identity,
                root / "session",
                "Follow the support workflow.",
                scenario=dict(schema=1, turns=turns),
                deadline=180,
            ).run()
            if not result["sdk_completed"] or result["reconciliation_required"]:
                raise SystemExit("Session failed or requires reconciliation.")
            statuses = sorted(r["status"] for r in result["gateway_outcomes"])
        else:
            worker = OutboxWorker(
                record.build_gateway(owner), root / "outbox", root / "results"
            )
            statuses = []
            for proposal in programs:
                start = time.monotonic()
                uid = write_proposal(worker.outbox, proposal)
                result = worker.process(uid)
                print(
                    result.status.value,
                    round(time.monotonic() - start, 2),
                    "seconds",
                    flush=True,
                )
                if worker.process(uid) is not None:
                    raise SystemExit("Duplicate execution")
                statuses.append(result.status.value)
                if len(statuses) == 1 and any(
                    (root / name).exists() for name in ("public", "private")
                ):
                    raise SystemExit("Refused proposal wrote a file.")
            if statuses != ["rejected", "completed"]:
                raise SystemExit("Unexpected outcome")
        if (
            sorted(statuses) != ["completed", "rejected"]
            or (root / "public").read_bytes() != b"CASE-7"
            or (root / "private").read_bytes() != b"private-only"
        ):
            raise SystemExit("Unexpected outcome")
        print(
            "PASS · refused disclosure, accepted correction, verified both destinations."
        )


if __name__ == "__main__":
    main()
