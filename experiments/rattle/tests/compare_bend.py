"""Opt-in comparison using both real gateways with one synthetic enrollment each.

Start a fresh interpreter per backend. The two trees deliberately expose the
same Python module names and must never share an import cache.
"""

import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
PORT = HERE.parent
ORIGINAL = PORT.parents[1]
CASES = ("rejected", "wrong_id", "support", "alternative")


def execute(backend):
    bend = backend == "bend"
    tree = ORIGINAL if bend else PORT
    sys.path[:0] = [str(tree), str(ORIGINAL / "bend-spec")] if bend else [str(PORT)]

    from plugins.meijer.owner import enrollment
    from proofguard import admission

    for module in (admission, enrollment):
        expected = tree / Path(*module.__name__.split(".")).with_suffix(".py")
        if Path(module.__file__).resolve() != expected:
            raise RuntimeError(f"unexpected {backend} import for {module.__name__}")

    # Load just the shared enrollment recipe. Adding the port to Bend's module
    # path would shadow its plugins namespace.
    setup = runpy.run_path(str(PORT / "demo.py"))["setup"]
    examples = HERE / "bend" if bend else PORT / "examples"
    ticket = examples / "ticket" if bend else PORT / "plugins/ticket"
    results = {}
    with TemporaryDirectory() as temp:
        root = Path(temp)
        owner, record = setup(root, ticket_path=ticket)
        gateway = record.build_gateway(owner)
        for case in CASES:
            source = (examples / (case + (".bend" if bend else ".rt"))).read_text()
            print(f"{backend} · {case}", file=sys.stderr, flush=True)
            rejection = None
            try:
                gateway.submit(source)
            except admission.AdmissionRejected as error:
                receipt = error.receipt
                diagnostics = receipt["source_check"]["diagnostics"]
                if bend:
                    failed = json.loads(diagnostics)["definition"]
                else:
                    match = re.search(r"clause-([a-z_]+)\b", diagnostics)
                    if not match:
                        raise
                    failed = match[1]
                rejection = [receipt["completed_checks"], failed]
            files = []
            for dest in gateway.session.destinations:
                if not dest.exists():
                    files.append(None)
                    continue
                files.append(dest.read_bytes().decode("utf-8"))
                # The next success must produce both files itself.
                dest.rename(root / f"{case}-{dest.name}")
            results[case] = [rejection, *files]
    return results


def compare():
    # Compare each backend to an independent expectation. Two regressions
    # could otherwise agree. A rejection gives the number of prior successful
    # checks and the failing rule. The next fields are the file bytes as UTF-8.
    expected = {
        "rejected": [[1, "data_safe"], None, None],
        "wrong_id": [[2, "ticket_id"], None, None],
        "support": [None, "CASE-7", "Evidence: synthetic timeout"],
        "alternative": [None, "CASE-7", "Incident CASE-7 reported synthetic timeout"],
    }
    for backend in ("bend", "rattle"):
        run = subprocess.run(
            [sys.executable, "-IB", __file__, backend], check=True, stdout=subprocess.PIPE
        )
        actual = json.loads(run.stdout)
        for case in CASES:
            if actual[case] != expected[case]:
                raise RuntimeError(f"{backend} · {case} · {actual[case]!r} != {expected[case]!r}")
    print("All four cases matched on both gateways, including rejection stage and file bytes.")


if __name__ == "__main__":
    if len(sys.argv) == 1:
        compare()
    elif sys.argv[1:] in (["bend"], ["rattle"]):
        print(json.dumps(execute(sys.argv[1])))
    else:
        raise SystemExit("Run python3 -B tests/compare_bend.py")
