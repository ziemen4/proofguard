"""Local CLI preview and enrollment coverage using the synthetic support policy."""

from pathlib import Path
import json
import subprocess
import sys
import tempfile
import unittest
from demo import ROOT, setup
from proofguard.model import ContractError
from proofguard.packages import Enrollment
from proofguard.language import slots, Parser, render
from proofguard.policy import Contract
from proofguard.packages import parse_session
from tests.test_gateway import configuration, with_call, CALL


class Owner(unittest.TestCase):
    def test_cli_preview(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            owner, record = setup(root)
            (root / "support.rt").write_text("changed")
            args = ["--authority", str(owner), "--enrollment", record.identity]

            def cli(name, *extra):
                cmd = [
                    sys.executable,
                    "-I",
                    "-B",
                    str(ROOT / "proofguard/cli.py"),
                    name,
                    *args,
                    *extra,
                ]
                return json.loads(subprocess.check_output(cmd))

            task = cli("task")
            self.assertNotIn("permit(", json.dumps(task))
            self.assertEqual(
                cli("preview", "--source", str(ROOT / "examples/support.rt"))["status"],
                "checked",
            )
            self.assertFalse((root / "public").exists() or (root / "private").exists())

    def test_closed_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for plugins in (
                [],
                [dict(kind="other")],
                [dict(kind="rattle", source="pub fn plan() {}")],
            ):
                row = configuration(root)
                row["controller"]["plugins"] = plugins
                with self.assertRaises(ContractError):
                    Enrollment.create(row, root)

    def test_round_limit(self):
        with tempfile.TemporaryDirectory() as tmp:
            row = configuration(Path(tmp))
            row["session"]["commands"] = [dict(argv=["/usr/bin/true"])]
            with_call(row, dict(kind="run", target=0, args=[]))
            ctl = row["controller"]
            ctl["plugins"] = ctl["plugins"][1:]
            session = parse_session(row["session"])
            ctl["rounds"] = 9
            with self.assertRaises(ContractError):
                Contract.parse(ctl, session, 4)
            ctl["rounds"] = 8
            contract = Contract.parse(ctl, session, 4)
            self.assertEqual(contract.phases, 17)
            self.assertEqual(len(slots(17)), 34)
            self.assertIn(
                "32 + error80 + error81 * 8",
                render(Parser(CALL).parse(), contract.clauses, 16, contract.rules, 17),
            )
