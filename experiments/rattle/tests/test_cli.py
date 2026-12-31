"""Owner configuration, immutable task, and CLI preview against real Rattle."""

from pathlib import Path
import json
import subprocess
import sys
import tempfile
import time
import unittest
from demo import ROOT
from proofguard.model import ContractError, Source
from proofguard.packages import Enrollment
from proofguard.plugin import Plugin


class Owner(unittest.TestCase):
    def test_cli_preview(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            owner = root / "authority"
            config = root / "owner.json"
            config.write_text(
                json.dumps(
                    dict(
                        schema=1,
                        plugins=[dict(path=str(ROOT / "plugins/report"))],
                        inputs_base64=["YWJj"],
                        session=dict(
                            identifier="preview",
                            destinations=[str(root / "one")],
                            expires=int(time.time()) + 300,
                        ),
                    )
                )
            )

            def cli(name, *extra):
                return json.loads(
                    subprocess.check_output(
                        [
                            sys.executable,
                            "-I",
                            "-B",
                            str(ROOT / "proofguard/cli.py"),
                            name,
                            "--authority",
                            str(owner),
                            *extra,
                        ]
                    )
                )

            result = cli("enroll", "--config", str(config))
            config.write_text("{}")
            args = ("--enrollment", result["enrollment_id"])
            task = cli("task", *args)
            for protected in ["owner_report", "YWJj", str(owner), "inputs_base64"]:
                self.assertNotIn(protected, json.dumps(task))
            self.assertEqual(task["entrypoint"], "main")
            self.assertEqual(
                [item["path"] for item in task["interface"]],
                ["proofguard/effects.rt", "proofguard/program.rt"],
            )
            self.assertEqual(
                cli("preview", *args, "--source", str(ROOT / "proofguard/stdlib/program.rt"))[
                    "status"
                ],
                "checked",
            )
            self.assertFalse((root / "one").exists())

    def test_no_controller_or_implicit_check(self):
        with tempfile.TemporaryDirectory() as tmp:
            for config in [
                dict(schema="proofguard-rattle/1", controller={}),
                dict(schema=1, plugins=[], inputs_base64=[], session={}),
            ]:
                with self.assertRaises(ContractError):
                    Enrollment.create(config, Path(tmp))
            with self.assertRaises(ContractError):
                Plugin.load(
                    ROOT / "plugins/report", bindings=(Source("owner/unlisted.rt", "extra"),)
                )
            with self.assertRaises(ContractError):
                Plugin.load(ROOT / "plugins/meijer")
