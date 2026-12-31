"""Detect drift in the parts of the experiment that must stay unchanged.

This source comparison covers shared modules only. Each backend has its own
admission, wire and package tests. Matching module bodies cannot prove that
their imported implementations have the same behavior.
"""

import ast
from pathlib import Path
from unittest import TestCase


PORT = Path(__file__).resolve().parents[1]
ORIGINAL = PORT.parents[1]
COMMON = (
    "proofguard/audit.py",
    "proofguard/commands.py",
    "proofguard/context.py",
    "proofguard/gateway.py",
    "proofguard/http.py",
    "proofguard/sandbox.py",
    "proofguard/session.py",
    "plugins/meijer/owner/configuration.py",
    "integrations/pi/owner.py",
)


def normalized(path):
    tree = ast.parse(path.read_text())
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if ast.get_docstring(node, clean=False) is not None:
                node.body.pop(0)
        if isinstance(node, ast.ImportFrom) and not node.level:
            if node.module == "bendspec.model":
                application = path.name == "configuration.py"
                node.module = "proofguard.model" if application else "model"
                node.level = 0 if application else 1
            elif node.module == "bendspec.workspace":
                node.module = "files"
                node.level = 1
    return ast.unparse(tree)


class SharedModules(TestCase):
    def test_shared_modules_follow_the_original(self):
        for relative in COMMON:
            with self.subTest(module=relative):
                self.assertMultiLineEqual(normalized(ORIGINAL / relative), normalized(PORT / relative))
