"""Give each checked law a failing witness and require the named proof goal.

The source extractor has no policy. A rejection by parsing, by the checker
process, or by any unrelated compiler error is a test failure.
"""

from dataclasses import replace
from unittest import TestCase

from proofguard.language import Application, PluginCheck, render, specifications
from proofguard.model import Source
from proofguard.plugin import Plugin
from proofguard.toolchain import CheckError, Toolchain
from plugins.meijer.owner.configuration import Automaton, EqualInput, Label, NonEmpty
from plugins.meijer.owner.enrollment import LAWS, MeijerPlugin
from .test_analysis import CLASSIFICATIONS, COPY, DEFAULTS, ROOT, SECRET, SNAPSHOTS, policy, program


def prove(app, plugin, *, count=2):
    facts = PluginCheck(plugin.checker, count).facts(app, 5)
    source = render(app, plugin.contract, "dispatch", True, facts)
    return Toolchain().build(source, spec=specifications(plugin.contract))


class OwnerLaws(TestCase):
    @classmethod
    def setUpClass(cls):
        Toolchain().validate()

    def test_each_law_rejects_its_own_counterexample(self):
        order = Automaton(0, frozenset({2}), ((1, None), (None, 2), (None, None)))
        both = f"pg_write_before(0, pg_empty(), pg_write(1, {SECRET}))"
        either = f"if pg_input(0, &inputs).is_empty() {{ {both} }} else {{ {COPY} }}"
        witnesses = {
            "scope_safe": ("pg_write(2, pg_input(5, &inputs))", policy()),
            "flow_safe": (COPY, policy(context=Label.PRIVATE)),
            "data_safe": (f"pg_write(0, {SECRET})", policy()),
            "tools_safe": (COPY, policy(replace(DEFAULTS, operations=frozenset()))),
            "frame_safe": (COPY, policy(replace(DEFAULTS, writable_sinks=frozenset({1})))),
            "preconditions_safe": (
                "pg_write(0, pg_empty())",
                policy(replace(DEFAULTS, preconditions=(NonEmpty(), NonEmpty()))),
            ),
            "approval_safe": (COPY, policy(replace(DEFAULTS, approval_required=frozenset({0})))),
            "budget_safe": (either, policy(replace(DEFAULTS, max_writes=1))),
            "sequence_safe": (either, policy(replace(DEFAULTS, automata=(order,)))),
            "outcome_safe": (
                f"if {SECRET}.is_empty() {{ pg_abort() }} else {{ pg_done() }}",
                policy(),
            ),
        }
        self.assertEqual(tuple(witnesses), LAWS)
        for name, (body, package) in witnesses.items():
            with self.subTest(law=name), self.assertRaisesRegex(CheckError, "clause-" + name):
                prove(Application.parse(program(body)), package)

    def test_changed_arity_and_unknown_operation_fail_closed(self):
        app = Application.parse(program(COPY))
        with self.assertRaisesRegex(CheckError, "clause-scope_safe"):
            prove(app, policy(), count=1)
        labels, limits, guard = MeijerPlugin(SNAPSHOTS, CLASSIFICATIONS).bindings()
        unknown = Source(
            limits.path,
            limits.content.replace("operations = [ 0 , 1 ]", "operations = [ 0 , 1 , 2 ]"),
        )
        self.assertNotEqual(unknown, limits)
        changed = Plugin.load(ROOT / "plugins/meijer", bindings=(labels, unknown, guard))
        with self.assertRaisesRegex(CheckError, "clause-tools_safe"):
            prove(app, changed)

    def test_success_status_cannot_disclose_a_private_check(self):
        write = program(f"pg_write(1, {SECRET})")
        for restriction in [
            {"preconditions": (NonEmpty(), NonEmpty())},
            {"max_total_bytes": 20},
            {"max_write_bytes": 20},
            {"preconditions": (NonEmpty(), EqualInput(1))},
        ]:
            with (
                self.subTest(restriction=restriction),
                self.assertRaisesRegex(CheckError, "clause-outcome_safe"),
            ):
                prove(Application.parse(write), policy(replace(DEFAULTS, **restriction)))

    def test_known_nonempty_payload_and_public_abort_pass(self):
        code = f"""if pg_input(0, &inputs).is_empty() {{
            pg_abort()
        }} else {{
            pg_write(1, pg_byte(65, {SECRET}))
        }}"""
        limits = replace(DEFAULTS, preconditions=(NonEmpty(), NonEmpty()))
        self.assertTrue(
            prove(Application.parse(program(code)), policy(limits)).startswith(b"\x7fELF")
        )
