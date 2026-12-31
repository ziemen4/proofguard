"""Static cases for every source law. Native authorization is exercised in test_gateway."""

import unittest
from dataclasses import replace
from pathlib import Path

from plugins.meijer.owner.configuration import (
    Approval,
    Guardrails,
    Input,
    Label,
    Operation,
)
from plugins.meijer.owner.enrollment import LAWS, MeijerPlugin
from proofguard.language import (
    Application,
    PluginCheck,
    declarations,
    render,
    specifications,
    literal,
)
from proofguard.model import ContractError
from proofguard.plugin import Plugin

ROOT = Path(__file__).resolve().parents[3]
CLASSIFICATIONS = (Label.PUBLIC, Label.PRIVATE)
SNAPSHOTS = (Input(b"example", Label.PUBLIC), Input(b"synthetic diagnostics", Label.PRIVATE))
DEFAULTS = Guardrails.defaults(2)
COPY = "pg_write(0, pg_input(0, &inputs))"
SECRET = "pg_input(1, &inputs)"


def program(expression):
    return f"fn main(inputs: PGInputs) -> PGIO {{ {expression} }}"


def policy(limits=DEFAULTS, context=Label.PUBLIC):
    return MeijerPlugin(SNAPSHOTS, CLASSIFICATIONS, context, limits).load()


def summary(source, plugin=None):
    plugin = plugin or policy()
    app = Application.parse(source)
    checker = PluginCheck(plugin.checker, len(SNAPSHOTS))
    facts = checker.facts(app, 5)
    declarations(plugin.contract, facts)
    return facts


class MeijerAnalysis(unittest.TestCase):
    def test_no_private_material_and_all_laws_bound(self):
        package = policy()
        app = Application.parse(program(COPY))
        facts = summary(app.source, package)
        self.assertEqual(package.contract.project.proofs, LAWS)
        checked = render(app, package.contract, "dispatch", True, facts)
        self.assertNotIn("synthetic diagnostics", checked)
        self.assertIn("#[total]", checked)
        for name in LAWS:
            self.assertIn("ensures " + name, checked)
        for invalid in ({}, dict(facts, extra=1)):
            with self.assertRaises(ContractError):
                declarations(package.contract, invalid)
        with self.assertRaises(ContractError):
            declarations(
                replace(
                    package.contract, project=replace(package.contract.project, proofs=LAWS[:-1])
                ),
                facts,
            )

    def test_dependencies_number_the_source_inputs(self):
        for expr, writes in [
            (COPY, [[0, 1, 2]]),
            (f"pg_write(1, {SECRET})", [[1, 2, 2]]),
            ("pg_done()", []),
        ]:
            with self.subTest(expr=expr):
                self.assertEqual(summary(program(expr))["writes"], writes)

    def test_same_summary_for_different_planner_and_owner_rules(self):
        app = program(COPY)
        limits = replace(DEFAULTS, writable_sinks=frozenset({1}), operations=frozenset())
        restricted = policy(limits, Label.PRIVATE)
        facts = summary(app, restricted)
        self.assertEqual(facts, summary(app))
        self.assertEqual(set(facts), {"arity", "reads", "writes", "paths", "aborts"})
        self.assertNotEqual(specifications(restricted.contract), specifications(policy().contract))
        with self.assertRaises(ContractError):
            policy(replace(DEFAULTS, operations=frozenset({Operation.WRITE, "invalid"})))

    def test_summary_cannot_introduce_a_term(self):
        for forged in [False, "specs.override", "1 + 1", [0, -1], [[0, 2**32]], [[[1]]], None]:
            with self.subTest(forged=forged), self.assertRaises(ContractError):
                literal(forged)

    def test_direct_and_transformed_private_payload(self):
        for payload in [
            SECRET,
            f"{SECRET}.to_ascii_uppercase()",
            f'pg_append(pg_text("case"), {SECRET})',
            f"pg_byte(65, {SECRET})",
        ]:
            with self.subTest(payload=payload):
                facts = summary(program(f"pg_write(0, {payload})"))
                self.assertEqual(facts["writes"][0][1], 2)

    def test_implicit_flow_through_choice_and_helper(self):
        for source in [
            (ROOT / "examples/rejected.rt").read_text(),
            program(f"if {SECRET}.is_empty() {{ {COPY} }} else {{ pg_done() }}"),
            program(f'pg_write(0, match {SECRET}.len() {{ 0 => pg_empty(), _ => pg_text("x") }})'),
            program(
                f"let marker = {SECRET}.len() == 1; if marker {{ {COPY} }} else {{ pg_done() }}"
            ),
            'fn wrap(v: PGBytes) -> PGBytes { pg_append(pg_text("A"), v) }\n'
            + program(f"pg_write(0, wrap({SECRET}))"),
        ]:
            with self.subTest(source=source):
                self.assertEqual(summary(source)["writes"][0][1] & 2, 2)

    def test_outcomes_include_aborts_and_cancellation_of_a_previous_write(self):
        for i in [0, 1]:
            choose = f"if pg_input({i}, &inputs).is_empty() {{ pg_done() }} else {{ pg_abort() }}"
            for body in [choose, f'pg_write_before(0, pg_text("before"), {choose})']:
                self.assertEqual(summary(program(body))["aborts"], [1 << i])

    def test_scope_uses_real_indices(self):
        facts = summary(program("pg_write(2, pg_input(5, &inputs))"))
        self.assertEqual(facts["reads"], [5])
        self.assertEqual(facts["writes"], [[2, 32, 2]])

    def test_payload_shapes_distinguish_known_from_possible(self):
        for payload, shape in [
            ("pg_empty()", 0),
            ('pg_text("")', 0),
            (SECRET, 2),
            (f"pg_byte(65, {SECRET})", 1),
            (f'pg_append(pg_text("a"), {SECRET})', 1),
            (f'if {SECRET}.is_empty() {{ pg_text("x") }} else {{ pg_empty() }}', 2),
        ]:
            self.assertEqual(summary(program(f"pg_write(1, {payload})"))["writes"][0][2], shape)

    def test_approvals_are_private(self):
        token = b"synthetic approved content"
        allowed = policy(
            replace(DEFAULTS, approval_required=frozenset({0}), approvals=(Approval(0, token),))
        )
        self.assertEqual(summary(program(COPY), allowed), summary(program(COPY)))
        self.assertNotIn(token.decode(), str(allowed.contract.data()))

    def test_both_successors_preserve_writes_in_order(self):
        for example in ("support", "alternative"):
            facts = summary((ROOT / f"examples/{example}.rt").read_text())
            self.assertEqual(facts["paths"], [[0, 1]])
        both = f"pg_write_before(0, pg_empty(), pg_write(1, {SECRET}))"
        source = program(f"if pg_input(0, &inputs).is_empty() {{ {both} }} else {{ {COPY} }}")
        self.assertEqual(summary(source)["paths"], [[0, 1], [0]])

    def test_finite_recursion_and_budget(self):
        helper = """fn repeat(n: u8) -> PGIO {
            if n == 0 { pg_done() } else { pg_write_before(0, pg_empty(), repeat(n - 1)) }
        }"""
        for n in (16, 17):
            facts = summary(helper + program(f"repeat({n})"))
            self.assertEqual(facts["paths"], [[0] * n])

    def test_struct_fields_and_branch_labels_remain_distinct(self):
        helper = "struct Record { public_id: PGBytes, note: PGBytes } "
        item = f"Record {{ public_id: pg_input(0, &inputs), note: {SECRET} }}"
        for field, deps in [("public_id", 1), ("note", 2)]:
            expression = f"let r = {item}; pg_write(0, pg_unflatten(pg_flatten(r.{field})))"
            self.assertEqual(summary(helper + program(expression))["writes"], [[0, deps, 2]])
        choice = f"if {SECRET}.is_empty() {{ {item} }} else {{ {item} }}"
        expression = f"let r = {choice}; pg_write(0, r.public_id)"
        self.assertEqual(summary(helper + program(expression))["writes"], [[0, 3, 2]])
        for bad in ("Record { note: pg_empty() }", "Record { note: pg_empty(), note: pg_empty() }"):
            with self.assertRaises(ContractError):
                summary(helper + program(f"let r = {bad}; pg_write(0, r.note)"))

    def test_redefinition_of_the_interface_is_rejected_before_any_plugin(self):
        for prefix in ["type PGIO = u8;", "struct PGInputs {}", "fn pg_done() -> u8 { 2 }"]:
            with self.assertRaises(ContractError):
                Application.parse(prefix + program(COPY))

    def test_unsummarized_or_foreign_effects_are_refused(self):
        for source in [
            (ROOT / "examples/chain.rt").read_text(),
            (ROOT / "examples/continuation.rt").read_text(),
            program("loop {}"),
            program("unknown()"),
            program("pg_write(0, pg_input(1, &inputs)[0])"),
            "fn again() -> PGIO { again() }" + program("again()"),
            "fn pg_input(i: u8) -> PGBytes { pg_empty() }" + program(COPY),
        ]:
            with self.subTest(source=source), self.assertRaises(ContractError):
                summary(source)

    def test_binding_order_and_arity(self):
        selected = MeijerPlugin(SNAPSHOTS, CLASSIFICATIONS)
        with self.assertRaises(ContractError):
            Plugin.load(ROOT / "plugins/meijer", bindings=selected.bindings()[::-1])
        package = selected.load()
        facts = PluginCheck(package.checker, 1).facts(Application.parse(program(COPY)), 5)
        self.assertEqual(facts["arity"], 1)

    def test_reserved_markup_rejected(self):
        for source in (
            "fn main() {}",
            program("pg_done()") + "}",
            program("std::io::stdin()"),
            program('include_str!("file")'),
            program("unsafe { pg_done() }"),
            program("pg_done()") + program("pg_abort()"),
        ):
            with self.assertRaises(ContractError):
                Application.parse(source)
        ok = program('pg_write(0, pg_text("// braces { } café"))')
        self.assertEqual(summary(ok)["paths"], [[0]])
