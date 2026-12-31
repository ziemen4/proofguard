"""Freeze static policy metadata separately from the exact approval bytes."""

from proofguard.language import literal
from .configuration import AllOf, AnyPayload, EqualInput, Guardrails, Label, NonEmpty


def render_labels(inputs: tuple[Label, ...], clearances: tuple[Label, ...], context: Label) -> str:
    mask = sum(1 << i for i, label in enumerate(inputs) if label is Label.PRIVATE)
    sinks = [int(label is Label.PRIVATE) for label in clearances]
    return (
        f"abbrev pub input-count : ℕ\ninput-count = {len(inputs)}\n"
        f"abbrev pub private-mask : ℕ\nprivate-mask = {mask}\n"
        f"abbrev pub sinks : List ℕ\nsinks = {literal(sinks)}\n"
        f"abbrev pub planner : ℕ\nplanner = {int(context is Label.PRIVATE)}\n"
    )


def predicates(condition):
    match condition:
        case AnyPayload():
            return []
        case NonEmpty():
            return ["nonempty"]
        case EqualInput(index):
            return [index]
        case AllOf(children):
            return [p for child in children for p in predicates(child)]


def render_policy(policy: Guardrails) -> str:
    # Only the existence of an approval is relevant during checking.
    # Exact approved bytes stay in the private runtime tree.
    operations = sorted({"input": 0, "write": 1}[op.value] for op in policy.operations)
    conditions = [
        [16 if p == "nonempty" else p for p in predicates(c)] for c in policy.preconditions
    ]
    available = sorted({a.sink for a in policy.approvals})
    machines = []
    for m in policy.automata:
        rows = [[8 if state is None else state for state in row] for row in m.transitions]
        machines.append(literal([[m.initial], sorted(m.accepting), *rows]))
    automata = "[ " + " , ".join(machines) + " ]" if machines else "[]"
    return (
        f"abbrev pub operations : List ℕ\noperations = {literal(operations)}\n"
        f"abbrev pub writable : List ℕ\nwritable = {literal(sorted(policy.writable_sinks))}\n"
        f"abbrev pub conditions : List (List ℕ)\nconditions = {literal(conditions)}\n"
        f"abbrev pub write-limit : ℕ\nwrite-limit = {policy.max_writes}\n"
        f"abbrev pub byte-limit : ℕ\nbyte-limit = {policy.max_write_bytes}\n"
        f"abbrev pub total-limit : ℕ\ntotal-limit = {policy.max_total_bytes}\n"
        f"abbrev pub required : List ℕ\nrequired = {literal(sorted(policy.approval_required))}\n"
        f"abbrev pub available : List ℕ\navailable = {literal(available)}\n"
        f"abbrev pub machines : List (List (List ℕ))\nmachines = {automata}\n"
    )


def render_conditions(policy: Guardrails) -> str:
    conditions = [predicates(c) for c in policy.preconditions]
    lines = [
        "fn check_payload(sink: u8, bytes: &PGBytes, inputs: &PGInputs, approved: &[(u8, PGBytes)]) -> bool {",
        "    match sink {",
    ]
    for index, checks in enumerate(conditions):
        conditions_rt = [f"bytes.len() <= {policy.max_write_bytes}"]
        if index not in policy.writable_sinks:
            conditions_rt.append("false")
        for check in checks:
            conditions_rt.append(
                "!bytes.is_empty()"
                if check == "nonempty"
                else f"*bytes == pg_input({check}, inputs)"
            )
        if index in policy.approval_required:
            conditions_rt.append("contains_approval(approved, sink, bytes)")
        lines.append(f"        {index} => " + " && ".join(conditions_rt) + ",")
    lines += [
        "        _ => false,",
        "    }",
        "}",
        "fn within_budget(writes: usize, total: usize) -> bool {",
        f"    writes <= {policy.max_writes} && total <= {policy.max_total_bytes}",
        "}",
    ]
    return "\n".join(lines) + "\n"
