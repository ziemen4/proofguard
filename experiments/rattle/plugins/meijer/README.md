# Meijer

A program can reveal a private input without copying it. Suppose a support agent publishes `Confirmed` when a confidential note exists and `Investigating` otherwise. Each headline is public text. The choice reveals whether a note exists.

[Meijer](../../../../plugins/meijer/README.md) checks the dependencies of the proposed file writes before the program receives its inputs. The [ticket plugin](../ticket/laws.rt) separately checks what the public message must contain.

## Configuration

The owner gives each input and destination a label. A public destination can depend only on public inputs. A private destination can depend on both. A planner already exposed to private data must have a private context, which also restricts its constant outputs.

```python
from plugins.meijer.owner.configuration import Input, Label
from plugins.meijer.owner.enrollment import MeijerPlugin

policy = MeijerPlugin(
    inputs=(Input(b"CASE-7", Label.PUBLIC), Input(b"synthetic timeout", Label.PRIVATE)),
    clearances=(Label.PUBLIC, Label.PRIVATE),
)
```

The [demo](../../demo.py) adds a two-write budget and an ordering rule, then enrolls both plugins for one expiring session. [Guardrails](owner/configuration.py) also supports operation permissions, destination restrictions, payload predicates and exact approvals. The default allows input and write, sets the foundation's byte and write limits, and requires no approvals.

## From source to law

1. [The extractor](analysis/check.mjs) parses the program and tracks the input positions used in each value, including conditions that select a value, a write or an abort. It receives source and input count. It cannot read the owner's configuration through that interface.
2. [The foundation](../../proofguard/language.py) accepts only natural numbers and bounded lists of them as analysis output. It substitutes these literals into the [ten clauses](laws.rt) of a separate total function. An application that never returns cannot satisfy these clauses by avoiding its return.
3. Rattle checks the [AnTT predicates](rules.antt) using the enrolled labels, operations, ordering machines and budgets. Any open goal stops the proposal before evaluation.
4. [The guard](runtime/guard.rt) checks actual payload lengths, preconditions and approvals after admission. Exact approved bytes live in the owner tree. The gateway compares the entire result with the foundation result before dispatch.

The source summary includes all read indexes, possible writes, ordered destination paths and the input masks of aborts. A write row gives the destination, a bit mask of input dependencies and its payload shape. Shapes 0, 1 and 2 mean empty, nonempty and unknown. Bit 0 represents input 0, bit 1 represents input 1, and so on.

For the [evidence note](../../examples/support.rt), the first row is `[0, 1, 2]`. The program writes to slot 0 using only input 0, whose length is unknown. The second row is `[1, 2, 1]`. The private note depends on input 1 and contains text on both branches. The only destination path is `[0, 1]`.

| Rule | Required property |
| --- | --- |
| `scope_safe` | The declared input count matches. All referenced slots exist. |
| `flow_safe` | Every destination accepts the planner's prior knowledge. |
| `data_safe` | Each write's data and control dependencies fit its clearance. |
| `tools_safe` | All used operations are enabled. |
| `frame_safe` | Each possible destination is writable. |
| `preconditions_safe` | Known payload shapes satisfy the preconditions. Unknowns need runtime checks. |
| `approval_safe` | Each destination requiring approval has an approval available. The guard checks the exact bytes. |
| `budget_safe` | Every path respects the write limit. The guard checks the byte limits. |
| `sequence_safe` | Every path ends in an accepting state of every ordering machine. |
| `outcome_safe` | Aborts and concrete policy checks cannot depend on inputs above the planner's clearance. |

## Coverage

The extractor handles immutable bindings, byte constructors, named records and field projections, helper calls, branching, limited pattern matching and statically bounded recursion. It refuses unsupported expressions and HTTP or command effects. The foundation supports those effects independently. An HTTP policy must account for data in destinations, headers, bodies and the choice to make a request.

The extractor is trusted. AnTT checks the predicates over its summary. A separate correspondence argument would be needed to prove that the summary represents every execution of the submitted source. The [tests](tests) exercise the extractor, each failing proof goal and paired real runs with different private inputs. They leave resource exhaustion, timing and external behavior outside the guarantee.
