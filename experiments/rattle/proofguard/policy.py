"""Translate independent owner plugins into named Rattle postconditions.
No Python callback receives a program or its private runtime inputs.
"""

from dataclasses import dataclass
from .actions import Action, index, sequence
from .language import slots, Parser, Expression
from .http import MAX_CALLS
from .model import ContractError, fields
from .encoding import commitment, encode


def labels(xs, count):
    if (
        not isinstance(xs, list)
        or len(xs) != count
        or any(x not in ("public", "private") for x in xs)
    ):
        raise ContractError("each source and sink needs a classification")
    return tuple(x == "private" for x in xs)


def ensure(name, body):
    return f"    ensures {name} {{ {body} }}"


def allowed(slot, ids):
    ids = sorted(set(ids))
    if not ids:
        raise ContractError("empty policy domain")
    # Build a proposition, leaving the proof to AnTT.
    if ids == list(range(ids[-1] + 1)) and len(ids) > 1:
        return f"result.{slot} ≤ {ids[-1]}"
    return " ⊎ ".join(f"(result.{slot} ≡ {n})" for n in ids)


@dataclass(frozen=True)
class Contract:
    identity: str
    actions: tuple[Action, ...]
    flag: int | None
    clauses: tuple[str, ...]
    phases: int
    rules: tuple[Expression, ...]

    @classmethod
    def parse(cls, row, session, n):
        fields(
            row,
            {"flag", "actions", "plugins"}
            | ({"rounds"} if type(row) is dict and "rounds" in row else set()),
            "controller",
        )
        flag = None if row["flag"] is None else index(row["flag"], n)
        actions = tuple(
            Action.parse(a, session, n) for a in sequence(row["actions"], 8)
        )
        if not actions or len(set(a.name for a in actions)) != len(actions):
            raise ContractError("action names")
        has_calls = any(a.yields for a in actions)
        rounds = index(row.get("rounds", int(has_calls)), MAX_CALLS + 1)
        if bool(rounds) != has_calls:
            raise ContractError("round count does not match call menu")
        phases = 2 * rounds + 1
        observed = slots(phases)
        clauses = []
        rules = []
        for i, s in enumerate(observed):
            phase = i // 2
            success = phase % 2 == 1
            # No output bytes exist before a call or after a failed call.
            # The terminal round cannot yield another request.
            may_call = has_calls and (phase == 0 or (success and phase < phases - 2))
            legal = [
                j
                for j, a in enumerate(actions)
                if (success or not a.needs_response) and (may_call or not a.yields)
            ]
            clauses.append(ensure("frame" + str(i), allowed(s, legal)))
        plugins = sequence(row["plugins"], 16)
        if not plugins:
            raise ContractError("at least one owner rule is mandatory")
        for i, p in enumerate(plugins):
            if not isinstance(p, dict):
                raise ContractError("plugin object required")
            prefix = "policy" + str(i)
            if p.get("kind") == "allow":
                fields(p, {"kind", "rows"}, "allow plugin")
                active = observed[: phases * 2]
                rows = fields(p["rows"], set(active), "explicit permission matrix")
                for s in active:
                    choices = [index(a, len(actions)) for a in sequence(rows[s], 8)]
                    clauses.append(ensure(prefix + s, allowed(s, choices)))
            elif p.get("kind") == "rattle":
                fields(p, {"kind", "source"}, "Rattle policy")
                clauses.append(ensure(prefix, f"result.owner{len(rules)} ≡ 1"))
                rules.append(
                    Parser(p["source"], owner=True, observations=observed).parse()
                )
            elif p.get("kind") == "flow":
                clauses.extend(flow(p, prefix, actions, flag, session, n, phases))
            else:
                raise ContractError("unsupported plugin")
        return cls(
            commitment("controller-v1", encode(row)),
            actions,
            flag,
            tuple(clauses),
            phases,
            tuple(rules),
        )


def flow(p, prefix, actions, flag, session, n, phases):
    """Conservative direct flows plus equality of decisions across hidden bits.
    A service response is private. Declassifying its status needs an explicit label.
    """
    fields(
        p,
        {"kind", "inputs", "writes", "commands", "endpoints", "status"},
        "flow plugin",
    )
    inputs = labels(p["inputs"], n)
    sinks = {
        "write": labels(p["writes"], len(session.destinations)),
        "run": labels(p["commands"], len(session.commands)),
        "http": labels(p["endpoints"], len(session.endpoints)),
    }
    secret_status = labels([p["status"]], 1)[0]

    def secret(v):
        return inputs[v.input] if v.input is not None else v.literal is None

    legal = [
        i
        for i, a in enumerate(actions)
        if all(
            sinks[op.kind][op.target] or not any(map(secret, op.values)) for op in a.ops
        )
    ]
    observed = slots(phases)
    for s in observed[: phases * 2]:
        yield ensure(prefix + s, allowed(s, legal))
    if flag is not None and inputs[flag]:
        for i in range(phases):
            yield ensure(
                prefix + "private" + str(i),
                f"result.{observed[i * 2]} ≡ result.{observed[i * 2 + 1]}",
            )
    if phases >= 3 and secret_status:
        for i in range(2, phases * 2, 4):
            for bit in (0, 1):
                yield ensure(
                    prefix + "status" + str(i + bit),
                    f"result.{observed[i + bit]} ≡ result.{observed[i + 2 + bit]}",
                )
