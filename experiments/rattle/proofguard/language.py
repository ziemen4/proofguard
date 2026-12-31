"""Closed Rattle expression grammar. Only regenerated syntax reaches the compiler."""

import re
from dataclasses import dataclass
from pathlib import Path
from .model import ContractError

SLOTS = ("start0", "start1", "ok0", "ok1", "error0", "error1")
HEADER = "pub fn plan(flag:u8,state:u8) -> u8 {"


def slots(phases):
    """Two rows per phase. The initial phase is followed by pairs of success and failure phases."""
    return SLOTS + tuple(
        f"{outcome}{depth}{bit}"
        for depth in range(2, (phases + 1) // 2)
        for outcome in ("ok", "error")
        for bit in (0, 1)
    )


def policy_header(names):
    return "pub fn permit(" + ",".join(s + ":u8" for s in names) + ") -> u8 {"


TOKEN = re.compile(r"[ \t\r\n]+|[a-z][a-z0-9]*|[0-9]+|->|==|!=|<=|>=|[{}(),:<>+*-]")
TEMPLATE = Path(__file__).parent / "stdlib/controller.rt.in"


def tokens(source):
    if not isinstance(source, str) or not 1 <= len(source) <= 4096:
        raise ContractError("invalid controller length")
    i = 0
    while i < len(source):
        m = TOKEN.match(source, i)
        if not m:
            raise ContractError("unsupported controller token")
        i = m.end()
        if not m[0].isspace():
            yield m[0]


@dataclass(frozen=True)
class Expression:
    parts: tuple[str, ...]

    def render(self, slot):
        names = {
            "flag": "on" if slot % 2 else "off",
            "state": ("initial", "success", "failure")[slot // 2]
            if slot < 6
            else "status" + str(slot // 2),
        }
        return " ".join(names.get(p, p) for p in self.parts)


class Parser:
    """Parse the entire function. No free-form source, imports or proof annotations."""

    def __init__(self, source, *, owner=False, observations=SLOTS):
        self.names = observations if owner else ("flag", "state")
        self.header = policy_header(self.names) if owner else HEADER
        self.items = list(tokens(source))
        self.pos = 0

    def peek(self):
        return self.items[self.pos] if self.pos < len(self.items) else ""

    def take(self, *accepted):
        if self.peek() not in accepted:
            raise ContractError("unsupported controller syntax")
        self.pos += 1

    def atom(self):
        t = self.peek()
        if t.isdigit() and len(t) <= 3 and int(t) <= 255 and str(int(t)) == t:
            self.pos += 1
        else:
            self.take(*self.names)

    def expr(self, depth=0):
        if depth > 6:
            raise ContractError("expression too deep")
        if self.peek() == "if":
            self.take("if")
            self.atom()
            self.take("<", ">", "<=", ">=", "==", "!=")
            self.atom()
            self.take("{")
            self.expr(depth + 1)
            self.take("}")
            self.take("else")
            self.take("{")
            self.expr(depth + 1)
            self.take("}")
        else:
            self.atom()
            if self.peek() in ("+", "-", "*"):
                self.pos += 1
                self.atom()

    def parse(self):
        for token in tokens(self.header):
            self.take(token)
        start = self.pos
        self.expr()
        result = Expression(tuple(self.items[start : self.pos]))
        self.take("}")
        if self.peek():
            raise ContractError("extra declarations forbidden")
        return result


def render(expression, clauses, stage, rules, phases):
    """Each binary verifies all outcomes. Only its final pair selector differs."""
    template = TEMPLATE.read_text().replace("CLAUSES", "\n".join(clauses))
    observed = slots(phases)
    extra = observed[6:]
    names = [*extra, *["owner" + str(i) for i in range(len(rules))]]
    generated = [f"let status{i}:u8 = {i};" for i in range(3, phases)]
    generated.extend(
        f"let {name}:u8 = {expression.render(i)};" for i, name in enumerate(extra, 6)
    )
    template = template.replace(
        "RULE_FIELDS", " ".join("pub " + n + ":u8," for n in names)
    )
    template = template.replace(
        "RULE_BODIES",
        "\n    ".join(
            generated
            + [
                "let owner" + str(i) + ":u8 = " + " ".join(rule.parts) + ";"
                for i, rule in enumerate(rules)
            ]
        ),
    )
    template = template.replace("RULE_VALUES", " ".join(n + "," for n in names))
    for i, slot in enumerate(SLOTS):
        template = template.replace(slot.upper(), expression.render(i))
    return template.replace("LOW", observed[2 * stage]).replace(
        "HIGH", observed[2 * stage + 1]
    )
