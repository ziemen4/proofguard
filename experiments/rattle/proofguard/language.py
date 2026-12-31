"""Pure submission module and owner-only postconditions for the pinned Rattle checker.

The lexer finds the entry point, closes the module boundary and supplies tokens
to optional static analyses. Only Rattle evaluates the application.
"""

from dataclasses import dataclass
from pathlib import Path
import re
import subprocess
import tempfile
from .model import Bundle, ContractError, canonical, decode, fields, text
from .toolchain import NODE

LIBRARY = Path(__file__).with_name("stdlib")
TOKEN = re.compile(
    r'(?P<skip>[ \t\r\n]+|//[^\n]*)|(?P<string>b?"(?:\\[^\r\n]|[^"\\\r\n])*"|b?\'(?:\\(?:x[0-9a-fA-F]{2}|.)|[^\'\\\r\n])\')'
    r"|[a-zA-Z_][a-zA-Z_0-9]*|[0-9][a-zA-Z_0-9]*|::|->|=>|==|!=|>=|<=|&&|\|\||\.\.=|\.\.|[(){}\[\],;.:&*+/%?!^|=<>~-]"
)
# No file dependencies, linker directives, macros with executable bodies or
# agent-supplied contracts. The host owns the Rattle module and its attributes.
RESERVED = frozenset(
    """
    unsafe extern use mod crate super std core alloc global os access heap asm
    requires ensures panics_only_if total_if always decreases maintains invariant
    spec ghost static macro_rules include_bytes include_str env invoke dispatch
""".split()
)
HEADER = ("fn", "main", "(", "inputs", ":", "PGInputs", ")", "->", "PGIO", "{")
LAW = re.compile(r"ensures[ \t]+([A-Za-z_][A-Za-z_0-9]*)[ \t]*\{([^{}]*)\}")
FACT = re.compile(r"\$([A-Za-z_][A-Za-z_0-9]*)")


@dataclass(frozen=True)
class Application:
    source: str
    tokens: tuple[str, ...]
    body: int

    @classmethod
    def parse(cls, source: str) -> "Application":
        if len(text(source, "application").encode()) > 65536:
            raise ContractError("application exceeds 65536 bytes")
        parts, starts, stack = [], [], []
        pos = 0
        while pos < len(source):
            token = TOKEN.match(source, pos)
            if not token or source.startswith("/*", pos):
                raise ContractError("unsupported token in pure Rattle submission")
            pos = token.end()
            if token.lastgroup == "skip":
                continue
            item = token[0]
            # Public helper and type names are supplied by the interface.
            if (
                parts
                and parts[-1] in {"fn", "type", "struct", "enum", "trait", "union", "const", "let"}
                and item.startswith(("pg_", "PG"))
            ):
                raise ContractError("the submission redefines a foundation name")
            if item in RESERVED or (
                item == "!"
                and parts
                and parts[-1].isidentifier()
                and parts[-1] not in {"vec", "if", "return", "while"}
            ):
                raise ContractError("submission contains a reserved name or macro")
            if token.lastgroup == "string" and parts and parts[-1] in {"r", "br", "c", "cr"}:
                raise ContractError("use ordinary quoted strings")
            if item == "fn" and not stack:
                starts.append((len(parts), token.start()))
            if item in ("(", "[", "{"):
                stack.append(item)
            elif item in (")", "]", "}"):
                if not stack or stack.pop() != {")": "(", "]": "[", "}": "{"}[item]:
                    raise ContractError("unbalanced program")
            parts.append(item)
        if stack:
            raise ContractError("incomplete program")
        main = [i for i, _ in starts if tuple(parts[i : i + len(HEADER)]) == HEADER]
        if len(main) != 1:
            raise ContractError("supply one fn main(inputs: PGInputs) -> PGIO")
        significant = (m for m in TOKEN.finditer(source) if m.lastgroup != "skip")
        body = next(m.start() for i, m in enumerate(significant) if i == main[0] + len(HEADER) - 1)
        return cls(source, tuple(parts), body)


@dataclass(frozen=True)
class PluginCheck:
    """A trusted analyzer sees the program and arity, never policy or private records."""

    checker: str
    input_count: int

    def __post_init__(self):
        if (
            len(text(self.checker, "checker").encode()) > 1048576
            or type(self.input_count) is not int
            or not 0 <= self.input_count <= 16
        ):
            raise ContractError("invalid plugin checker")

    def facts(self, app: Application, timeout: float) -> "Facts":
        request = {
            "schema": 1,
            "source": app.source,
            "tokens": list(app.tokens),
            "input_count": self.input_count,
        }
        with tempfile.TemporaryDirectory(prefix="pg-source-") as directory:
            path = Path(directory) / "check.mjs"
            path.write_text(self.checker)
            try:
                answer = subprocess.run(
                    [
                        str(NODE),
                        "--permission",
                        "--allow-fs-read=" + str(path),
                        "--max-old-space-size=128",
                        str(path),
                    ],
                    input=canonical(request),
                    capture_output=True,
                    timeout=min(timeout, 10),
                    env={},
                    cwd=directory,
                    start_new_session=True,
                )
            except subprocess.TimeoutExpired as error:
                raise ContractError("plugin checker time limit") from error
        if answer.returncode or len(answer.stdout) > 65536:
            raise ContractError("owner analysis did not establish a summary")
        reply = fields(decode(answer.stdout), {"schema", "facts"}, "plugin summary")
        facts = reply["facts"]
        if (
            type(reply["schema"]) is not int
            or reply["schema"] != 1
            or not isinstance(facts, dict)
            or any(
                not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]*", k) or not valid_fact(v)
                for k, v in facts.items()
            )
        ):
            raise ContractError("invalid owner analysis facts")
        return facts


# Only literal natural numbers and lists enter specification terms. No
# identifier, operator, proof text or arbitrary source comes back from JS.
Fact = int | list[int] | list[list[int]]
Facts = dict[str, Fact]


def valid_fact(value: object, depth: int = 0) -> bool:
    if type(value) is int:
        return 0 <= value < 2**32
    return depth < 2 and type(value) is list and all(valid_fact(item, depth + 1) for item in value)


def literal(value: Fact) -> str:
    if not valid_fact(value):
        raise ContractError("invalid numeric summary")
    if isinstance(value, list):
        return "[ " + " , ".join(literal(v) for v in value) + " ]" if value else "[]"
    return str(value)


def specifications(package: Bundle) -> str:
    """Rattle checks this owner-only AnTT module with --spec, before the theorem."""
    return "\n".join(
        source.content for source in package.sources[2:] if source.path.endswith(".antt")
    )


def declarations(package: Bundle, facts: Facts) -> tuple[str, str]:
    """Bind numeric summaries into owner laws. Every enrolled name must occur once, in order."""
    predicates, summaries, helpers, names, consumed = [], [], [], [], set()
    for source in package.sources[2:]:
        if source.path.endswith(".antt"):
            continue
        if Path(source.path).name != "laws.rt":
            helpers.append(source.content)
            continue
        pos = 0
        for match in LAW.finditer(source.content):
            if source.content[pos : match.start()].strip() or "//" in match[2] or "/*" in match[2]:
                raise ContractError("unexpected text in owner law source")
            names.append(match[1])

            def replace(m):
                name = m[1]
                if name not in facts:
                    raise ContractError("missing checker fact")
                consumed.add(name)
                return literal(facts[name])

            # A nonreturning application could satisfy any postcondition.
            # Facts belong on a separate total witness, independent of main.
            group = summaries if FACT.search(match[0]) else predicates
            group.append(FACT.sub(replace, match[0]))
            pos = match.end()
        if source.content[pos:].strip():
            raise ContractError("unparsed owner law")
    if tuple(names) != package.project.proofs or consumed != set(facts):
        raise ContractError("owner laws or checker outputs do not match manifest")
    if summaries:
        helpers.append("#[total]\npub fn verify_facts() -> u8\n" + "\n".join(summaries) + "\n{ 0 }")
    return "\n".join(predicates), "\n".join(helpers)


def render(app: Application, package: Bundle, entrypoint: str, owner: bool, facts: Facts) -> str:
    clauses, helpers = declarations(package, facts)
    runner = (LIBRARY / "wire.rt").read_text()
    if entrypoint != "main":
        if not re.fullmatch(r"[a-zA-Z_][a-zA-Z0-9_]*", entrypoint):
            raise ContractError("invalid guard entrypoint")
        # A guard gets a separate view of the original inputs and may only veto.
        guard = "reader.offset = 0; let original = reader.input();\n"
        if owner:
            guard += "let records = reader.owner();\n"
        guard += (
            "assert!(super::policy::"
            + entrypoint
            + "(&original, &result"
            + (", &records" if owner else "")
            + "));"
        )
        runner = runner.replace("// GUARD", guard)
    elif owner:
        raise ContractError("private records require a guard entrypoint")
    application = app.source[: app.body] + "\n" + clauses + "\n" + app.source[app.body :]
    check_facts = "let _checked = policy::verify_facts();" if facts else ""
    return f"""#![targets("x86_64-linux")]
mod api {{
    #![dialect(Rust)]
{package.sources[0].content}
{runner}
}}
mod application {{
    #![dialect(Rust)]
    use super::api::*;
{application}
    pub fn invoke(inputs: PGInputs) -> PGIO {{ main(inputs) }}
}}
mod policy {{
    #![dialect(Rust)]
    use super::api::*;
{helpers}
}}
#[unconfined]
fn main() {{ {check_facts} api::dispatch() }}
"""
