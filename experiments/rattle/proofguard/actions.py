"""Owner capabilities. The compiler sees indexes only. Bind bytes at dispatch."""

from dataclasses import dataclass
import re
from .effects import (
    Write,
    Step,
    HttpRequest,
    HttpMethod,
    CommandRun,
    HttpResponse,
    RunExit,
)
from .model import ContractError, fields, text


def index(n, limit):
    if type(n) is not int or not 0 <= n < limit:
        raise ContractError("unknown capability index")
    return n


def sequence(xs, limit):
    if not isinstance(xs, list) or len(xs) > limit:
        raise ContractError("invalid capability list")
    return xs


@dataclass(frozen=True)
class Value:
    input: int | None = None
    literal: bytes | None = None

    @classmethod
    def parse(cls, v, n):
        if type(v) is not dict or len(v) != 1:
            raise ContractError("expected one byte source")
        if "input" in v:
            return cls(input=index(v["input"], n))
        if (
            "literal" in v
            and isinstance(v["literal"], str)
            and len(v["literal"].encode()) <= 65536
        ):
            return cls(literal=v["literal"].encode())
        if "response" in v and v["response"] is True:
            return cls()
        raise ContractError("unknown byte source")

    def resolve(self, inputs, response):
        if self.input is not None:
            return inputs[self.input]
        if self.literal is not None:
            return self.literal
        if isinstance(response, HttpResponse):
            return response.body
        if isinstance(response, RunExit):
            return response.output
        raise ContractError("response unavailable")


@dataclass(frozen=True)
class Operation:
    kind: str
    target: int
    values: tuple[Value, ...]
    method: HttpMethod | None = None
    url: bytes = b""
    headers: tuple[tuple[bytes, bytes], ...] = ()

    @classmethod
    def parse(cls, row, session, n):
        kind = row.get("kind") if type(row) is dict else None
        if kind == "write":
            fields(row, {"kind", "target", "data"}, "write")
            return cls(
                kind,
                index(row["target"], len(session.destinations)),
                (Value.parse(row["data"], n),),
            )
        if kind == "run":
            fields(row, {"kind", "target", "args"}, "command")
            target = index(row["target"], len(session.commands))
            values = tuple(Value.parse(x, n) for x in sequence(row["args"], 16))
            if len(values) != len(session.commands[target].slots):
                raise ContractError("argument count")
            return cls(kind, target, values)
        if kind == "http":
            fields(
                row, {"kind", "target", "url", "method", "headers", "body"}, "request"
            )
            target = index(row["target"], len(session.endpoints))
            headers = []
            for item in sequence(row["headers"], 16):
                fields(item, {"name", "value"}, "header")
                headers.append(
                    (
                        text(item["name"], "name").encode(),
                        text(item["value"], "value").encode(),
                    )
                )
            return cls(
                kind,
                target,
                (Value.parse(row["body"], n),),
                HttpMethod(row["method"]),
                text(row["url"], "url").encode(),
                tuple(headers),
            )
        raise ContractError("unsupported operation")

    def bind(self, inputs, response):
        data = tuple(v.resolve(inputs, response) for v in self.values)
        if self.kind == "write":
            return Write(self.target, data[0])
        if self.kind == "run":
            return CommandRun(self.target, data)
        if self.kind == "http":
            return HttpRequest(
                self.target, self.method, self.url, self.headers, data[0]
            )
        raise ContractError("unknown operation")


@dataclass(frozen=True)
class Action:
    name: str
    ops: tuple[Operation, ...]

    @classmethod
    def parse(cls, row, session, n):
        fields(row, {"name", "ops"}, "action")
        name = text(row["name"], "public action name")
        if not re.fullmatch("[a-z][a-z0-9_]{0,39}", name):
            raise ContractError("public name")
        ops = tuple(Operation.parse(op, session, n) for op in sequence(row["ops"], 16))
        if any(op.kind != "write" for op in ops[:-1]):
            raise ContractError("only final operation can yield")
        return cls(name, ops)

    @property
    def yields(self):
        return bool(self.ops and self.ops[-1].kind != "write")

    @property
    def needs_response(self):
        return any(v == Value() for op in self.ops for v in op.values)

    def bind(self, inputs, response):
        ops = tuple(op.bind(inputs, response) for op in self.ops)
        return Step(ops[:-1], ops[-1]) if self.yields else ops
