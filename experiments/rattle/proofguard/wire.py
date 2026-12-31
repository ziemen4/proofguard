"""PGI1 inputs and PGO1 results. No application expressions cross this boundary."""

from dataclasses import dataclass
from struct import pack
from .context import PrivateBlob, PrivateData, PrivatePair, private_nodes
from .effects import (
    CommandRun,
    Evaluation,
    Exchange,
    HttpFailure,
    HttpMethod,
    HttpRequest,
    HttpResponse,
    ProgramAborted,
    RunExit,
    RunFailure,
    Step,
    Write,
)
from .model import ContractError

METHODS = (HttpMethod.GET, HttpMethod.POST, HttpMethod.PUT, HttpMethod.PATCH, HttpMethod.DELETE)
HTTP_ERRORS = (
    HttpFailure.UNREACHABLE,
    HttpFailure.TIMEOUT,
    HttpFailure.BROKEN,
    HttpFailure.OVERSIZED,
)
RUN_ERRORS = (RunFailure.UNSTARTED, RunFailure.TIMEOUT, RunFailure.SIGNALLED, RunFailure.OVERSIZED)


def blob(data: bytes) -> bytes:
    return pack(">I", len(data)) + data


def owner_tree(data: PrivateData) -> bytes:
    """Root first. Pairs refer to the indices of their two children."""
    for _ in private_nodes(data):
        pass
    nodes = [data]
    result = bytearray()
    for node in nodes:
        if node is None:
            result.append(0)
        elif isinstance(node, PrivateBlob):
            result.append(1)
            result.extend(blob(node.data))
        elif isinstance(node, PrivatePair):
            result.extend(pack(">BII", 2, len(nodes), len(nodes) + 1))
            nodes.extend((node.left, node.right))
    return pack(">I", len(nodes)) + result


def encode_inputs(inputs: tuple[bytes, ...], history: tuple[Exchange, ...]) -> bytes:
    if len(inputs) > 16 or len(history) > 8:
        raise ContractError("too many inputs or replies")
    buf = bytearray(b"PGI1")
    buf.append(len(inputs))
    for snapshot in inputs:
        if type(snapshot) is not bytes or len(snapshot) > 65536:
            raise ContractError("invalid snapshot")
        buf.extend(blob(snapshot))
    buf.append(len(history))
    for item in history:
        reply = item.response
        if isinstance(item.step.action, HttpRequest):
            if (
                isinstance(reply, HttpResponse)
                and 100 <= reply.status <= 599
                and len(reply.body) <= 65536
            ):
                buf.extend(pack(">BI", 0, reply.status) + blob(reply.body))
            elif isinstance(reply, HttpFailure):
                buf.extend((1, HTTP_ERRORS.index(reply)))
            else:
                raise ContractError("invalid HTTP history")
        elif isinstance(item.step.action, CommandRun):
            if isinstance(reply, RunExit) and 0 <= reply.code <= 255 and len(reply.output) <= 65536:
                buf.extend(bytes((2, reply.code)) + blob(reply.output))
            elif isinstance(reply, RunFailure):
                buf.extend((3, RUN_ERRORS.index(reply)))
            else:
                raise ContractError("invalid command history")
        else:
            raise ContractError("invalid history")
    return bytes(buf)


@dataclass
class Reader:
    data: bytes
    offset: int = 0

    def take(self, count: int) -> bytes:
        start = self.offset
        self.offset += count
        if self.offset > len(self.data):
            raise ContractError("truncated effect frame")
        return self.data[start : self.offset]

    def byte(self, maximum: int) -> int:
        v = self.take(1)[0]
        if v > maximum:
            raise ContractError("effect index or count out of range")
        return v

    def blob(self) -> bytes:
        size = int.from_bytes(self.take(4), "big")
        if size > 65536:
            raise ContractError("oversized effect payload")
        return self.take(size)

    def effect(self) -> Write | HttpRequest | CommandRun:
        tag, index = self.byte(2), self.byte(15)
        if tag == 0:
            return Write(index, self.blob())
        if tag == 1:
            method = METHODS[self.byte(4)]
            url = self.blob()
            headers = tuple((self.blob(), self.blob()) for _ in range(self.byte(16)))
            return HttpRequest(index, method, url, headers, self.blob())
        return CommandRun(index, tuple(self.blob() for _ in range(self.byte(16))))


def decode_step(raw: bytes, history: tuple[Exchange, ...]) -> Evaluation:
    """A continuation includes the exact writes and calls already dispatched."""
    frame = Reader(raw)
    if len(raw) > 4194304 or frame.take(4) != b"PGO1":
        raise ContractError("invalid effect frame")
    end, count = frame.byte(2), frame.byte(24)
    calls: list[Step] = []
    writes: list[Write] = []
    for _ in range(count):
        effect = frame.effect()
        if isinstance(effect, Write):
            writes.append(effect)
        else:
            calls.append(Step(tuple(writes), effect))
            writes.clear()
    if frame.offset != len(raw) or len(calls) > 8 or count - len(calls) > 16:
        raise ContractError("effect frame exceeds the interface")
    pending = None
    if end == 2:
        if not calls or writes:
            raise ContractError("invalid pending step")
        pending = calls.pop()
    if tuple(calls) != tuple(item.step for item in history):
        raise ContractError("replay differs from dispatched effects")
    if end == 1:
        raise ProgramAborted("program cancelled the current step")
    return pending if pending else tuple(writes)
