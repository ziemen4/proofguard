"""Fixed IO values; application computation has already run in Rattle."""

from dataclasses import dataclass
from enum import Enum

from .model import ContractError


class ProgramAborted(ContractError):
    """A checked Rattle computation cancelled its current step of IO."""


class EffectDenied(ValueError):
    """The host refused one concrete effect; it was never dispatched."""


class HttpMethod(Enum):
    GET = "GET"
    POST = "POST"
    PUT = "PUT"
    PATCH = "PATCH"
    DELETE = "DELETE"


class HttpFailure(Enum):
    """Why a call produced no usable response; the program receives this value."""

    UNREACHABLE = "unreachable"
    TIMEOUT = "timeout"
    BROKEN = "broken"
    OVERSIZED = "oversized"


@dataclass(frozen=True)
class Write:
    capability: int
    data: bytes


@dataclass(frozen=True)
class HttpRequest:
    """Concrete request bytes; the program's values, unchecked until dispatch."""

    endpoint: int
    method: HttpMethod
    url: bytes
    headers: tuple[tuple[bytes, bytes], ...]
    body: bytes


@dataclass(frozen=True)
class HttpResponse:
    status: int
    body: bytes


HttpResult = HttpResponse | HttpFailure


@dataclass(frozen=True)
class CommandRun:
    """A template index and one argument per slot; unchecked until dispatch."""

    command: int
    args: tuple[bytes, ...]


class RunFailure(Enum):
    """Why a command produced no exit status; the program receives this value."""

    UNSTARTED = "unstarted"
    TIMEOUT = "timeout"
    SIGNALLED = "signalled"
    OVERSIZED = "oversized"


@dataclass(frozen=True)
class RunExit:
    code: int
    output: bytes


RunResult = RunExit | RunFailure


@dataclass(frozen=True)
class Step:
    """A pending call or command and the writes the program computed before it."""

    writes: tuple[Write, ...]
    action: HttpRequest | CommandRun


# A finished program yields its last writes; one that reached a call or command
# yields a Step.
Evaluation = tuple[Write, ...] | Step


@dataclass(frozen=True)
class Exchange:
    """One dispatched step and the result its call or command produced."""

    step: Step
    response: HttpResult | RunResult
