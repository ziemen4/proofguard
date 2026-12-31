"""Only the dispatcher holds these immutable snapshots."""

import base64
from dataclasses import dataclass

from .model import ContractError
from .encoding import commitment


def decode_snapshot(value: object, limit: int) -> bytes:
    """Decode canonical owner bytes within the remaining allocation budget."""
    if not isinstance(value, str) or len(value) > 4 * ((limit + 2) // 3):
        raise ContractError("bounded base64 snapshot required")
    try:
        data = base64.b64decode(value, validate=True)
    except ValueError as error:
        raise ContractError("invalid private snapshot") from error
    if len(data) > limit or base64.b64encode(data).decode() != value:
        raise ContractError("noncanonical or oversized private snapshot")
    return data


@dataclass(frozen=True)
class ExecutionContext:
    """Owner snapshots, never mounted in either compiler or runtime."""

    inputs: tuple[bytes, ...]

    def __post_init__(self):
        if (
            not isinstance(self.inputs, tuple)
            or len(self.inputs) > 16
            or any(
                not isinstance(value, bytes) or len(value) > 65536
                for value in self.inputs
            )
        ):
            raise ContractError("invalid private execution context")

    @property
    def identity(self) -> str:
        return commitment("rattle-context-v1", *self.inputs)
