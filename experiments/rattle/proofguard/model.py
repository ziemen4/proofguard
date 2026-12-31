"""Strict serialized boundaries for owner contracts and agent submissions.

Content identities use a versioned canonical JSON encoding of these structures.
Source text is retained exactly: normalizing whitespace could change a program.
"""

import hashlib
import json
import math
import re


class ContractError(ValueError):
    """Invalid, incomplete, or substituted contract/candidate data."""


def canonical(value: object) -> bytes:
    """Serialize identities and records using the versioned canonical JSON profile."""
    try:
        return json.dumps(
            value,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    except (ValueError, TypeError, RecursionError) as exc:
        raise ContractError("value cannot be encoded as canonical JSON") from exc


def digest(value: object) -> str:
    return hashlib.sha256(canonical(value)).hexdigest()


def _unique(pairs):
    """Reject duplicate object keys before constructing decoded boundary values."""
    result = {}
    for key, value in pairs:
        if key in result:
            raise ContractError(f"duplicate JSON key: {key}")
        result[key] = value
    return result


def decode(data: bytes) -> object:
    """Decode JSON while rejecting duplicate keys and non-finite numbers."""
    try:
        return json.loads(
            data,
            object_pairs_hook=_unique,
            parse_float=_finite_float,
            parse_constant=lambda value: _invalid_constant(value),
        )
    except (UnicodeError, ValueError, RecursionError) as exc:
        if isinstance(exc, ContractError):
            raise
        raise ContractError("invalid UTF-8 JSON") from exc


def _invalid_constant(value):
    raise ContractError(f"non-JSON numeric constant: {value}")


def _finite_float(value):
    """Reject decimal encodings that overflow to non-finite floating-point values."""
    number = float(value)
    if not math.isfinite(number):
        raise ContractError("JSON number exceeds finite range")
    return number


def fields(value: object, expected: set[str], label: str) -> dict:
    if not isinstance(value, dict) or set(value) != expected:
        raise ContractError(
            f"{label} must contain exactly: {', '.join(sorted(expected))}"
        )
    return value


def text(value: object, label: str) -> str:
    """Require nonempty UTF-8 text without NUL at a serialized boundary."""
    if not isinstance(value, str) or not value or "\x00" in value:
        raise ContractError(f"{label} must be nonempty text without NUL")
    try:
        value.encode("utf-8")
    except UnicodeError as exc:
        raise ContractError(f"{label} must be valid Unicode") from exc
    return value


def contract_id(value: object) -> str:
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ContractError("contract ID must be a full SHA-256 digest")
    return value
