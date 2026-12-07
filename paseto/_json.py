"""JSON helpers shared by the Builder, Parser and rules."""

from __future__ import annotations

import json
from typing import Any

from .exceptions import PasetoException

_QUOTE, _BACKSLASH = 0x22, 0x5C
_OPENERS = frozenset(b"{[")
_CLOSERS = frozenset(b"}]")
_COLON = 0x3A


def php_dumps(value: Any) -> bytes:
    """
    Encode JSON the way PHP's ``json_encode()`` does with its default flags,
    so that bytes which both sides must reproduce exactly (implicit
    assertions, expected footers) match tokens made by paragonie/paseto.

    That means no whitespace, non-ASCII escaped as ``\\uXXXX`` and ``/``
    escaped as ``\\/``. ``/`` can only occur inside JSON strings, so
    replacing it in the output is safe.

    Known differences that can't be bridged: PHP encodes an empty array as
    ``[]`` (Python ``{}``), and some floats are formatted differently. Use
    strings and integers in values that must match byte for byte.
    """
    try:
        text = json.dumps(
            value, separators=(",", ":"), ensure_ascii=True, allow_nan=False
        )
    except (TypeError, ValueError) as e:
        raise PasetoException(f"value is not JSON-serializable: {e}") from e
    return text.replace("/", "\\/").encode("ascii")


def measure(data: bytes) -> tuple[int, int]:
    """
    Return ``(depth, keys)`` of a JSON document without decoding it.

    Depth follows PHP's ``json_decode()`` / paragonie/paseto: a scalar is
    depth 1 and every enclosing object or array adds one, so ``{"a":1}`` is
    depth 2. ``keys`` counts object keys at every level. Malformed input is
    measured on a best-effort basis; decoding it fails afterwards anyway.
    """
    depth = deepest = keys = 0
    in_string = escaped = False
    for byte in data:
        if in_string:
            if escaped:
                escaped = False
            elif byte == _BACKSLASH:
                escaped = True
            elif byte == _QUOTE:
                in_string = False
        elif byte == _QUOTE:
            in_string = True
        elif byte in _OPENERS:
            depth += 1
            deepest = max(deepest, depth)
        elif byte in _CLOSERS:
            depth -= 1
        elif byte == _COLON:
            keys += 1
    return deepest + 1, keys


def check_limits(
    data: bytes,
    *,
    what: str,
    max_length: int | None,
    max_depth: int | None,
    max_keys: int | None,
) -> None:
    """Raise PasetoException if ``data`` exceeds any of the given limits."""
    if max_length is not None and len(data) > max_length:
        raise PasetoException(f"{what} is too long ({len(data)} > {max_length} bytes)")
    if max_depth is None and max_keys is None:
        return
    depth, keys = measure(data)
    if max_depth is not None and depth > max_depth:
        raise PasetoException(f"{what} is nested too deeply ({depth} > {max_depth})")
    if max_keys is not None and keys > max_keys:
        raise PasetoException(f"{what} has too many keys ({keys} > {max_keys})")


def _reject_constant(name: str) -> Any:
    raise ValueError(f"{name} is not valid JSON")


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """An ``object_pairs_hook`` that rejects duplicate keys."""
    result = dict(pairs)
    if len(result) != len(pairs):
        raise PasetoException("a JSON object has duplicate keys")
    return result


def loads(data: bytes, *, what: str, unique_keys: bool = False) -> Any:
    """Strictly decode UTF-8 JSON, raising PasetoException on any problem."""
    try:
        return json.loads(
            data.decode("utf-8"),
            parse_constant=_reject_constant,
            object_pairs_hook=unique_object if unique_keys else None,
        )
    except (UnicodeDecodeError, ValueError, RecursionError) as e:
        raise PasetoException(f"{what} is not valid JSON") from e


def loads_object(
    data: bytes, *, what: str, unique_keys: bool = False
) -> dict[str, Any]:
    decoded = loads(data, what=what, unique_keys=unique_keys)
    if not isinstance(decoded, dict):
        raise PasetoException(f"{what} must be a JSON object")
    return decoded
