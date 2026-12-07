from __future__ import annotations

import json
import typing
from collections.abc import Iterable
from datetime import datetime, timedelta, timezone
from typing import Any

from . import _json
from .exceptions import (
    InvalidPurposeException,
    PasetoException,
    PasetoTokenExpired,
    PasetoValidationError,
)
from .helpers import _extract_footer_unsafe
from .keys.asymmetric_key import AsymmetricPublicKey, AsymmetricSecretKey
from .keys.symmetric_key import SymmetricKey

__all__ = [
    "DEFAULT_RULES",
    "JsonEncoder",
    "PasetoException",
    "PasetoTokenExpired",
    "PasetoValidationError",
    "create",
    "parse",
]

DEFAULT_RULES = frozenset({"exp"})
KNOWN_RULES = frozenset({"exp"})


class Encoder(typing.Protocol):
    """What ``create()`` and ``parse()`` need from a custom ``_encoder``."""

    def dumps(self, var: Any) -> bytes:
        """Serialize claims or a footer to bytes."""
        ...

    def loads(self, var: bytes) -> Any:
        """Deserialize what ``dumps()`` produced."""
        ...


class JsonEncoder:
    """The default encoder: compact JSON with sorted keys."""

    @classmethod
    def dumps(cls, var: Any) -> bytes:
        """Serialize to JSON bytes."""
        return json.dumps(var, sort_keys=True, separators=(",", ":")).encode("utf8")

    @classmethod
    def loads(cls, var: bytes) -> Any:
        """Deserialize JSON bytes."""
        return json.loads(var)


class _UniqueKeysEncoder(JsonEncoder):
    @classmethod
    def loads(cls, var: bytes) -> Any:
        return json.loads(var, object_pairs_hook=_json.unique_object)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _format_time(when: datetime) -> str:
    """RFC 3339 / ISO 8601 with a UTC offset, as the PASETO spec requires."""
    return when.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def _parse_time(value: Any) -> datetime:
    if not isinstance(value, str):
        raise PasetoValidationError("exp claim must be an ISO 8601 string")
    text = value.strip()
    if text.endswith(("Z", "z")):  # fromisoformat accepts "Z" only on 3.11+
        text = text[:-1] + "+00:00"
    try:
        when = datetime.fromisoformat(text)
    except ValueError as e:
        raise PasetoValidationError(f"invalid exp claim: {value!r}") from e
    if when.tzinfo is None:  # treat naive timestamps as UTC
        when = when.replace(tzinfo=timezone.utc)
    return when


def create(
    key: AsymmetricSecretKey | SymmetricKey,
    claims: dict[str, Any],
    purpose: str | None = None,
    exp_seconds: int | None = None,
    footer: Any = None,
    _encoder: Encoder = JsonEncoder,
) -> str:
    """
    Creates a new paseto token using the provided key, purpose, and claims.

    The exp claim is registered. To set it manually, leave the `exp_seconds`
    parameter as None, and manually put it into your claims dict. Otherwise,
    it acts as a number-of-seconds-from-now and is dynamically calculated when
    the token is made.

    The purpose will be validated against the type of key. This is partially
    because this is how it was done in earlier versions, but also to make
    sure we don't infer from the `key` property and silently change behavior.

    :param key: Union[AsymmetricSecretKey, SymmetricKey]
    :param purpose: local or public
    :param claims: dict of the claims to include in the token
    :param exp_seconds: number of seconds from now before expiration
    :param footer: value for the footer, authenticated but not encrypted
    :param _encoder: encoder to use if you don't want the default JSON encoder
    :return: the token
    """

    if not key:
        raise ValueError("key is required")

    if isinstance(key, AsymmetricSecretKey):
        if purpose and purpose != "public":
            raise InvalidPurposeException("purpose does not match provided key")
        purpose = "public"
    elif isinstance(key, SymmetricKey):
        if purpose and purpose != "local":
            raise InvalidPurposeException("purpose does not match provided key")
        purpose = "local"
    else:
        raise ValueError("invalid key")

    claims = dict(claims)  # don't mutate the caller's dict
    if exp_seconds is not None:
        claims["exp"] = _format_time(_now() + timedelta(seconds=exp_seconds))

    encoded = _encoder.dumps(claims)
    encoded_footer = _encoder.dumps(footer) if footer else b""

    if purpose == "local":
        token = key.protocol.encrypt(data=encoded, key=key, footer=encoded_footer)
    else:
        token = key.protocol.sign(data=encoded, key=key, footer=encoded_footer)
    return token.decode()


def parse(
    key: AsymmetricSecretKey | AsymmetricPublicKey | SymmetricKey,
    token: str | bytes,
    purpose: str | None = None,
    validate: bool = True,
    rules: Iterable[str] | None = None,
    required_claims: Iterable[str] | None = None,
    _encoder: Encoder = JsonEncoder,
) -> dict[str, Any]:
    """
    Parse a paseto token.
    Takes a key, a purpose (which must be either 'local' or 'public'), and
    a `token`.

    By default, it validates known registered claims (currently just 'exp').
    To disable validation, set "validate" to False. Cryptographic validity
    cannot be turned off (decryption and authentication are still performed).

    You can also turn on/off validation of specific rules by passing a list to
    "rules". An empty list means the default rules; to skip validation, set
    "validate" to False.

    You may pass an alternative encoder if you don't want to use JSON. It
    should have loads/dumps methods available, and output a bytes object (not
    a str).
    :param key: decryption/validation key. Must match the purpose type
    :param token: the raw paseto token, as str or bytes
    :param purpose: one of 'local', 'public'
    :param validate: bool indicating if claims should be validated with rules
    :param rules: list of rule names to apply to override the default rules
    :param required_claims: list of claim names that must be present (like exp)
    :param _encoder: optional encoder to use instead of JSON
    :return: {"message": claims, "footer": footer or None}
    """

    if isinstance(token, str):
        token = token.encode()

    if not key:
        raise ValueError("key is required")

    if isinstance(key, (AsymmetricSecretKey, AsymmetricPublicKey)):
        if purpose and purpose != "public":
            raise InvalidPurposeException("purpose does not match provided key")
        purpose = "public"
    elif isinstance(key, SymmetricKey):
        if purpose and purpose != "local":
            raise InvalidPurposeException("purpose does not match provided key")
        purpose = "local"
    else:
        raise ValueError("invalid key")

    if _encoder is JsonEncoder and key.protocol._unique_json_keys:
        _encoder = _UniqueKeysEncoder

    if purpose == "local":
        result = key.protocol.decrypt(data=token, key=key)
    else:
        result = key.protocol.verify(sign_msg=token, key=key)
    decoded_message = _encoder.loads(result)
    # only read the footer after the decrypt/verify above has authenticated it
    footer = _extract_footer_unsafe(token)
    decoded_footer = _encoder.loads(footer) if footer else None

    if required_claims:
        missing_claims = set(required_claims).difference(decoded_message.keys())
        if missing_claims:
            raise PasetoValidationError(f"required claims missing {missing_claims}")

    rule_set = DEFAULT_RULES if not rules else frozenset(rules)
    if validate and not rule_set:
        raise ValueError("must set validate=False to use no rules")

    unknown_rules = rule_set.difference(KNOWN_RULES)
    if unknown_rules:
        raise ValueError(f"unknown rules: {unknown_rules}")

    if validate and "exp" in rule_set and "exp" in decoded_message:
        if _now() > _parse_time(decoded_message["exp"]):
            raise PasetoTokenExpired("token expired")
    return {"message": decoded_message, "footer": decoded_footer}
