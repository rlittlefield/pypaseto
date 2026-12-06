"""Token Builder, modeled on paragonie/paseto's ``Builder``."""

from __future__ import annotations

import copy
import re
from collections.abc import Mapping
from datetime import datetime, timedelta
from typing import Any

from . import _json, _time
from .exceptions import InvalidPurposeException, KeyNotFoundException, PasetoException
from .keyring import AnyKey, KeyRing
from .keys.asymmetric_key import AsymmetricPublicKey, AsymmetricSecretKey
from .keys.symmetric_key import SymmetricKey
from .protocols.protocol import Protocol

__all__ = ["DEFAULT_EXPIRATION", "Builder"]

#: Added as ``exp`` when a token doesn't set one (the spec's recommendation).
DEFAULT_EXPIRATION = timedelta(hours=1)

STRING_CLAIMS = frozenset({"iss", "sub", "aud", "jti"})
TIME_CLAIMS = frozenset({"exp", "nbf", "iat"})

# PASERK types that must never appear in a footer (they'd disclose a key,
# a password-wrapped key, or invite trusting an attacker's public key).
_FORBIDDEN_PASERK = re.compile(r"k[0-9]+\.(local|public|secret|local-pw|secret-pw)\.")
_FOOTER_KEY_CLAIMS = ("kid", "wpk")


def check_footer_claims(footer: Mapping[str, Any]) -> None:
    """Reject a ``kid`` or ``wpk`` holding a PASERK that's unsafe in a footer."""
    for name in _FOOTER_KEY_CLAIMS:
        value = footer.get(name)
        if isinstance(value, str) and _FORBIDDEN_PASERK.match(value):
            raise PasetoException(
                f"the footer's {name} claim holds a PASERK type that must never "
                "be put in a footer (local, public, secret, local-pw or secret-pw)"
            )


def _decoded_footer(footer: bytes) -> dict[str, Any] | None:
    """The footer as a JSON object, or None if it isn't one."""
    if not footer.startswith(b"{"):
        return None
    try:
        return _json.loads_object(footer, what="footer")
    except PasetoException:
        return None


def _check_time_value(name: str, value: Any) -> Any:
    if isinstance(value, datetime):
        return _time.check_aware(value, name)
    if isinstance(value, timedelta):
        return value
    if isinstance(value, str):
        _time.parse(value)  # raises ValueError if malformed
        return value
    raise TypeError(
        f"the {name} claim must be a datetime, timedelta or RFC 3339 string"
    )


def _check_claim(name: str, value: Any) -> Any:
    if name in STRING_CLAIMS and not isinstance(value, str):
        raise TypeError(f"the {name} claim must be a string")
    if name in TIME_CLAIMS:
        return _check_time_value(name, value)
    return copy.deepcopy(value)


def _resolve_time(value: datetime | timedelta | str, now: datetime) -> str:
    if isinstance(value, timedelta):
        return _time.format(now + value)
    if isinstance(value, datetime):
        return _time.format(value)
    return value


class Builder:
    """
    Builds ``local`` (encrypted) or ``public`` (signed) tokens for one
    protocol version, which is taken from the key or key ring.

    Builders are immutable: every ``with_*`` method returns a new Builder,
    so a partly configured Builder can be shared and reused as a template.
    Times given as a ``timedelta`` are relative to when ``encode()`` runs.

    Unless created with ``non_expiring=True``, tokens get an ``exp`` of
    ``DEFAULT_EXPIRATION`` (one hour) from now when none is set.
    """

    __slots__ = (
        "_claims",
        "_footer",
        "_implicit",
        "_key",
        "non_expiring",
        "protocol",
        "purpose",
    )

    def __init__(
        self,
        key: SymmetricKey | AsymmetricSecretKey | KeyRing,
        purpose: str,
        *,
        non_expiring: bool = False,
    ) -> None:
        if purpose not in ("local", "public"):
            raise ValueError("purpose must be 'local' or 'public'")
        if isinstance(key, KeyRing):
            if key.purpose != purpose:
                raise InvalidPurposeException(
                    f"a {key.purpose} key ring can't build {purpose} tokens"
                )
        elif purpose == "local" and not isinstance(key, SymmetricKey):
            raise InvalidPurposeException("local tokens need a SymmetricKey")
        elif purpose == "public" and not isinstance(key, AsymmetricSecretKey):
            raise InvalidPurposeException(
                "public tokens are signed with an AsymmetricSecretKey"
            )
        self._key = key
        self.purpose = purpose
        self.protocol: type[Protocol] = key.protocol
        self.non_expiring = non_expiring
        self._claims: dict[str, Any] = {}
        self._footer = b""
        self._implicit = b""

    @classmethod
    def local(
        cls, key: SymmetricKey | KeyRing, *, non_expiring: bool = False
    ) -> Builder:
        """A Builder for encrypted tokens."""
        return cls(key, "local", non_expiring=non_expiring)

    @classmethod
    def public(
        cls, key: AsymmetricSecretKey | KeyRing, *, non_expiring: bool = False
    ) -> Builder:
        """A Builder for signed tokens."""
        return cls(key, "public", non_expiring=non_expiring)

    def __repr__(self) -> str:
        return (
            f"<Builder {self.protocol.header.decode()}.{self.purpose} "
            f"claims={sorted(self._claims)!r}>"
        )

    def _copy(self, **changes: Any) -> Builder:
        new = object.__new__(Builder)
        for name in Builder.__slots__:
            object.__setattr__(new, name, changes.get(name, getattr(self, name)))
        return new

    # -- claims -------------------------------------------------------------

    @property
    def claims(self) -> dict[str, Any]:
        """A copy of the claims set so far (times not yet resolved)."""
        return copy.deepcopy(self._claims)

    def with_claim(self, name: str, value: Any) -> Builder:
        """
        Set one claim. Registered claims are type-checked: ``iss``, ``sub``,
        ``aud`` and ``jti`` must be strings; ``exp``, ``nbf`` and ``iat`` a
        timezone-aware datetime, a timedelta from now, or an RFC 3339 string.
        """
        if not isinstance(name, str):
            raise TypeError("claim names must be strings")
        claims = dict(self._claims)
        claims[name] = _check_claim(name, value)
        return self._copy(_claims=claims)

    def with_claims(self, claims: Mapping[str, Any]) -> Builder:
        """Add or replace several claims (merged into those already set)."""
        new = self
        for name, value in claims.items():
            new = new.with_claim(name, value)
        return new

    def without_claim(self, name: str) -> Builder:
        """Remove a claim, if it's set."""
        claims = dict(self._claims)
        claims.pop(name, None)
        return self._copy(_claims=claims)

    def with_issuer(self, issuer: str) -> Builder:
        """Set ``iss``, who issued the token."""
        return self.with_claim("iss", issuer)

    def with_subject(self, subject: str) -> Builder:
        """Set ``sub``, who or what the token is about."""
        return self.with_claim("sub", subject)

    def with_audience(self, audience: str) -> Builder:
        """Set ``aud``, who the token is for (a single string)."""
        return self.with_claim("aud", audience)

    def with_jti(self, jti: str) -> Builder:
        """Set ``jti``, a unique identifier for the token."""
        return self.with_claim("jti", jti)

    def with_expiration(self, when: datetime | timedelta) -> Builder:
        """Set ``exp`` to a datetime, or to a timedelta from encode time."""
        return self.with_claim("exp", when)

    def with_not_before(self, when: datetime | timedelta | None = None) -> Builder:
        """Set ``nbf``; defaults to the time the token is encoded."""
        return self.with_claim("nbf", timedelta(0) if when is None else when)

    def with_issued_at(self, when: datetime | timedelta | None = None) -> Builder:
        """Set ``iat``; defaults to the time the token is encoded."""
        return self.with_claim("iat", timedelta(0) if when is None else when)

    # -- footer and implicit assertions -------------------------------------

    def with_footer(self, footer: Mapping[str, Any] | str | bytes) -> Builder:
        """
        Set the footer (authenticated, **not** encrypted). A mapping is
        JSON-encoded. A ``kid`` or ``wpk`` holding a PASERK type that would
        disclose a key is rejected.
        """
        if isinstance(footer, Mapping):
            check_footer_claims(footer)
            encoded = _json.php_dumps(dict(footer))
        elif isinstance(footer, str):
            encoded = footer.encode("utf-8")
        elif isinstance(footer, bytes):
            encoded = footer
        else:
            raise TypeError("footer must be a mapping, str or bytes")
        decoded = _decoded_footer(encoded)
        if decoded is not None:
            check_footer_claims(decoded)
        return self._copy(_footer=encoded)

    def with_implicit_assertions(
        self, assertions: Mapping[str, Any] | bytes
    ) -> Builder:
        """
        Set implicit assertions (v3 and newer): data that's authenticated but
        not stored in the token, so the Parser must be given the same value.
        A mapping is JSON-encoded exactly as PHP's ``json_encode()`` does.
        """
        if isinstance(assertions, Mapping):
            encoded = _json.php_dumps(dict(assertions)) if assertions else b""
        elif isinstance(assertions, bytes):
            encoded = assertions
        else:
            raise TypeError("implicit assertions must be a mapping or bytes")
        if encoded and not self.protocol.supports_implicit_assertions:
            raise PasetoException(
                f"{self.protocol.header.decode()} doesn't support implicit assertions"
            )
        return self._copy(_implicit=encoded)

    # -- output -------------------------------------------------------------

    def _select_key(self) -> AnyKey:
        if not isinstance(self._key, KeyRing):
            return self._key
        footer = _decoded_footer(self._footer)
        kid = footer.get("kid") if footer is not None else None
        if not isinstance(kid, str):
            raise KeyNotFoundException(
                "set a JSON footer with a string kid to pick a key from the key ring"
            )
        key = self._key.get(kid)
        if isinstance(key, AsymmetricPublicKey):
            raise InvalidPurposeException(
                "the selected key is a public key, which can't sign"
            )
        return key

    def encode(self) -> str:
        """Encrypt or sign the claims and return the token."""
        key = self._select_key()
        now = _time.now()
        claims = {
            name: _resolve_time(value, now) if name in TIME_CLAIMS else value
            for name, value in self._claims.items()
        }
        if not self.non_expiring and "exp" not in claims:
            claims["exp"] = _time.format(now + DEFAULT_EXPIRATION)
        payload = _json.php_dumps(claims)
        if self.purpose == "local":
            token = self.protocol.encrypt(payload, key, self._footer, self._implicit)
        else:
            token = self.protocol.sign(payload, key, self._footer, self._implicit)
        return token.decode()
