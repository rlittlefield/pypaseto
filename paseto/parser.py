"""Token Parser, modeled on paragonie/paseto's ``Parser``."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from . import _json
from .exceptions import (
    InvalidPurposeException,
    InvalidVersionException,
    KeyNotFoundException,
    PasetoException,
)
from .helpers import _extract_footer_unsafe
from .keyring import AnyKey, KeyRing
from .keys.asymmetric_key import AsymmetricPublicKey, AsymmetricSecretKey
from .keys.symmetric_key import SymmetricKey
from .protocols.protocol import Protocol
from .rules import NotExpired, Rule, run_rules
from .token import Token

__all__ = ["Parser"]


class Parser:
    """
    Decrypts or verifies tokens of exactly one protocol version and purpose,
    then validates their claims.

    A token of any other version or purpose is rejected before any
    cryptography runs. Unless created with ``non_expiring=True``, the
    ``NotExpired`` rule is always applied, so **tokens without an ``exp``
    claim are rejected**.

    With a ``KeyRing``, the key is chosen by the ``kid`` claim of the
    token's JSON footer; a missing or unknown ``kid`` fails. The footer is
    size-checked before it's decoded (``max_footer_*``).
    """

    __slots__ = (
        "_footer",
        "_implicit",
        "_key",
        "_limits",
        "_rules",
        "non_expiring",
        "protocol",
        "purpose",
    )

    def __init__(
        self,
        key: SymmetricKey | AsymmetricPublicKey | KeyRing,
        purpose: str,
        *,
        rules: Iterable[Rule] = (),
        non_expiring: bool = False,
        footer: str | bytes | None = None,
        implicit_assertions: Mapping[str, Any] | bytes | None = None,
        max_claims_length: int | None = None,
        max_claims_depth: int | None = 512,
        max_claims_keys: int | None = None,
        max_footer_length: int | None = 8192,
        max_footer_depth: int | None = 2,
        max_footer_keys: int | None = 512,
    ) -> None:
        """
        :param rules: validation rules (see ``paseto.rules``), applied in order.
        :param non_expiring: don't add the default ``NotExpired`` rule.
        :param footer: if given, the token's footer must be exactly this.
        :param implicit_assertions: must equal what the Builder used. A
            mapping is JSON-encoded as PHP's ``json_encode()`` does.
        :param max_claims_length: reject claims JSON longer than this.
        :param max_claims_depth: reject claims nested deeper than this
            (PHP's counting: ``{"a":1}`` is depth 2). The default, 512, is
            PHP ``json_decode()``'s, which paragonie/paseto relies on.
        :param max_claims_keys: reject claims with more keys than this.
        :param max_footer_length: limits for decoding the footer to find a
            key ring's ``kid``. The defaults match PHP's ``FooterJSON`` rule.
        """
        if purpose not in ("local", "public"):
            raise ValueError("purpose must be 'local' or 'public'")
        if isinstance(key, KeyRing):
            if key.purpose != purpose:
                raise InvalidPurposeException(
                    f"a {key.purpose} key ring can't parse {purpose} tokens"
                )
        elif purpose == "local" and not isinstance(key, SymmetricKey):
            raise InvalidPurposeException("local tokens need a SymmetricKey")
        elif purpose == "public" and not isinstance(key, AsymmetricPublicKey):
            hint = (
                "; pass secret_key.get_public_key()"
                if isinstance(key, AsymmetricSecretKey)
                else ""
            )
            raise InvalidPurposeException(
                f"public tokens are verified with an AsymmetricPublicKey{hint}"
            )
        self._key = key
        self.purpose = purpose
        self.protocol: type[Protocol] = key.protocol
        self.non_expiring = non_expiring
        self._rules: tuple[Rule, ...] = tuple(rules)
        if isinstance(footer, str):
            footer = footer.encode("utf-8")
        self._footer = footer
        if isinstance(implicit_assertions, Mapping):
            implicit = (
                _json.php_dumps(dict(implicit_assertions))
                if implicit_assertions
                else b""
            )
        else:
            implicit = implicit_assertions or b""
        if implicit and not self.protocol.supports_implicit_assertions:
            raise PasetoException(
                f"{self.protocol.header.decode()} doesn't support implicit assertions"
            )
        self._implicit = implicit
        self._limits = {
            "claims": (max_claims_length, max_claims_depth, max_claims_keys),
            "footer": (max_footer_length, max_footer_depth, max_footer_keys),
        }

    @classmethod
    def local(cls, key: SymmetricKey | KeyRing, **options: Any) -> Parser:
        """A Parser for encrypted tokens. See ``Parser.__init__`` for options."""
        return cls(key, "local", **options)

    @classmethod
    def public(cls, key: AsymmetricPublicKey | KeyRing, **options: Any) -> Parser:
        """A Parser for signed tokens. See ``Parser.__init__`` for options."""
        return cls(key, "public", **options)

    def __repr__(self) -> str:
        return f"<Parser {self.protocol.header.decode()}.{self.purpose}>"

    @property
    def rules(self) -> tuple[Rule, ...]:
        """The rules applied to every token, including the default ``NotExpired``."""
        return self._rules if self.non_expiring else (*self._rules, NotExpired())

    def _check_limits(self, data: bytes, what: str) -> None:
        max_length, max_depth, max_keys = self._limits[what]
        _json.check_limits(
            data,
            what=what,
            max_length=max_length,
            max_depth=max_depth,
            max_keys=max_keys,
        )

    def _check_header(self, token: bytes) -> None:
        version, _, rest = token.partition(b".")
        if version != self.protocol.header:
            raise InvalidVersionException(
                f"this parser only accepts {self.protocol.header.decode()} tokens"
            )
        if rest.partition(b".")[0] != self.purpose.encode():
            raise InvalidPurposeException(
                f"this parser only accepts {self.purpose} tokens"
            )

    def _select_key(self, token: bytes) -> AnyKey:
        if not isinstance(self._key, KeyRing):
            return self._key
        footer = _extract_footer_unsafe(token)  # not yet authenticated
        kid = None
        if footer.startswith(b"{"):
            self._check_limits(footer, "footer")
            kid = _json.loads_object(
                footer, what="footer", unique_keys=self.protocol._unique_json_keys
            ).get("kid")
        if not isinstance(kid, str):
            raise KeyNotFoundException("the token's footer has no kid")
        key = self._key.get(kid)
        if isinstance(key, AsymmetricSecretKey):
            return key.get_public_key()
        return key

    def parse(self, token: str | bytes) -> Token:
        """
        Decrypt or verify ``token`` and apply the rules.

        Raises ``PasetoException`` (or a subclass) on any failure:
        ``InvalidVersionException`` / ``InvalidPurposeException`` for the
        wrong kind of token, ``KeyNotFoundException`` when a key ring has no
        matching key, and ``RuleViolation`` (``PasetoTokenExpired`` for
        expiry) when a rule fails.
        """
        if isinstance(token, str):
            token = token.encode("utf-8")
        self._check_header(token)
        key = self._select_key(token)
        try:
            if self.purpose == "local":
                payload = self.protocol.decrypt(
                    token, key, self._footer, self._implicit
                )
            else:
                payload = self.protocol.verify(token, key, self._footer, self._implicit)
        except PasetoException:
            raise
        except Exception as e:
            raise PasetoException("the token could not be decrypted or verified") from e
        footer = (
            self._footer if self._footer is not None else _extract_footer_unsafe(token)
        )
        self._check_limits(payload, "claims")
        unique_keys = self.protocol._unique_json_keys
        claims = _json.loads_object(payload, what="claims", unique_keys=unique_keys)
        parsed = Token(claims, footer, _unique_keys=unique_keys)
        run_rules(self.rules, parsed)
        return parsed
