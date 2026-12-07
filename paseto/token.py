"""The result of a successful ``Parser.parse()``."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from . import _json, _time
from .exceptions import PasetoValidationError

__all__ = ["Token"]

_SCALARS = (str, int, float, bool, type(None))


def _copy(value: Any) -> Any:
    # Claims are decoded JSON, so a JSON round trip copies them exactly; it
    # also handles any depth the Parser accepts, which deepcopy doesn't.
    if isinstance(value, _SCALARS):
        return value
    return json.loads(json.dumps(value))


class Token:
    """
    A token that has been decrypted or verified, with its claims and footer.

    Everything here has been authenticated. Accessors return copies, so a
    Token can't be modified after parsing.

    The registered-claim accessors return ``None`` when the claim is absent
    and raise ``PasetoValidationError`` when it's present with the wrong type
    or format.
    """

    __slots__ = ("_claims", "_footer", "_unique_keys")

    def __init__(
        self,
        claims: dict[str, Any],
        footer: bytes = b"",
        *,
        _unique_keys: bool = False,
    ) -> None:
        self._claims = claims
        self._footer = footer
        self._unique_keys = _unique_keys

    def __repr__(self) -> str:
        # claim values can be sensitive; show only their names
        return f"<Token claims={sorted(self._claims)!r}>"

    @property
    def claims(self) -> dict[str, Any]:
        """A copy of all claims."""
        return _copy(self._claims)

    @property
    def footer(self) -> bytes:
        """The footer, exactly as authenticated (``b""`` if there is none)."""
        return self._footer

    def get(self, claim: str, default: Any = None) -> Any:
        """A copy of one claim's value, or ``default`` if it's absent."""
        return _copy(self._claims.get(claim, default))

    def __contains__(self, claim: object) -> bool:
        return claim in self._claims

    def footer_json(
        self,
        *,
        max_length: int | None = 8192,
        max_depth: int | None = 2,
        max_keys: int | None = 512,
    ) -> dict[str, Any]:
        """
        Decode the footer as a JSON object, checking size limits first.

        The defaults match paragonie/paseto's ``FooterJSON`` rule: at most
        8 KiB, a flat object (depth 2) and 512 keys.
        """
        if not self._footer:
            raise PasetoValidationError("the token has no footer")
        _json.check_limits(
            self._footer,
            what="footer",
            max_length=max_length,
            max_depth=max_depth,
            max_keys=max_keys,
        )
        return _json.loads_object(
            self._footer, what="footer", unique_keys=self._unique_keys
        )

    def _string_claim(self, name: str) -> str | None:
        value = self._claims.get(name)
        if value is None:
            return None
        if not isinstance(value, str):
            raise PasetoValidationError(f"the {name} claim must be a string")
        return value

    def _time_claim(self, name: str) -> datetime | None:
        value = self._string_claim(name)
        if value is None:
            return None
        try:
            return _time.parse(value)
        except ValueError as e:
            raise PasetoValidationError(f"invalid {name} claim: {e}") from e

    @property
    def issuer(self) -> str | None:
        """The ``iss`` claim."""
        return self._string_claim("iss")

    @property
    def subject(self) -> str | None:
        """The ``sub`` claim."""
        return self._string_claim("sub")

    @property
    def audience(self) -> str | None:
        """The ``aud`` claim."""
        return self._string_claim("aud")

    @property
    def jti(self) -> str | None:
        """The ``jti`` (token identifier) claim."""
        return self._string_claim("jti")

    @property
    def expiration(self) -> datetime | None:
        """The ``exp`` claim, as an aware datetime."""
        return self._time_claim("exp")

    @property
    def not_before(self) -> datetime | None:
        """The ``nbf`` claim, as an aware datetime."""
        return self._time_claim("nbf")

    @property
    def issued_at(self) -> datetime | None:
        """The ``iat`` claim, as an aware datetime."""
        return self._time_claim("iat")
