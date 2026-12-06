"""
Validation rules for ``Parser``, mirroring paragonie/paseto's ``Rules``.

A rule is any object with a ``check(token)`` method that raises
``RuleViolation`` when the token isn't acceptable. As in the PHP reference
implementation, a rule fails when the claim it checks is missing.

``Parser`` always adds ``NotExpired()`` unless it was created with
``non_expiring=True``.
"""

from __future__ import annotations

import hmac
from datetime import datetime, timedelta
from typing import Protocol

from . import _time
from .exceptions import PasetoTokenExpired, PasetoValidationError, RuleViolation
from .token import Token

__all__ = [
    "FooterJSON",
    "ForAudience",
    "IdentifiedBy",
    "IssuedBy",
    "NotExpired",
    "Rule",
    "RuleViolation",
    "Subject",
    "ValidAt",
]


class Rule(Protocol):
    """The interface of a validation rule; custom rules needn't subclass it."""

    def check(self, token: Token) -> None:
        """Raise ``RuleViolation`` if ``token`` doesn't satisfy the rule."""
        ...


def run_rules(rules: tuple[Rule, ...], token: Token) -> None:
    """Apply rules in order. Any unexpected exception becomes RuleViolation."""
    for rule in rules:
        try:
            rule.check(token)
        except RuleViolation:
            raise
        except Exception as e:
            raise RuleViolation(str(e) or type(e).__name__) from e


def _required_time(token: Token, name: str) -> datetime:
    try:
        value = token._time_claim(name)
    except PasetoValidationError as e:
        raise RuleViolation(str(e)) from e
    if value is None:
        raise RuleViolation(f"Claim not found: {name}")
    return value


class _TimeRule:
    def __init__(
        self, *, now: datetime | None = None, leeway: timedelta = timedelta(0)
    ) -> None:
        """
        :param now: the time to validate against; defaults to the current
            time *at each check* (unlike PHP, where it's fixed when the rule
            is created). Must be timezone-aware.
        :param leeway: tolerance for clock skew between issuer and verifier.
            Defaults to zero, as in PHP.
        """
        if now is not None:
            _time.check_aware(now, "now")
        if leeway < timedelta(0):
            raise ValueError("leeway must not be negative")
        self._now = now
        self._leeway = leeway

    def _current(self) -> datetime:
        return self._now if self._now is not None else _time.now()

    def _check_expiration(self, token: Token, now: datetime) -> None:
        if _required_time(token, "exp") < now - self._leeway:
            raise PasetoTokenExpired("This token has expired.")


class NotExpired(_TimeRule):
    """The ``exp`` claim must be present and not in the past."""

    def check(self, token: Token) -> None:
        self._check_expiration(token, self._current())


class ValidAt(_TimeRule):
    """
    ``iat`` and ``nbf`` must not be in the future and ``exp`` must not be in
    the past. All three must be present, as in paragonie/paseto: tokens
    without ``nbf`` (including PHP's defaults) fail this rule, so use
    ``NotExpired`` for those.
    """

    def check(self, token: Token) -> None:
        now = self._current()
        if _required_time(token, "iat") > now + self._leeway:
            raise RuleViolation("This token was issued in the future.")
        if _required_time(token, "nbf") > now + self._leeway:
            raise RuleViolation("This token cannot be used yet.")
        self._check_expiration(token, now)


class _ClaimEquals:
    _claim: str = ""
    _description: str = ""

    def __init__(self, expected: str) -> None:
        if not isinstance(expected, str):
            raise TypeError(f"expected {self._claim} must be a string")
        self._expected = expected

    def check(self, token: Token) -> None:
        if self._claim not in token:
            raise RuleViolation(f"Claim not found: {self._claim}")
        actual = token.get(self._claim)
        if not isinstance(actual, str):
            raise RuleViolation(f"the {self._claim} claim must be a string")
        if not hmac.compare_digest(
            self._expected.encode("utf-8"), actual.encode("utf-8")
        ):
            raise RuleViolation(
                f"This token's {self._description} is {actual!r}, "
                f"not {self._expected!r} as expected."
            )


class IssuedBy(_ClaimEquals):
    """The ``iss`` claim must equal the given issuer."""

    _claim, _description = "iss", "issuer"


class ForAudience(_ClaimEquals):
    """The ``aud`` claim must equal the given audience (a single string)."""

    _claim, _description = "aud", "audience"


class Subject(_ClaimEquals):
    """The ``sub`` claim must equal the given subject."""

    _claim, _description = "sub", "subject"


class IdentifiedBy(_ClaimEquals):
    """The ``jti`` claim must equal the given token identifier."""

    _claim, _description = "jti", "identifier"


class FooterJSON:
    """
    The footer must be a JSON object within the given limits. The defaults
    match paragonie/paseto: depth 2 (a flat object), 8 KiB and 512 keys.
    """

    def __init__(
        self, max_depth: int = 2, max_length: int = 8192, max_keys: int = 512
    ) -> None:
        if max_depth < 1:
            raise ValueError("max_depth must be at least 1")
        self._max_depth = max_depth
        self._max_length = max_length
        self._max_keys = max_keys

    def check(self, token: Token) -> None:
        try:
            token.footer_json(
                max_length=self._max_length,
                max_depth=self._max_depth,
                max_keys=self._max_keys,
            )
        except Exception as e:
            raise RuleViolation(f"The JSON-encoded footer is invalid: {e}") from e
