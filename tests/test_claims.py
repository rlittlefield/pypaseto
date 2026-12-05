from datetime import datetime, timedelta, timezone

import pytest

import paseto
from paseto.exceptions import PasetoTokenExpired, PasetoValidationError
from paseto.protocols.v4 import ProtocolVersion4


@pytest.fixture
def key():
    return ProtocolVersion4.generate_symmetric_key()


def _iso(delta: timedelta) -> str:
    return (datetime.now(timezone.utc) + delta).isoformat()


def test_exp_seconds_sets_rfc3339_utc(key):
    token = paseto.create(key=key, claims={}, exp_seconds=300)
    exp = paseto.parse(key, token)["message"]["exp"]
    assert exp.endswith("+00:00")
    when = datetime.fromisoformat(exp)
    remaining = when - datetime.now(timezone.utc)
    assert timedelta(seconds=290) < remaining <= timedelta(seconds=300)


def test_create_does_not_mutate_claims(key):
    claims = {"sub": "me"}
    paseto.create(key=key, claims=claims, exp_seconds=10)
    assert claims == {"sub": "me"}


def test_expired_token_rejected(key):
    token = paseto.create(key=key, claims={"exp": _iso(-timedelta(seconds=1))})
    with pytest.raises(PasetoTokenExpired):
        paseto.parse(key, token)


@pytest.mark.parametrize(
    "exp",
    [
        "2999-01-01T00:00:00+00:00",
        "2999-01-01T00:00:00Z",
        "2999-01-01T00:00:00.123456-05:00",
        "2999-01-01T00:00:00",  # naive: treated as UTC
    ],
)
def test_exp_formats_accepted(key, exp):
    token = paseto.create(key=key, claims={"exp": exp})
    assert paseto.parse(key, token)["message"]["exp"] == exp


@pytest.mark.parametrize("exp", ["not a date", 12345, None])
def test_invalid_exp_rejected(key, exp):
    token = paseto.create(key=key, claims={"exp": exp})
    with pytest.raises(PasetoValidationError):
        paseto.parse(key, token)


def test_skip_validation_on_expired(key):
    token = paseto.create(key=key, claims={"exp": _iso(-timedelta(days=1))})
    assert paseto.parse(key, token, validate=False)["message"]["exp"]


def test_required_claims(key):
    token = paseto.create(key=key, claims={"a": 1})
    assert paseto.parse(key, token, required_claims=["a"])
    with pytest.raises(PasetoValidationError, match="required claims missing"):
        paseto.parse(key, token, required_claims=["a", "exp"])


def test_unknown_rule_rejected(key):
    token = paseto.create(key=key, claims={})
    with pytest.raises(ValueError, match="unknown rules"):
        paseto.parse(key, token, rules=["nbf"])
