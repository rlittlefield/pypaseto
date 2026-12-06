from datetime import datetime, timedelta, timezone

import pytest

import paseto
from paseto.exceptions import (
    InvalidPurposeException,
    PasetoTokenExpired,
    PasetoValidationError,
)
from paseto.keys.asymmetric_key import AsymmetricSecretKey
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


def test_empty_rules_never_skip_expiry(key):
    token = paseto.create(key=key, claims={"exp": _iso(-timedelta(seconds=1))})
    with pytest.raises(PasetoTokenExpired):  # an empty list means the defaults
        paseto.parse(key, token, rules=[])
    # an empty iterator is truthy, so it can't be recognized as "no rules given"
    with pytest.raises(ValueError, match="validate=False"):
        paseto.parse(key, token, rules=iter([]))


def test_token_can_be_bytes(key):
    token = paseto.create(key=key, claims={"a": 1})
    assert paseto.parse(key, token.encode())["message"] == {"a": 1}


def test_key_and_purpose_checked(key):
    secret = AsymmetricSecretKey.generate()
    for good_key, wrong_purpose in ((key, "public"), (secret, "local")):
        token = paseto.create(key=good_key, claims={})
        with pytest.raises(InvalidPurposeException):
            paseto.create(key=good_key, claims={}, purpose=wrong_purpose)
        with pytest.raises(InvalidPurposeException):
            paseto.parse(good_key, token, purpose=wrong_purpose)
    for bad_key, message in ((None, "key is required"), (b"raw bytes", "invalid key")):
        with pytest.raises(ValueError, match=message):
            paseto.create(key=bad_key, claims={})
        with pytest.raises(ValueError, match=message):
            paseto.parse(bad_key, "v4.local.AAAA")
