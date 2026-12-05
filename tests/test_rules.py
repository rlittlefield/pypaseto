from datetime import datetime, timedelta, timezone

import pytest

from paseto import PasetoTokenExpired, PasetoValidationError, RuleViolation, Token
from paseto.rules import (
    FooterJSON,
    ForAudience,
    IdentifiedBy,
    IssuedBy,
    NotExpired,
    Subject,
    ValidAt,
    run_rules,
)

NOW = datetime(2030, 6, 1, 12, 0, 0, tzinfo=timezone.utc)


def ts(delta_seconds: int) -> str:
    return (NOW + timedelta(seconds=delta_seconds)).isoformat()


def valid_claims(**overrides):
    claims = {"iat": ts(-60), "nbf": ts(-60), "exp": ts(60)}
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not None}


# -- ValidAt / NotExpired ------------------------------------------------------


def test_valid_at_accepts_valid_token():
    ValidAt(now=NOW).check(Token(valid_claims()))


@pytest.mark.parametrize(
    ("claims", "error", "message"),
    [
        (valid_claims(iat=ts(1)), RuleViolation, "issued in the future"),
        (valid_claims(nbf=ts(1)), RuleViolation, "cannot be used yet"),
        (valid_claims(exp=ts(-1)), PasetoTokenExpired, "expired"),
        (valid_claims(iat=None), RuleViolation, "Claim not found: iat"),
        (valid_claims(nbf=None), RuleViolation, "Claim not found: nbf"),
        (valid_claims(exp=None), RuleViolation, "Claim not found: exp"),
        (valid_claims(exp="tomorrow"), RuleViolation, "invalid exp claim"),
        (valid_claims(exp=1893456000), RuleViolation, "must be a string"),
        (valid_claims(exp="2030-06-01t13:00:00Z"), RuleViolation, "invalid exp"),
    ],
)
def test_valid_at_rejects(claims, error, message):
    with pytest.raises(error, match=message):
        ValidAt(now=NOW).check(Token(claims))


def test_valid_at_boundaries_are_inclusive():
    # exp == now, nbf == now and iat == now are all still valid (as in PHP)
    ValidAt(now=NOW).check(Token({"iat": ts(0), "nbf": ts(0), "exp": ts(0)}))


def test_valid_at_requires_nbf_like_php():
    # PHP's Builder doesn't set nbf by default, and PHP's ValidAt rejects that
    with pytest.raises(RuleViolation, match="nbf"):
        ValidAt(now=NOW).check(Token({"iat": ts(-1), "exp": ts(60)}))


def test_leeway_widens_windows():
    skewed = Token({"iat": ts(20), "nbf": ts(20), "exp": ts(-20)})
    with pytest.raises(RuleViolation):
        ValidAt(now=NOW).check(skewed)
    ValidAt(now=NOW, leeway=timedelta(seconds=30)).check(skewed)
    with pytest.raises(RuleViolation):
        ValidAt(now=NOW, leeway=timedelta(seconds=10)).check(skewed)
    NotExpired(now=NOW, leeway=timedelta(seconds=30)).check(skewed)


def test_leeway_never_excuses_a_missing_claim():
    with pytest.raises(RuleViolation, match="exp"):
        NotExpired(now=NOW, leeway=timedelta(days=365)).check(Token({}))


def test_not_expired():
    NotExpired(now=NOW).check(Token({"exp": ts(1)}))
    with pytest.raises(PasetoTokenExpired):
        NotExpired(now=NOW).check(Token({"exp": ts(-1)}))
    with pytest.raises(RuleViolation, match="Claim not found: exp"):
        NotExpired(now=NOW).check(Token({}))


def test_expiry_errors_keep_existing_exception_hierarchy():
    with pytest.raises(PasetoTokenExpired) as info:
        NotExpired(now=NOW).check(Token({"exp": ts(-1)}))
    assert isinstance(info.value, RuleViolation)
    assert isinstance(info.value, PasetoValidationError)


def test_time_rules_default_to_current_time():
    future = (datetime.now(timezone.utc) + timedelta(minutes=5)).isoformat()
    past = (datetime.now(timezone.utc) - timedelta(minutes=5)).isoformat()
    rule = ValidAt()
    rule.check(Token({"iat": past, "nbf": past, "exp": future}))
    with pytest.raises(PasetoTokenExpired):
        rule.check(Token({"iat": past, "nbf": past, "exp": past}))


def test_offsets_compare_as_instants():
    # 14:00+02:00 is 12:00Z: not yet expired at exactly NOW
    NotExpired(now=NOW).check(Token({"exp": "2030-06-01T14:00:00+02:00"}))
    with pytest.raises(PasetoTokenExpired):
        NotExpired(now=NOW).check(Token({"exp": "2030-06-01T13:59:59+02:00"}))


def test_time_rule_argument_checks():
    with pytest.raises(ValueError, match="negative"):
        ValidAt(leeway=timedelta(seconds=-1))
    with pytest.raises(ValueError, match="timezone-aware"):
        NotExpired(now=datetime(2030, 1, 1))


# -- string claims ------------------------------------------------------------


@pytest.mark.parametrize(
    ("rule_cls", "claim"),
    [(IssuedBy, "iss"), (ForAudience, "aud"), (Subject, "sub"), (IdentifiedBy, "jti")],
)
def test_string_rules(rule_cls, claim):
    rule = rule_cls("expected")
    rule.check(Token({claim: "expected"}))
    with pytest.raises(RuleViolation, match="not 'expected' as expected"):
        rule.check(Token({claim: "other"}))
    with pytest.raises(RuleViolation, match=f"Claim not found: {claim}"):
        rule.check(Token({}))
    with pytest.raises(RuleViolation, match="must be a string"):
        rule.check(Token({claim: ["expected"]}))  # e.g. a JWT-style aud list
    with pytest.raises(TypeError):
        rule_cls(123)


def test_string_rules_compare_unicode():
    IssuedBy("José").check(Token({"iss": "José"}))
    with pytest.raises(RuleViolation):
        IssuedBy("José").check(Token({"iss": "Jose"}))


# -- FooterJSON ---------------------------------------------------------------


def test_footer_json_accepts_flat_object():
    FooterJSON().check(Token({}, b'{"kid":"k4.lid.abc","n":1}'))


@pytest.mark.parametrize(
    ("footer", "rule"),
    [
        (b"", FooterJSON()),
        (b"not json", FooterJSON()),
        (b'["a"]', FooterJSON()),  # not an object
        (b'{"a":{"b":1}}', FooterJSON()),  # depth 3 > 2
        (b'{"a":"' + b"x" * 9000 + b'"}', FooterJSON()),
        (b'{"a":1,"b":2,"c":3}', FooterJSON(max_keys=2)),
        (b'{"a":NaN}', FooterJSON()),
    ],
)
def test_footer_json_rejects(footer, rule):
    with pytest.raises(RuleViolation, match="footer is invalid"):
        rule.check(Token({}, footer))


def test_footer_json_depth_is_configurable():
    FooterJSON(max_depth=3).check(Token({}, b'{"a":{"b":1}}'))
    with pytest.raises(ValueError, match="max_depth"):
        FooterJSON(max_depth=0)


# -- custom rules -------------------------------------------------------------


class Broken:
    def check(self, token):
        raise KeyError("boom")


class Picky:
    def check(self, token):
        if token.get("role") != "admin":
            raise RuleViolation("admins only")


def test_custom_rules():
    run_rules((Picky(),), Token({"role": "admin"}))
    with pytest.raises(RuleViolation, match="admins only"):
        run_rules((Picky(),), Token({"role": "user"}))


def test_unexpected_exceptions_in_rules_fail_closed():
    with pytest.raises(RuleViolation, match="boom") as info:
        run_rules((Broken(),), Token({}))
    assert isinstance(info.value.__cause__, KeyError)
