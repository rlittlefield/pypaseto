import json
import warnings
from datetime import datetime, timedelta, timezone

import pytest

import paseto
from paseto import (
    Builder,
    InvalidPurposeException,
    InvalidVersionException,
    KeyNotFoundException,
    KeyRing,
    Parser,
    PasetoException,
    PasetoTokenExpired,
    RuleViolation,
)
from paseto.keys.asymmetric_key import AsymmetricSecretKey
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v2 import ProtocolVersion2
from paseto.protocols.v3 import ProtocolVersion3
from paseto.protocols.v4 import ProtocolVersion4
from paseto.rules import ForAudience, IssuedBy, ValidAt

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    from paseto.experimental.v5 import ProtocolVersion5
    from paseto.experimental.v6 import ProtocolVersion6

PROTOCOLS = [ProtocolVersion3, ProtocolVersion4, ProtocolVersion5, ProtocolVersion6]


def keys_for(protocol, purpose):
    if purpose == "local":
        key = SymmetricKey.generate(protocol)
        return key, key
    secret = AsymmetricSecretKey.generate(protocol)
    return secret, secret.get_public_key()


def builder_and_parser(protocol=ProtocolVersion4, purpose="local", **parser_options):
    build_key, parse_key = keys_for(protocol, purpose)
    return Builder(build_key, purpose), Parser(parse_key, purpose, **parser_options)


@pytest.mark.parametrize("purpose", ["local", "public"])
@pytest.mark.parametrize("protocol", PROTOCOLS, ids=lambda p: p.header.decode())
def test_round_trip(protocol, purpose):
    builder, parser = builder_and_parser(
        protocol,
        purpose,
        rules=[ValidAt(), IssuedBy("auth.example"), ForAudience("api.example")],
        footer=b'{"kid":"key-1"}',
        implicit_assertions={"tenant": "acme/eu"},
    )
    token = (
        builder.with_issuer("auth.example")
        .with_audience("api.example")
        .with_subject("user-1")
        .with_jti("abc")
        .with_issued_at()
        .with_not_before()
        .with_expiration(timedelta(minutes=5))
        .with_claims({"role": "admin", "nested": {"a": [1, 2]}})
        .with_footer({"kid": "key-1"})
        .with_implicit_assertions({"tenant": "acme/eu"})
        .encode()
    )
    assert token.startswith(f"{protocol.header.decode()}.{purpose}.")
    parsed = parser.parse(token)
    assert parsed.issuer == "auth.example"
    assert parsed.audience == "api.example"
    assert parsed.subject == "user-1"
    assert parsed.jti == "abc"
    assert parsed.get("role") == "admin"
    assert parsed.claims["nested"] == {"a": [1, 2]}
    assert parsed.footer == b'{"kid":"key-1"}'
    assert parsed.footer_json() == {"kid": "key-1"}
    assert parsed.issued_at <= parsed.not_before < parsed.expiration


def test_v2_round_trip_warns():
    with pytest.warns(DeprecationWarning):
        key = SymmetricKey.generate(ProtocolVersion2)
        token = Builder.local(key).with_subject("x").encode()
        assert Parser.local(key).parse(token).subject == "x"


# -- Builder ------------------------------------------------------------------


def test_default_expiration_is_one_hour(monkeypatch):
    fixed = datetime(2030, 1, 1, tzinfo=timezone.utc)
    monkeypatch.setattr(paseto._time, "now", lambda: fixed)
    builder, parser = builder_and_parser(non_expiring=True)
    claims = parser.parse(builder.encode()).claims
    assert claims == {"exp": "2030-01-01T01:00:00+00:00"}


def test_non_expiring_builder_omits_exp():
    key = SymmetricKey.generate(ProtocolVersion4)
    token = Builder.local(key, non_expiring=True).encode()
    assert Parser.local(key, non_expiring=True).parse(token).claims == {}


def test_explicit_exp_wins_over_default():
    key = SymmetricKey.generate(ProtocolVersion4)
    token = Builder.local(key).with_expiration(timedelta(days=2)).encode()
    exp = Parser.local(key).parse(token).expiration
    assert exp - datetime.now(timezone.utc) > timedelta(days=1)


def test_builder_is_immutable_and_reusable(monkeypatch):
    key = SymmetricKey.generate(ProtocolVersion4)
    base = Builder.local(key).with_issuer("auth").with_issued_at()
    alice = base.with_subject("alice")
    assert "sub" not in base.claims
    assert alice.claims["sub"] == "alice"
    assert base.without_claim("iss").claims.keys() == {"iat"}

    # timedeltas resolve when encode() runs, not when they're set
    times = iter(
        [
            datetime(2030, 1, 1, tzinfo=timezone.utc),
            datetime(2031, 1, 1, tzinfo=timezone.utc),
        ]
    )
    monkeypatch.setattr(paseto._time, "now", lambda: next(times))
    parser = Parser.local(key, non_expiring=True)
    first = parser.parse(alice.encode()).get("iat")
    second = parser.parse(alice.encode()).get("iat")
    assert (first, second) == ("2030-01-01T00:00:00+00:00", "2031-01-01T00:00:00+00:00")


def test_datetime_claims_are_formatted_like_php():
    key = SymmetricKey.generate(ProtocolVersion4)
    when = datetime(2099, 1, 1, 2, 3, 4, 999999, tzinfo=timezone(timedelta(hours=2)))
    token = Builder.local(key).with_expiration(when).encode()
    assert Parser.local(key).parse(token).get("exp") == "2099-01-01T00:03:04+00:00"


@pytest.mark.parametrize(
    ("name", "value", "error"),
    [
        ("iss", 1, TypeError),
        ("aud", ["a", "b"], TypeError),
        ("exp", 1893456000, TypeError),
        ("exp", "2099-01-01", ValueError),
        ("nbf", "2099-01-01 00:00:00Z", ValueError),
        ("iat", datetime(2030, 1, 1), ValueError),
    ],
)
def test_registered_claims_are_type_checked(name, value, error):
    builder = Builder.local(SymmetricKey.generate(ProtocolVersion4))
    with pytest.raises(error):
        builder.with_claim(name, value)
    with pytest.raises(error):
        builder.with_claims({name: value})


def test_builder_copies_claim_values():
    key = SymmetricKey.generate(ProtocolVersion4)
    roles = ["user"]
    builder = Builder.local(key).with_claim("roles", roles)
    roles.append("admin")
    assert builder.claims["roles"] == ["user"]


@pytest.mark.parametrize(
    "footer",
    [
        {"kid": "k4.local.cHFyc3R1dnd4eXp7fH1-f4CBgoOEhYaHiImKi4yNjo8"},
        {
            "wpk": "k3.secret.cHFyc3R1dnd4eXp7fH1-f4CBgoOEhYaHiImKi4yNjo-QkZKTlJWWl5iZmpucnZ6f"
        },
        {
            "wpk": "k3.public.AnBxcnN0dXZ3eHl6e3x9fn-AgYKDhIWGh4iJiouMjY6PkJGSk5SVlpeYmZqbnJ2enw"
        },
        {"wpk": "k4.local-pw.abc"},
        {"wpk": "k4.secret-pw.abc"},
        '{"kid":"k4.secret.abc"}',
        b'{"wpk":"k2.local.abc"}',
    ],
)
def test_footer_rejects_paserks_that_disclose_keys(footer):
    builder = Builder.local(SymmetricKey.generate(ProtocolVersion4))
    with pytest.raises(PasetoException, match="must never be put in a footer"):
        builder.with_footer(footer)


@pytest.mark.parametrize(
    "footer",
    [
        {"kid": "k4.lid.iVtYQDjr5gEijCSjJC3fQaJm7nCeQSeaty0Jixy8dbsk"},
        {"kid": "k4.pid.9ShR3xc8-qVJ_di0tc9nx0IDIqbatdeM2mqLFBJsKRHs"},
        {"wpk": "k4.local-wrap.pie.abc"},
        {"wpk": "k4.seal.abc"},
        "plain text footer",
        b"\x00binary",
    ],
)
def test_footer_allows_safe_values(footer):
    Builder.local(SymmetricKey.generate(ProtocolVersion4)).with_footer(footer)


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
def test_implicit_assertions_need_v3_or_newer():
    key = SymmetricKey.generate(ProtocolVersion2)
    with pytest.raises(PasetoException, match="implicit assertions"):
        Builder.local(key).with_implicit_assertions({"a": "b"})
    with pytest.raises(PasetoException, match="implicit assertions"):
        Parser.local(key, implicit_assertions=b"x")
    # empty assertions are fine everywhere
    Builder.local(key).with_implicit_assertions({})


def test_wrong_key_types_rejected():
    local = SymmetricKey.generate(ProtocolVersion4)
    secret = AsymmetricSecretKey.generate(ProtocolVersion4)
    with pytest.raises(InvalidPurposeException):
        Builder.local(secret)
    with pytest.raises(InvalidPurposeException):
        Builder.public(local)
    with pytest.raises(InvalidPurposeException):
        Builder.public(secret.get_public_key())
    with pytest.raises(InvalidPurposeException):
        Parser.local(secret.get_public_key())
    with pytest.raises(InvalidPurposeException, match="get_public_key"):
        Parser.public(secret)
    with pytest.raises(ValueError, match="purpose"):
        Builder(local, "secret")


# -- Parser -------------------------------------------------------------------


def test_parser_rejects_other_versions_and_purposes_before_crypto():
    v4_key = SymmetricKey.generate(ProtocolVersion4)
    v3_key = SymmetricKey.generate(ProtocolVersion3)
    secret = AsymmetricSecretKey.generate(ProtocolVersion4)
    with pytest.raises(InvalidVersionException, match="only accepts v4"):
        Parser.local(v4_key).parse(Builder.local(v3_key).encode())
    with pytest.raises(InvalidPurposeException, match="only accepts local"):
        Parser.local(v4_key).parse(Builder.public(secret).encode())
    with pytest.raises(InvalidVersionException):
        Parser.local(v4_key).parse("garbage")


def test_parser_rejects_missing_exp_by_default():
    key = SymmetricKey.generate(ProtocolVersion4)
    token = Builder.local(key, non_expiring=True).encode()
    with pytest.raises(RuleViolation, match="Claim not found: exp"):
        Parser.local(key).parse(token)
    assert Parser.local(key, non_expiring=True).parse(token).claims == {}


def test_parser_rejects_expired_tokens():
    key = SymmetricKey.generate(ProtocolVersion4)
    token = Builder.local(key).with_expiration(timedelta(seconds=-1)).encode()
    with pytest.raises(PasetoTokenExpired):
        Parser.local(key).parse(token)


def test_parser_rules_include_default_not_expired():
    key = SymmetricKey.generate(ProtocolVersion4)
    rule = IssuedBy("x")
    assert Parser.local(key, rules=[rule]).rules[0] is rule
    assert len(Parser.local(key, rules=[rule]).rules) == 2
    assert Parser.local(key, rules=[rule], non_expiring=True).rules == (rule,)


def test_expected_footer():
    builder, _ = builder_and_parser()
    key = builder._key
    token = builder.with_footer("expected").encode()
    assert Parser.local(key, footer="expected").parse(token).footer == b"expected"
    with pytest.raises(PasetoException):
        Parser.local(key, footer="other").parse(token)


def test_implicit_assertions_must_match():
    builder, _ = builder_and_parser()
    key = builder._key
    token = builder.with_implicit_assertions({"user": "1"}).encode()
    Parser.local(key, implicit_assertions={"user": "1"}).parse(token)
    Parser.local(key, implicit_assertions=b'{"user":"1"}').parse(token)
    for wrong in ({"user": "2"}, None, b'{"user": "1"}'):
        with pytest.raises(PasetoException):
            Parser.local(key, implicit_assertions=wrong).parse(token)


def test_tampered_token_rejected():
    builder, parser = builder_and_parser(purpose="public")
    token = builder.encode()
    tampered = token[:-2] + ("A" if token[-2] != "A" else "B") + token[-1]
    with pytest.raises(PasetoException):
        parser.parse(tampered)


@pytest.mark.parametrize(
    "payload", [b"[1,2]", b'"x"', b"not json", b'{"a":NaN}', b"\xff"]
)
def test_claims_must_be_a_json_object(payload):
    key = SymmetricKey.generate(ProtocolVersion4)
    token = ProtocolVersion4.encrypt(payload, key).decode()
    with pytest.raises(PasetoException, match="claims"):
        Parser.local(key, non_expiring=True).parse(token)


def test_claims_limits():
    key = SymmetricKey.generate(ProtocolVersion4)
    token = (
        Builder.local(key, non_expiring=True)
        .with_claims({"a": {"b": {"c": 1}}, "d": "x" * 100})
        .encode()
    )
    Parser.local(key, non_expiring=True).parse(token)
    for options, message in [
        ({"max_claims_depth": 3}, "nested too deeply"),
        ({"max_claims_keys": 3}, "too many keys"),
        ({"max_claims_length": 50}, "too long"),
    ]:
        with pytest.raises(PasetoException, match=message):
            Parser.local(key, non_expiring=True, **options).parse(token)


def test_deeply_nested_claims_fail_cleanly():
    key = SymmetricKey.generate(ProtocolVersion4)
    payload = b'{"a":' + b"[" * 100_000 + b"]" * 100_000 + b"}"
    token = ProtocolVersion4.encrypt(payload, key).decode()
    with pytest.raises(PasetoException, match="nested too deeply"):
        Parser.local(key, non_expiring=True).parse(token)


def test_default_claims_depth_matches_php_json_decode():
    key = SymmetricKey.generate(ProtocolVersion4)
    parser = Parser.local(key, non_expiring=True)
    ok = b"[" * 510 + b"]" * 510  # depth 511, plus the object: 512
    too_deep = b"[" * 511 + b"]" * 511
    for inner, accepted in ((ok, True), (too_deep, False)):
        token = ProtocolVersion4.encrypt(b'{"a":' + inner + b"}", key).decode()
        if accepted:
            assert parser.parse(token).claims
        else:
            with pytest.raises(PasetoException, match="nested too deeply"):
                parser.parse(token)


def test_legacy_create_tokens_parse_with_parser():
    key = SymmetricKey.generate(ProtocolVersion4)
    token = paseto.create(key, {"sub": "x"}, exp_seconds=60, footer={"kid": "a"})
    parsed = Parser.local(key).parse(token)
    assert parsed.subject == "x"
    assert json.loads(parsed.footer) == {"kid": "a"}


def test_parser_tokens_parse_with_legacy_parse():
    key = SymmetricKey.generate(ProtocolVersion4)
    token = Builder.local(key).with_subject("x").encode()
    assert paseto.parse(key, token)["message"]["sub"] == "x"


def test_token_accessors_validate_types():
    key = SymmetricKey.generate(ProtocolVersion4)
    token = ProtocolVersion4.encrypt(b'{"iss":5,"exp":"soon"}', key).decode()
    parsed = Parser.local(key, non_expiring=True).parse(token)
    with pytest.raises(paseto.PasetoValidationError):
        _ = parsed.issuer
    with pytest.raises(paseto.PasetoValidationError):
        _ = parsed.expiration
    assert parsed.subject is None
    assert "iss" in parsed and "sub" not in parsed
    assert repr(parsed) == "<Token claims=['exp', 'iss']>"


def test_token_claims_are_copies():
    builder, parser = builder_and_parser()
    parsed = parser.parse(builder.with_claim("roles", ["a"]).encode())
    parsed.claims["roles"].append("b")
    parsed.get("roles").append("c")
    assert parsed.get("roles") == ["a"]


# -- key rings ----------------------------------------------------------------


@pytest.mark.parametrize("purpose", ["local", "public"])
def test_key_ring_round_trip(purpose):
    old_build, _ = keys_for(ProtocolVersion4, purpose)
    new_build, _ = keys_for(ProtocolVersion4, purpose)
    ring = KeyRing(ProtocolVersion4, purpose, {"2025": old_build, "2026": new_build})
    for kid in ("2025", "2026"):
        token = (
            Builder(ring, purpose).with_footer({"kid": kid}).with_subject(kid).encode()
        )
        assert Parser(ring, purpose).parse(token).subject == kid
        # a single-key parser for the other key must fail
        other = old_build if kid == "2026" else new_build
        other_parse = other.get_public_key() if purpose == "public" else other
        with pytest.raises(PasetoException):
            Parser(other_parse, purpose).parse(token)


def test_verify_only_public_ring():
    secret = AsymmetricSecretKey.generate(ProtocolVersion4)
    token = Builder.public(secret).with_footer({"kid": "a"}).encode()
    ring = KeyRing.public(ProtocolVersion4, {"a": secret.get_public_key()})
    Parser.public(ring).parse(token)
    with pytest.raises(InvalidPurposeException, match="can't sign"):
        Builder.public(ring).with_footer({"kid": "a"}).encode()


@pytest.mark.parametrize(
    "footer", [None, "kid=a", {"key": "a"}, {"kid": 1}, {"kid": "missing"}]
)
def test_key_ring_fails_closed_without_a_matching_kid(footer):
    key = SymmetricKey.generate(ProtocolVersion4)
    ring = KeyRing.local(ProtocolVersion4, {"a": key})
    builder = Builder.local(key)
    if footer is not None:
        builder = builder.with_footer(footer)
    token = builder.encode()
    with pytest.raises(KeyNotFoundException):
        Parser.local(ring).parse(token)
    with pytest.raises(KeyNotFoundException):
        Builder.local(ring).with_footer(footer or "").encode()


def test_key_ring_footer_limits_apply_before_decoding():
    key = SymmetricKey.generate(ProtocolVersion4)
    ring = KeyRing.local(ProtocolVersion4, {"a": key})
    deep = Builder.local(key).with_footer({"kid": "a", "x": {"y": 1}}).encode()
    with pytest.raises(PasetoException, match="nested too deeply"):
        Parser.local(ring).parse(deep)
    Parser.local(ring, max_footer_depth=3).parse(deep)
    long = Builder.local(key).with_footer({"kid": "a", "x": "y" * 9000}).encode()
    with pytest.raises(PasetoException, match="too long"):
        Parser.local(ring).parse(long)


def test_key_ring_purpose_must_match():
    ring = KeyRing.local(ProtocolVersion4)
    with pytest.raises(InvalidPurposeException):
        Builder.public(ring)
    with pytest.raises(InvalidPurposeException):
        Parser.public(ring)


def test_string_timestamps_are_kept_verbatim():
    key = SymmetricKey.generate(ProtocolVersion4)
    token = Builder.local(key).with_claims({"exp": "2099-01-01T00:00:00.5Z"}).encode()
    parsed = Parser.local(key).parse(token.encode())  # bytes tokens work too
    assert parsed.get("exp") == "2099-01-01T00:00:00.5Z"


def test_builder_argument_types():
    builder = Builder.local(SymmetricKey.generate(ProtocolVersion4))
    with pytest.raises(TypeError):
        builder.with_claim(1, "x")
    with pytest.raises(TypeError):
        builder.with_footer(123)
    with pytest.raises(TypeError):
        builder.with_implicit_assertions("not bytes")
    assert repr(builder.with_subject("s")) == "<Builder v4.local claims=['sub']>"


def test_non_json_footer_starting_with_brace_is_allowed():
    key = SymmetricKey.generate(ProtocolVersion4)
    token = Builder.local(key).with_footer("{not json").encode()
    assert Parser.local(key).parse(token).footer == b"{not json"
    ring = KeyRing.local(ProtocolVersion4, {"a": key})
    with pytest.raises(PasetoException, match="footer is not valid JSON"):
        Parser.local(ring).parse(token)


def test_unexpected_crypto_errors_are_wrapped(monkeypatch):
    key = SymmetricKey.generate(ProtocolVersion4)
    token = Builder.local(key).encode()

    def explode(*args, **kwargs):
        raise ValueError("raw library error")

    monkeypatch.setattr(ProtocolVersion4, "decrypt", explode)
    with pytest.raises(PasetoException, match="could not be decrypted") as info:
        Parser.local(key).parse(token)
    assert isinstance(info.value.__cause__, ValueError)


def test_implicit_assertions_as_bytes():
    key = SymmetricKey.generate(ProtocolVersion4)
    token = Builder.local(key).with_implicit_assertions(b"tenant").encode()
    assert Parser.local(key, implicit_assertions=b"tenant").parse(token)
    with pytest.raises(PasetoException):
        Parser.local(key, implicit_assertions=b"other").parse(token)


def test_parser_purpose_and_repr():
    key = SymmetricKey.generate(ProtocolVersion4)
    with pytest.raises(ValueError, match="'local' or 'public'"):
        Parser(key, "secret")
    assert repr(Parser.local(key)) == "<Parser v4.local>"


def test_claims_limits_can_be_turned_off():
    key = SymmetricKey.generate(ProtocolVersion4)
    nested = 0
    for _ in range(600):  # deeper than the default limit, 512
        nested = [nested]
    payload = json.dumps({"a": nested}).encode()
    token = ProtocolVersion4.encrypt(payload, key)
    with pytest.raises(PasetoException, match="nested too deeply"):
        Parser.local(key, non_expiring=True).parse(token)
    assert "a" in Parser.local(key, non_expiring=True, max_claims_depth=None).parse(
        token
    )
