"""PASERK wrap (pie), password wrap (PBKW) and seal (PKE)."""

import json
import warnings
from pathlib import Path

import pytest

from paseto import Builder, paserk
from paseto.exceptions import InvalidVersionException, PasetoException
from paseto.experimental.v5 import ProtocolVersion5
from paseto.experimental.v6 import ProtocolVersion6
from paseto.keys.asymmetric_key import AsymmetricPublicKey, AsymmetricSecretKey
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v2 import ProtocolVersion2
from paseto.protocols.v3 import ProtocolVersion3
from paseto.protocols.v4 import ProtocolVersion4

VECTORS = Path(__file__).parent / "paserk_vectors"
PROTOCOLS = {
    "k2": ProtocolVersion2,
    "k3": ProtocolVersion3,
    "k4": ProtocolVersion4,
    "k5": ProtocolVersion5,
    "k6": ProtocolVersion6,
}
# Cheap Argon2id / PBKDF2 settings for the tests that don't use vectors.
FAST = {"memlimit": 8192 * 1024, "opslimit": 1, "iterations": 1000}


def load(kind):
    for path in sorted(VECTORS.glob(f"*.{kind}.json")):
        version = path.name.split(".")[0]
        for case in json.loads(path.read_text())["tests"]:
            yield pytest.param(version, case, id=case["name"])


def key_bytes(value):
    try:
        return bytes.fromhex(value)
    except ValueError:
        return value.encode()  # PEM


def raw(key):
    return key.key if isinstance(key, SymmetricKey) else key.raw_bytes()


def generate(cls, protocol):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)
        return cls.generate(protocol=protocol)


def check_failure(case, open_):
    if case.get("comment") == "Valid PASERK of the wrong type.":
        # unwrap() and password_unwrap() open both types; the class of the key
        # they return tells them apart
        other = AsymmetricSecretKey if ".local" in case["name"] else SymmetricKey
        assert type(open_()) is other
        return
    with pytest.raises(PasetoException):
        open_()


ignore_v2 = pytest.mark.filterwarnings("ignore::DeprecationWarning")


# -- official vectors -----------------------------------------------------------


@ignore_v2
@pytest.mark.parametrize(
    ("version", "case"), [*load("local-wrap.pie"), *load("secret-wrap.pie")]
)
def test_wrap_vectors(version, case):
    protocol = PROTOCOLS[version]
    wrapping_key = SymmetricKey(bytes.fromhex(case["wrapping-key"]), protocol)
    if case["expect-fail"]:
        check_failure(case, lambda: paserk.unwrap(case["paserk"], wrapping_key))
        return
    expected = bytes.fromhex(case["unwrapped"])
    if version == "k3" and case["name"].startswith("k3.secret") and not any(expected):
        # A zero scalar isn't a valid P-384 secret key. paserk-php returns
        # the raw bytes; we refuse to build an unusable key.
        with pytest.raises(PasetoException, match="Invalid v3 secret key"):
            paserk.unwrap(case["paserk"], wrapping_key)
        return
    key = paserk.unwrap(case["paserk"], wrapping_key)
    assert raw(key) == expected
    # and our own wrapping round-trips (it's randomized, so not byte-equal)
    assert raw(paserk.unwrap(paserk.wrap(key, wrapping_key), wrapping_key)) == raw(key)


@ignore_v2
@pytest.mark.parametrize(("version", "case"), [*load("local-pw"), *load("secret-pw")])
def test_password_vectors(version, case):
    protocol = PROTOCOLS[version]
    # the hex string itself is the password, as in paserk-php's tests
    password = case["password"]
    if case["expect-fail"]:
        check_failure(
            case, lambda: paserk.password_unwrap(case["paserk"], password, protocol)
        )
        return
    key = paserk.password_unwrap(case["paserk"], password, protocol)
    assert raw(key) == bytes.fromhex(case["unwrapped"])
    # round trip with cheap settings; the vector already covered its own
    rewrapped = paserk.password_wrap(key, password, **FAST)
    assert raw(paserk.password_unwrap(rewrapped, password, protocol)) == raw(key)


@ignore_v2
@pytest.mark.parametrize(("version", "case"), list(load("seal")))
def test_seal_vectors(version, case):
    protocol = PROTOCOLS[version]

    def secret_key():
        return AsymmetricSecretKey(key_bytes(case["sealing-secret-key"]), protocol)

    if case["expect-fail"]:
        # (one wrong-version case gives a key of the other version too)
        with pytest.raises(PasetoException):
            paserk.unseal(case["paserk"], secret_key())
        return
    secret_key = secret_key()
    public_key = AsymmetricPublicKey(key_bytes(case["sealing-public-key"]), protocol)
    assert raw(secret_key.get_public_key()) == raw(public_key)
    key = paserk.unseal(case["paserk"], secret_key)
    assert key.key == bytes.fromhex(case["unsealed"])
    assert paserk.unseal(paserk.seal(key, public_key), secret_key).key == key.key


def test_every_vector_file_is_used():
    used = {"local-wrap.pie", "secret-wrap.pie", "local-pw", "secret-pw", "seal"}
    for path in VECTORS.glob("*.json"):
        kind = path.name.split(".", 1)[1].removesuffix(".json")
        if kind in used:
            assert any(True for _ in load(kind))


# -- round trips and checks -----------------------------------------------------


@ignore_v2
@pytest.mark.parametrize(
    "protocol", [ProtocolVersion2, ProtocolVersion3, ProtocolVersion4]
)
def test_round_trips(protocol):
    local = generate(SymmetricKey, protocol)
    secret = generate(AsymmetricSecretKey, protocol)
    wrapping = generate(SymmetricKey, protocol)
    v = {ProtocolVersion2: "k2", ProtocolVersion3: "k3", ProtocolVersion4: "k4"}[
        protocol
    ]

    for key, key_type in ((local, "local"), (secret, "secret")):
        wrapped = paserk.wrap(key, wrapping)
        assert wrapped.startswith(f"{v}.{key_type}-wrap.pie.")
        assert raw(paserk.unwrap(wrapped, wrapping)) == raw(key)
        assert type(paserk.unwrap(wrapped, wrapping)) is type(key)

        pw = paserk.password_wrap(key, "correct horse", **FAST)
        assert pw.startswith(f"{v}.{key_type}-pw.")
        assert raw(paserk.password_unwrap(pw, "correct horse", protocol)) == raw(key)
        # str and its UTF-8 bytes are the same password
        assert raw(paserk.password_unwrap(pw, b"correct horse", protocol)) == raw(key)

    sealed = paserk.seal(local, secret.get_public_key())
    assert sealed.startswith(f"{v}.seal.")
    assert paserk.unseal(sealed, secret).key == local.key


def test_wrapping_is_randomized():
    key = SymmetricKey.generate(ProtocolVersion4)
    wrapping = SymmetricKey.generate(ProtocolVersion4)
    assert paserk.wrap(key, wrapping) != paserk.wrap(key, wrapping)
    public = AsymmetricSecretKey.generate(protocol=ProtocolVersion4).get_public_key()
    assert paserk.seal(key, public) != paserk.seal(key, public)


@pytest.mark.parametrize("protocol", [ProtocolVersion3, ProtocolVersion4])
def test_wrong_keys_and_passwords_fail(protocol):
    key = SymmetricKey.generate(protocol)
    wrapping = SymmetricKey.generate(protocol)
    with pytest.raises(PasetoException, match="wrong key or tampered"):
        paserk.unwrap(paserk.wrap(key, wrapping), SymmetricKey.generate(protocol))
    with pytest.raises(PasetoException, match="wrong key or tampered"):
        paserk.password_unwrap(paserk.password_wrap(key, "a", **FAST), "b", protocol)
    secret = AsymmetricSecretKey.generate(protocol=protocol)
    other = AsymmetricSecretKey.generate(protocol=protocol)
    with pytest.raises(PasetoException, match="wrong key or tampered"):
        paserk.unseal(paserk.seal(key, secret.get_public_key()), other)


@pytest.mark.parametrize("protocol", [ProtocolVersion3, ProtocolVersion4])
def test_tampering_fails(protocol):
    key = SymmetricKey.generate(protocol)
    wrapping = SymmetricKey.generate(protocol)
    secret = AsymmetricSecretKey.generate(protocol=protocol)
    cases = [
        (paserk.wrap(key, wrapping), lambda s: paserk.unwrap(s, wrapping)),
        (
            paserk.password_wrap(key, "pw", **FAST),
            lambda s: paserk.password_unwrap(s, "pw", protocol),
        ),
        (
            paserk.seal(key, secret.get_public_key()),
            lambda s: paserk.unseal(s, secret),
        ),
    ]
    for good, open_ in cases:
        # flip one character in the middle of the data (keeping it valid base64)
        i = len(good) - 20
        bad = good[:i] + ("A" if good[i] != "A" else "B") + good[i + 1 :]
        with pytest.raises(PasetoException):
            open_(bad)


@pytest.mark.parametrize("protocol", [ProtocolVersion5, ProtocolVersion6])
def test_header_is_authenticated(protocol):
    # a local-wrap relabeled as secret-wrap must fail the tag check. In k5 and
    # k6, both types have the same length, so nothing else would catch it.
    key = SymmetricKey.generate(protocol)
    wrapping = SymmetricKey.generate(protocol)
    wrapped = paserk.wrap(key, wrapping)
    with pytest.raises(PasetoException, match="tampered"):
        paserk.unwrap(wrapped.replace("local-wrap", "secret-wrap"), wrapping)
    pw = paserk.password_wrap(key, "pw", **FAST)
    with pytest.raises(PasetoException, match="tampered"):
        paserk.password_unwrap(pw.replace("local-pw", "secret-pw"), "pw", protocol)


def test_versions_must_match():
    v3 = SymmetricKey.generate(ProtocolVersion3)
    v4 = SymmetricKey.generate(ProtocolVersion4)
    v4_secret = AsymmetricSecretKey.generate(protocol=ProtocolVersion4)
    with pytest.raises(InvalidVersionException):
        paserk.wrap(v3, v4)
    with pytest.raises(InvalidVersionException):
        paserk.unwrap(paserk.wrap(v3, SymmetricKey.generate(ProtocolVersion3)), v4)
    with pytest.raises(InvalidVersionException):
        paserk.password_unwrap(
            paserk.password_wrap(v3, "pw", **FAST), "pw", ProtocolVersion4
        )
    with pytest.raises(InvalidVersionException):
        paserk.seal(v3, v4_secret.get_public_key())
    v3_secret = AsymmetricSecretKey.generate(protocol=ProtocolVersion3)
    with pytest.raises(InvalidVersionException):
        paserk.unseal(paserk.seal(v3, v3_secret.get_public_key()), v4_secret)


def test_key_types_are_checked():
    local = SymmetricKey.generate(ProtocolVersion4)
    secret = AsymmetricSecretKey.generate(protocol=ProtocolVersion4)
    public = secret.get_public_key()
    with pytest.raises(TypeError, match="public keys"):
        paserk.wrap(public, local)
    with pytest.raises(TypeError, match="public keys"):
        paserk.password_wrap(public, "pw", **FAST)
    with pytest.raises(TypeError, match="wrapping key"):
        paserk.wrap(local, secret)
    with pytest.raises(TypeError, match="wrapping key"):
        paserk.unwrap("k4.local-wrap.pie.x", secret)
    with pytest.raises(TypeError, match="only local keys"):
        paserk.seal(secret, public)
    with pytest.raises(TypeError, match="AsymmetricPublicKey"):
        paserk.seal(local, secret)
    with pytest.raises(TypeError, match="AsymmetricSecretKey"):
        paserk.unseal("k4.seal.x", public)
    with pytest.raises(TypeError, match="password"):
        paserk.password_wrap(local, 1234, **FAST)
    with pytest.raises(TypeError, match="str"):
        paserk.unwrap(b"k4.local-wrap.pie.x", local)


@pytest.mark.parametrize(
    "bad",
    [
        "k4.local.AAAA",  # a plain key, not a wrapped one
        "k4.local-wrap.AAAA",  # missing the pie protocol
        "k4.local-wrap.other.AAAA",
        "k4.local-wrap.pie.",
        "k4.local-wrap.pie.AA.AA",
        "k4.local-wrap.pie.AAAA",  # too short
    ],
)
def test_malformed_wrapped(bad):
    with pytest.raises(PasetoException):
        paserk.unwrap(bad, SymmetricKey.generate(ProtocolVersion4))


@pytest.mark.parametrize(
    "bad", ["k4.seal.AAAA", "k4.sealed.AAAA", "k4.seal." + "A" * 200]
)
def test_malformed_sealed(bad):
    secret = AsymmetricSecretKey.generate(protocol=ProtocolVersion4)
    with pytest.raises(PasetoException):
        paserk.unseal(bad, secret)


def test_k3_seal_rejects_invalid_ephemeral_point():
    key = SymmetricKey.generate(ProtocolVersion3)
    secret = AsymmetricSecretKey.generate(protocol=ProtocolVersion3)
    sealed = paserk.seal(key, secret.get_public_key())
    data = bytearray(paserk.b64decode(sealed.split(".")[2]))
    data[48] = 0x04  # not a compressed-point prefix
    bad = "k3.seal." + paserk.b64encode(bytes(data)).decode()
    with pytest.raises(PasetoException, match="invalid sealed key"):
        paserk.unseal(bad, secret)


def test_deserialize_points_to_the_right_function():
    key = SymmetricKey.generate(ProtocolVersion4)
    wrapped = paserk.wrap(key, SymmetricKey.generate(ProtocolVersion4))
    with pytest.raises(PasetoException, match=r"unwrap\(\)"):
        paserk.deserialize(wrapped, ProtocolVersion4)
    with pytest.raises(PasetoException, match=r"password_unwrap\(\)"):
        paserk.deserialize(paserk.password_wrap(key, "pw", **FAST), ProtocolVersion4)
    public = AsymmetricSecretKey.generate(protocol=ProtocolVersion4).get_public_key()
    with pytest.raises(PasetoException, match=r"unseal\(\)"):
        paserk.deserialize(paserk.seal(key, public), ProtocolVersion4)


@pytest.mark.parametrize("protocol", [ProtocolVersion5, ProtocolVersion6])
def test_sealing_unsupported_for_v5_and_v6(protocol):
    key = SymmetricKey.generate(protocol)
    secret = AsymmetricSecretKey.generate(protocol)
    with pytest.raises(InvalidVersionException, match="sealing isn't supported"):
        paserk.seal(key, secret.get_public_key())
    with pytest.raises(InvalidVersionException, match="sealing isn't supported"):
        paserk.unseal("k5.seal.AAAA", secret)


# -- password cost limits --------------------------------------------------------


def test_argon2_cost_limits():
    key = SymmetricKey.generate(ProtocolVersion4)
    pw = paserk.password_wrap(key, "pw", memlimit=16 * 1024 * 1024, opslimit=2)
    with pytest.raises(PasetoException, match="max_memlimit"):
        paserk.password_unwrap(pw, "pw", ProtocolVersion4, max_memlimit=8 * 1024 * 1024)
    with pytest.raises(PasetoException, match="max_opslimit"):
        paserk.password_unwrap(pw, "pw", ProtocolVersion4, max_opslimit=1)
    paserk.password_unwrap(pw, "pw", ProtocolVersion4)


def test_pbkdf2_iteration_limit():
    key = SymmetricKey.generate(ProtocolVersion3)
    pw = paserk.password_wrap(key, "pw", iterations=2000)
    with pytest.raises(PasetoException, match="max_iterations"):
        paserk.password_unwrap(pw, "pw", ProtocolVersion3, max_iterations=1000)
    paserk.password_unwrap(pw, "pw", ProtocolVersion3, max_iterations=2000)


def test_default_limits_reject_hostile_costs():
    # forge the header fields of a k4.local-pw: memlimit 1 TiB is refused
    # before any Argon2id work (the tag can't be checked without it)
    import struct

    key = SymmetricKey.generate(ProtocolVersion4)
    pw = paserk.password_wrap(key, "pw", **FAST)
    data = bytearray(paserk.b64decode(pw.split(".")[2]))
    data[16:24] = struct.pack(">Q", 1 << 40)
    hostile = "k4.local-pw." + paserk.b64encode(bytes(data)).decode()
    with pytest.raises(PasetoException, match="max_memlimit"):
        paserk.password_unwrap(hostile, "pw", ProtocolVersion4)


def test_invalid_cost_parameters():
    key = SymmetricKey.generate(ProtocolVersion4)
    with pytest.raises(PasetoException, match="Argon2id"):
        paserk.password_wrap(key, "pw", memlimit=1024, opslimit=1)
    with pytest.raises(ValueError, match="iterations"):
        paserk.password_wrap(
            SymmetricKey.generate(ProtocolVersion3), "pw", iterations=0
        )


def test_only_parallelism_one():
    import struct

    key = SymmetricKey.generate(ProtocolVersion4)
    pw = paserk.password_wrap(key, "pw", **FAST)
    data = bytearray(paserk.b64decode(pw.split(".")[2]))
    data[28:32] = struct.pack(">I", 2)
    bad = "k4.local-pw." + paserk.b64encode(bytes(data)).decode()
    with pytest.raises(PasetoException, match="parallelism"):
        paserk.password_unwrap(bad, "pw", ProtocolVersion4)


# -- footers --------------------------------------------------------------------


def test_safe_encrypted_types_are_allowed_in_footers():
    key = SymmetricKey.generate(ProtocolVersion4)
    wrapping = SymmetricKey.generate(ProtocolVersion4)
    public = AsymmetricSecretKey.generate(protocol=ProtocolVersion4).get_public_key()
    for wpk in (paserk.wrap(key, wrapping), paserk.seal(key, public)):
        Builder.local(key).with_footer({"wpk": wpk}).encode()
    with pytest.raises(PasetoException):
        Builder.local(key).with_footer(
            {"wpk": paserk.password_wrap(key, "pw", **FAST)}
        ).encode()


# -- hostile inputs to the primitives ---------------------------------------------


@pytest.mark.parametrize(
    ("protocol", "version", "size"),
    [
        (ProtocolVersion3, "k3", 52 + 40),  # too short to hold the tag
        (ProtocolVersion4, "k4", 56 + 20),
        (ProtocolVersion5, "k5", 132 - 1),
        (ProtocolVersion5, "k5", 132 + 1),
        (ProtocolVersion6, "k6", 120 - 1),
        (ProtocolVersion6, "k6", 120 + 1),
    ],
)
def test_password_paserk_length_checked_first(protocol, version, size):
    # the all-zero cost parameters are invalid too, but the length comes first
    bad = f"{version}.local-pw." + paserk.b64encode(bytes(size)).decode()
    with pytest.raises(PasetoException, match="wrong length"):
        paserk.password_unwrap(bad, "pw", protocol)


def test_k3_seal_rejects_point_not_on_curve():
    secret = AsymmetricSecretKey.generate(protocol=ProtocolVersion3)
    # 0x02 || x where x = 5 has no matching y on P-384
    data = bytes(48) + b"\x02" + (5).to_bytes(48, "big") + bytes(32)
    bad = "k3.seal." + paserk.b64encode(data).decode()
    with pytest.raises(PasetoException, match="invalid sealed key"):
        paserk.unseal(bad, secret)


def test_k4_seal_rejects_low_order_ephemeral_key():
    secret = AsymmetricSecretKey.generate(protocol=ProtocolVersion4)
    # an all-zero X25519 key gives an all-zero shared secret, which libsodium
    # refuses
    bad = "k4.seal." + paserk.b64encode(bytes(96)).decode()
    with pytest.raises(PasetoException, match="invalid sealed key"):
        paserk.unseal(bad, secret)


def test_k4_seal_rejects_invalid_recipient():
    key = SymmetricKey.generate(ProtocolVersion4)
    # not a valid Ed25519 point, so it can't be converted to X25519
    invalid = AsymmetricPublicKey(b"\xff" * 32, ProtocolVersion4)
    with pytest.raises(PasetoException, match="invalid recipient"):
        paserk.seal(key, invalid)
