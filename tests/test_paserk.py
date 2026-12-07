import json
from pathlib import Path

import pytest

from paseto import Builder, KeyRing, Parser, paserk
from paseto.exceptions import InvalidVersionException, PasetoException
from paseto.experimental.v5 import ProtocolVersion5
from paseto.experimental.v6 import ProtocolVersion6
from paseto.helpers import b64encode
from paseto.keys.asymmetric_key import AsymmetricPublicKey, AsymmetricSecretKey
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.protocol import Protocol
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
# k5/k6 local and secret keys are the same length, so these are valid PASERKs,
# and only a caller that expects one type can reject the other.
WRONG_TYPE = ("Incorrect PASERK type.", "Valid PASERK of the wrong type.")
KEY_CLASSES = {
    "local": SymmetricKey,
    "lid": SymmetricKey,
    "public": AsymmetricPublicKey,
    "pid": AsymmetricPublicKey,
    "secret": AsymmetricSecretKey,
    "sid": AsymmetricSecretKey,
}


ENCRYPTED = ("-wrap.pie", "-pw", ".seal")


def load_vectors():
    for path in sorted(VECTORS.glob("*.json")):
        if path.stem.endswith(ENCRYPTED):
            continue
        version, key_type = path.stem.split(".")
        for case in json.loads(path.read_text())["tests"]:
            yield pytest.param(version, key_type, case, id=case["name"])


def key_bytes(value):
    # most vectors give hex; some wrong-version cases give a PEM (e.g. RSA)
    try:
        return bytes.fromhex(value)
    except ValueError:
        return value.encode()


def build_key(version, key_type, case):
    return KEY_CLASSES[key_type](key_bytes(case["key"]), PROTOCOLS[version])


def raw(key):
    return key.key if isinstance(key, SymmetricKey) else key.raw_bytes()


@pytest.mark.filterwarnings("ignore::DeprecationWarning")
@pytest.mark.parametrize(("version", "key_type", "case"), list(load_vectors()))
def test_official_vectors(version, key_type, case):
    protocol = PROTOCOLS[version]
    if case["expect-fail"]:
        with pytest.raises(PasetoException):
            if version in ("k5", "k6") and case["comment"] in WRONG_TYPE:
                KEY_CLASSES[key_type].from_paserk(case["paserk"], protocol)
            elif case["key"] is None:
                paserk.deserialize(case["paserk"], protocol)
            else:
                key = build_key(version, key_type, case)
                if key_type in ("lid", "pid", "sid"):
                    paserk.key_id(key)
                else:
                    paserk.serialize(key)
        return

    key = build_key(version, key_type, case)
    if key_type in ("lid", "pid", "sid"):
        assert paserk.key_id(key) == case["paserk"]
        assert key.paserk_id() == case["paserk"]
        return

    assert paserk.serialize(key) == case["paserk"]
    loaded = paserk.deserialize(case["paserk"], protocol)
    assert type(loaded) is type(key)
    assert raw(loaded) == bytes.fromhex(case["key"])
    if key_type == "secret":
        expected_public = AsymmetricPublicKey(
            bytes.fromhex(case["public-key"]), protocol
        )
        assert loaded.get_public_key().key == expected_public.key


# -- deserialization is strict -------------------------------------------------

LOCAL = SymmetricKey(bytes(range(32)), ProtocolVersion4)


def test_round_trip_all_types():
    secret = AsymmetricSecretKey.generate(ProtocolVersion4)
    for key in (LOCAL, secret, secret.get_public_key()):
        loaded = type(key).from_paserk(key.to_paserk(), ProtocolVersion4)
        assert raw(loaded) == raw(key)
    v3 = AsymmetricSecretKey.generate(ProtocolVersion3)
    assert raw(paserk.deserialize(v3.to_paserk(), ProtocolVersion3)) == raw(v3)


def test_wrong_version_rejected():
    k3 = SymmetricKey(bytes(32), ProtocolVersion3).to_paserk()
    with pytest.raises(InvalidVersionException, match="expected a k4"):
        paserk.deserialize(k3, ProtocolVersion4)


@pytest.mark.parametrize(
    ("value", "message"),
    [
        ("k4.lid.iVtYQDjr5gEijCSjJC3fQaJm7nCeQSeaty0Jixy8dbsk", "key ID"),
        ("k4.local-wrap.pie.abc", r"use paseto\.paserk\.unwrap\(\)"),
        ("k4.seal.abc", r"use paseto\.paserk\.unseal\(\)"),
        ("k4.nonsense.abc", "unknown PASERK type"),
        ("k4.local", "has the form"),
        ("k4.local.a.b", "has the form"),
        ("k4.local." + b64encode(bytes(31)).decode(), "must be 32 bytes"),
        ("k4.local." + b64encode(bytes(32)).decode() + "=", "encoding"),
        ("k4.local." + b64encode(bytes(32)).decode()[:-1] + "B", "encoding"),
    ],
)
def test_malformed_paserks_rejected(value, message):
    with pytest.raises(PasetoException, match=message):
        paserk.deserialize(value, ProtocolVersion4)


def test_paserk_must_be_str():
    with pytest.raises(TypeError):
        paserk.deserialize(LOCAL.to_paserk().encode(), ProtocolVersion4)


def test_k3_public_must_be_compressed():
    secret = AsymmetricSecretKey.generate(ProtocolVersion3)
    uncompressed = secret.ecc_key.public_key().export_key(format="SEC1")
    bad = "k3.public." + b64encode(b"\x04" + uncompressed[1:49]).decode()
    with pytest.raises(PasetoException):
        paserk.deserialize(bad, ProtocolVersion3)


def test_ed25519_secret_with_mismatched_public_half_rejected():
    good = AsymmetricSecretKey.generate(ProtocolVersion4).raw_bytes()
    other = AsymmetricSecretKey.generate(ProtocolVersion4).raw_bytes()
    mismatched = good[:32] + other[32:]
    with pytest.raises(PasetoException, match="public half"):
        paserk.deserialize(
            "k4.secret." + b64encode(mismatched).decode(), ProtocolVersion4
        )
    # the key class accepts it (unchanged 3.x behavior), but it can't be
    # serialized
    with pytest.raises(PasetoException, match="public half"):
        paserk.serialize(AsymmetricSecretKey(mismatched, ProtocolVersion4))


def test_from_paserk_checks_the_type():
    public = AsymmetricSecretKey.generate(ProtocolVersion4).get_public_key()
    with pytest.raises(PasetoException, match="expected a local PASERK"):
        SymmetricKey.from_paserk(public.to_paserk(), ProtocolVersion4)
    with pytest.raises(PasetoException, match="expected a secret PASERK"):
        AsymmetricSecretKey.from_paserk(public.to_paserk(), ProtocolVersion4)
    with pytest.raises(PasetoException, match="expected a public PASERK"):
        AsymmetricPublicKey.from_paserk(LOCAL.to_paserk(), ProtocolVersion4)


@pytest.mark.parametrize("base", [Protocol, ProtocolVersion4])
def test_unsupported_versions(base):
    class ProtocolVersion9(base):
        header = b"v9"
        symmetric_key_byte_length = 32

    key = SymmetricKey.generate(ProtocolVersion9)
    with pytest.raises(InvalidVersionException, match="v9"):
        paserk.serialize(key)
    with pytest.raises(InvalidVersionException):
        paserk.deserialize("k9.local.abc", ProtocolVersion9)
    with pytest.raises(ValueError, match="give a kid"):
        KeyRing.local(ProtocolVersion9).add(key)
    with pytest.raises(TypeError):
        paserk.serialize(object())


def test_k2_warns_deprecated():
    with pytest.warns(DeprecationWarning):
        SymmetricKey(bytes(32), ProtocolVersion2).to_paserk()


def test_ids_differ_by_type_and_key():
    secret = AsymmetricSecretKey.generate(ProtocolVersion4)
    sid, pid = secret.paserk_id(), secret.get_public_key().paserk_id()
    assert sid.startswith("k4.sid.") and pid.startswith("k4.pid.")
    assert len(sid) == len("k4.sid.") + 44
    assert sid[7:] != pid[7:]
    assert LOCAL.paserk_id().startswith("k4.lid.")
    assert SymmetricKey(bytes(32), ProtocolVersion3).paserk_id().startswith("k3.lid.")


# -- key rings ----------------------------------------------------------------


def test_key_ring_defaults_kid_to_paserk_id():
    ring = KeyRing.local(ProtocolVersion4)
    assert ring.add(LOCAL) == LOCAL.paserk_id()
    assert ring.get(LOCAL.paserk_id()) is LOCAL


@pytest.mark.parametrize(
    "protocol", [ProtocolVersion4, ProtocolVersion5, ProtocolVersion6]
)
def test_public_rings_use_the_pid_for_secret_and_public_keys(protocol):
    secret = AsymmetricSecretKey.generate(protocol)
    signing = KeyRing.public(protocol)
    verifying = KeyRing.public(protocol)
    kid = signing.add(secret)
    assert (
        kid
        == verifying.add(secret.get_public_key())
        == secret.get_public_key().paserk_id()
    )

    token = Builder.public(signing).with_footer({"kid": kid}).encode()
    assert Parser.public(verifying).parse(token).footer_json() == {"kid": kid}


def test_explicit_kid_still_works():
    assert KeyRing.local(ProtocolVersion4).add(LOCAL, "mine") == "mine"
