import pytest
from Cryptodome.PublicKey import ECC

import paseto
from paseto.exceptions import PasetoException
from paseto.helpers import b64encode
from paseto.keys.asymmetric_key import AsymmetricPublicKey, AsymmetricSecretKey
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v2 import ProtocolVersion2
from paseto.protocols.v3 import ProtocolVersion3
from paseto.protocols.v4 import ProtocolVersion4

PROTOCOLS = [ProtocolVersion3, ProtocolVersion4]


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_symmetric_encode_roundtrip(protocol):
    key = SymmetricKey.generate(protocol)
    again = SymmetricKey.from_encoded_string(key.encode(), protocol)
    assert again.key == key.key
    token = paseto.create(key=key, claims={"x": 1})
    assert paseto.parse(again, token)["message"] == {"x": 1}


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_asymmetric_encode_roundtrip(protocol):
    secret = AsymmetricSecretKey.generate(protocol)
    public = secret.get_public_key()

    secret2 = AsymmetricSecretKey.from_encoded_string(secret.encode(), protocol)
    public2 = AsymmetricPublicKey.from_encoded_string(public.encode(), protocol)
    assert secret2.get_public_key().key == public.key
    assert public2.key == public.key

    token = paseto.create(key=secret2, claims={"x": 1})
    assert paseto.parse(public2, token)["message"] == {"x": 1}


@pytest.mark.parametrize("length", [0, 3, 31])
@pytest.mark.parametrize(
    "protocol", [ProtocolVersion2, ProtocolVersion3, ProtocolVersion4]
)
def test_short_symmetric_key_rejected(protocol, length):
    """Short and empty keys were accepted, giving forgeable tokens."""
    with pytest.raises(PasetoException, match=f"must be 32 bytes, not {length}"):
        SymmetricKey(bytes(length), protocol)
    with pytest.raises(PasetoException, match=f"must be 32 bytes, not {length}"):
        SymmetricKey.from_encoded_string(b64encode(bytes(length)), protocol)


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_long_symmetric_key_deprecated(protocol):
    """Longer keys still work until 4.0, so tokens made with them keep parsing."""
    with pytest.warns(DeprecationWarning, match="must be 32 bytes, not 64") as record:
        key = SymmetricKey(bytes(64), protocol)
    assert record[0].filename == __file__
    token = paseto.Builder.local(key).with_subject("x").encode()
    assert paseto.Parser.local(key).parse(token).subject == "x"


def test_v4_seed_derives_secret_key():
    """A 32-byte seed previously stored the *public* key."""
    seed = bytes(range(32))
    key = AsymmetricSecretKey(seed, ProtocolVersion4)
    assert len(key.key) == 64
    assert key.key[:32] == seed
    token = paseto.create(key=key, claims={})
    assert paseto.parse(key.get_public_key(), token)


def test_v4_public_key_wrong_length():
    with pytest.raises(PasetoException, match="Public keys must be 32 bytes"):
        AsymmetricPublicKey(b"short", ProtocolVersion4)


def test_v3_public_key_given_as_secret_rejected():
    pem = AsymmetricSecretKey.generate(ProtocolVersion3).ecc_key.public_key()
    with pytest.raises(PasetoException):
        AsymmetricSecretKey(pem.export_key(format="PEM").encode(), ProtocolVersion3)


@pytest.mark.parametrize(
    "key",
    [
        SymmetricKey.generate(),
        AsymmetricSecretKey.generate(),
        AsymmetricSecretKey.generate().get_public_key(),
    ],
)
def test_repr_hides_key_material(key):
    assert key.key.hex() not in repr(key)
    assert "v4" in repr(key)


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_purpose_mismatch_rejected(protocol):
    local = SymmetricKey.generate(protocol)
    secret = AsymmetricSecretKey.generate(protocol)
    with pytest.raises(PasetoException):
        protocol.sign(b"{}", local)
    with pytest.raises(PasetoException):
        protocol.encrypt(b"{}", secret)


@pytest.mark.parametrize(
    ("version", "protocol"),
    [("v2", ProtocolVersion2), ("v3", ProtocolVersion3), ("v4", ProtocolVersion4)],
)
def test_version_shortcuts(version, protocol):
    secret = AsymmetricSecretKey.generate(protocol)
    for key in (SymmetricKey.generate(protocol), secret, secret.get_public_key()):
        again = getattr(type(key), version)(key.key)
        assert again.protocol is protocol
        assert again.key == key.key


def test_ed25519_secret_key_followed_by_public_key():
    """libsodium's 96-byte keypair: the secret key, then the public key."""
    secret = AsymmetricSecretKey.generate()
    keypair = secret.key + secret.get_public_key().key
    assert AsymmetricSecretKey(keypair).key == secret.key


def test_ed25519_public_key_from_hex():
    public = AsymmetricSecretKey.generate().get_public_key()
    assert AsymmetricPublicKey(public.key.hex().encode()).key == public.key
    with pytest.raises(PasetoException, match="Invalid public key encoding"):
        AsymmetricPublicKey(b"z" * 64)


def test_v4_rejects_keys_on_other_curves():
    p256 = ECC.generate(curve="P-256")
    with pytest.raises(PasetoException, match="Secret keys must be"):
        AsymmetricSecretKey(p256.export_key(format="PEM").encode())
    with pytest.raises(PasetoException, match="Public keys must be"):
        AsymmetricPublicKey(p256.public_key().export_key(format="PEM").encode())


def test_v4_public_pem_given_as_secret_rejected():
    pem = ECC.generate(curve="Ed25519").public_key().export_key(format="PEM")
    with pytest.raises(PasetoException, match="public key was given as a secret"):
        AsymmetricSecretKey(pem.encode())
