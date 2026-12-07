"""k5.seal and k6.seal, which use separate KEM keys. The official PASERK vectors
are in test_paserk_encrypted.py."""

import json
import subprocess
import sys
from pathlib import Path

import pytest

from paseto import Builder, paserk
from paseto.exceptions import InvalidVersionException, PasetoException
from paseto.experimental import _kem
from paseto.experimental.sealing import SealingPublicKey, SealingSecretKey
from paseto.experimental.v5 import ProtocolVersion5
from paseto.experimental.v6 import ProtocolVersion6
from paseto.helpers import b64decode, b64encode
from paseto.keys.asymmetric_key import AsymmetricSecretKey
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v4 import ProtocolVersion4

PROTOCOLS = [ProtocolVersion5, ProtocolVersion6]
both = pytest.mark.parametrize("protocol", PROTOCOLS)
SIZES = {ProtocolVersion5: (64, 1568, 1648), ProtocolVersion6: (32, 1216, 1184)}


@both
def test_round_trip(protocol):
    secret = SealingSecretKey.generate(protocol)
    public = secret.get_public_key()
    key = SymmetricKey.generate(protocol)
    sealed = paserk.seal(key, public)
    assert sealed.startswith(f"k{protocol.header.decode()[1]}.seal.")
    assert sealed != paserk.seal(key, public)  # randomized
    opened = paserk.unseal(sealed, secret)
    assert (opened.key, opened.protocol) == (key.key, protocol)
    sizes = (len(secret.raw_bytes()), len(public.raw_bytes()))
    assert (*sizes, len(b64decode(sealed.split(".")[2]))) == SIZES[protocol]


@both
def test_storing_keys(protocol):
    secret = SealingSecretKey.generate(protocol)
    public = secret.get_public_key()
    loaded = SealingSecretKey.from_encoded_string(secret.encode(), protocol)
    assert loaded.key == secret.key
    loaded = SealingPublicKey.from_encoded_string(public.encode().decode(), protocol)
    assert loaded.key == public.key
    version = protocol.header.decode()
    assert repr(secret) == f"<SealingSecretKey {version}>"
    assert repr(public) == f"<SealingPublicKey {version}>"


@both
def test_every_part_is_authenticated(protocol):
    secret = SealingSecretKey.generate(protocol)
    sealed = paserk.seal(SymmetricKey.generate(protocol), secret.get_public_key())
    header, data = sealed[:8], b64decode(sealed[8:])
    for position in (0, 47, 48, 1000, len(data) - 33, len(data) - 32, len(data) - 1):
        bad = bytearray(data)
        bad[position] ^= 1
        with pytest.raises(PasetoException, match="wrong key or tampered"):
            paserk.unseal(header + b64encode(bytes(bad)).decode(), secret)


@both
@pytest.mark.parametrize("change", [-1, 1])
def test_wrong_lengths(protocol, change):
    secret_size, public_size, sealed_size = SIZES[protocol]
    with pytest.raises(PasetoException, match="secret keys must be"):
        SealingSecretKey(bytes(secret_size + change), protocol)
    with pytest.raises(PasetoException, match="public keys must be"):
        SealingPublicKey(bytes(public_size + change), protocol)
    data = b64encode(bytes(sealed_size + change)).decode()
    with pytest.raises(PasetoException, match="invalid sealed key"):
        paserk.unseal(
            f"k{protocol.header.decode()[1]}.seal.{data}",
            SealingSecretKey.generate(protocol),
        )


@both
def test_invalid_public_key(protocol):
    # FIPS 203's modulus check: every coefficient must be below 3329
    with pytest.raises(PasetoException, match=r"invalid ML-KEM-\d+ public key"):
        SealingPublicKey(b"\xff" * SIZES[protocol][1], protocol)


# From draft-connolly-cfrg-xwing-kem-11, copied unchanged from
# spec/test-vectors.json in github.com/dconnolly/draft-connolly-cfrg-xwing-kem
XWING_VECTORS = json.loads(
    (Path(__file__).parent / "xwing_vectors.json").read_text("utf-8")
)


@pytest.mark.parametrize("vector", XWING_VECTORS)
def test_x_wing_draft_vectors(vector, monkeypatch):
    v = {name: bytes.fromhex(value) for name, value in vector.items()}
    assert _kem.X_WING.public_key(v["sk"]) == v["pk"]
    assert _kem.X_WING.decapsulate(v["sk"], v["ct"]) == v["ss"]

    # Encapsulate with the vector's randomness. cryptography can't fix ML-KEM's
    # half, so take that from the vector's ciphertext; the rest is our code.
    mlkem = _kem.X_WING._mlkem
    mlkem_seed, _, _ = _kem.X_WING._expand(v["sk"])
    mlkem_ciphertext = v["ct"][:1088]
    mlkem_shared = mlkem.decapsulate(mlkem_seed, mlkem_ciphertext)

    def encapsulate(public_key):
        assert public_key == v["pk"][:1184]
        return mlkem_shared, mlkem_ciphertext

    monkeypatch.setattr(mlkem, "encapsulate", encapsulate)
    monkeypatch.setattr(_kem.secrets, "token_bytes", lambda size: v["eseed"][32:])
    assert _kem.X_WING.encapsulate(v["pk"]) == (v["ss"], v["ct"])


def test_x_wing_rejects_low_order_points():
    secret = SealingSecretKey.generate(ProtocolVersion6)
    key = SymmetricKey.generate(ProtocolVersion6)
    public = secret.get_public_key()
    bad_public = SealingPublicKey(public.key[:-32] + bytes(32), ProtocolVersion6)
    with pytest.raises(PasetoException, match="X25519"):
        paserk.seal(key, bad_public)
    data = b64decode(paserk.seal(key, public).split(".")[2])
    bad = data[:-64] + bytes(32) + data[-32:]
    with pytest.raises(PasetoException, match="X25519"):
        paserk.unseal("k6.seal." + b64encode(bad).decode(), secret)


@both
def test_signing_and_sealing_keys_are_separate(protocol):
    key = SymmetricKey.generate(protocol)
    signing = AsymmetricSecretKey.generate(protocol)
    sealing = SealingSecretKey.generate(protocol)
    with pytest.raises(TypeError, match="sealed to a SealingPublicKey"):
        paserk.seal(key, signing.get_public_key())
    with pytest.raises(TypeError, match="sealed to a SealingPublicKey"):
        paserk.seal(key, sealing)
    with pytest.raises(TypeError, match="unsealed with a SealingSecretKey"):
        paserk.unseal("k6.seal.AAAA", signing)
    for sealing_key in (sealing, sealing.get_public_key()):
        with pytest.raises(TypeError):
            paserk.serialize(sealing_key)
        with pytest.raises(TypeError):
            paserk.wrap(sealing_key, key)
        with pytest.raises((TypeError, AttributeError)):
            protocol.sign(b"{}", sealing_key)
        with pytest.raises((TypeError, AttributeError, PasetoException)):
            Builder.public(sealing_key)


def test_versions_must_match():
    v5 = SealingSecretKey.generate(ProtocolVersion5)
    v6 = SealingSecretKey.generate(ProtocolVersion6)
    key = SymmetricKey.generate(ProtocolVersion5)
    with pytest.raises(InvalidVersionException):
        paserk.seal(key, v6.get_public_key())
    with pytest.raises(InvalidVersionException):
        paserk.unseal(paserk.seal(key, v5.get_public_key()), v6)
    with pytest.raises(InvalidVersionException, match="only for v5 and v6"):
        SealingSecretKey.generate(ProtocolVersion4)


def test_not_a_key():
    with pytest.raises(TypeError, match="SealingPublicKey"):
        paserk.seal(SymmetricKey.generate(ProtocolVersion6), b"key")
    with pytest.raises(TypeError, match="SealingSecretKey"):
        paserk.unseal("k6.seal.AAAA", b"key")


def test_missing_cryptography_gives_install_hint(monkeypatch):
    for name in list(sys.modules):
        if name.startswith("cryptography."):
            monkeypatch.setitem(sys.modules, name, None)
    monkeypatch.setitem(sys.modules, "cryptography", None)
    with pytest.raises(PasetoException, match=r"paseto\[experimental\]"):
        SealingSecretKey.generate(ProtocolVersion6).get_public_key()


def test_cryptography_build_without_mlkem(monkeypatch):
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric import mlkem

    class Unsupported:
        @staticmethod
        def from_seed_bytes(seed):
            raise UnsupportedAlgorithm("ML-KEM")

    monkeypatch.setattr(mlkem, "MLKEM1024PrivateKey", Unsupported)
    with pytest.raises(PasetoException, match="not supported by this build"):
        SealingSecretKey.generate(ProtocolVersion5).get_public_key()


def test_sealing_v4_keys_does_not_import_experimental():
    code = (
        "import sys; from paseto import paserk;"
        "from paseto.keys.asymmetric_key import AsymmetricSecretKey as A;"
        "from paseto.keys.symmetric_key import SymmetricKey as S;"
        "from paseto.protocols.v4 import ProtocolVersion4 as P;"
        "s = A.generate(P); paserk.unseal(paserk.seal(S.generate(P), s.get_public_key()), s);"
        "assert 'paseto.experimental' not in sys.modules"
    )
    subprocess.run([sys.executable, "-W", "error", "-c", code], check=True)
