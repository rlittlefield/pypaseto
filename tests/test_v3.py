import secrets

import pytest
from Cryptodome.PublicKey import ECC

import paseto
from paseto.exceptions import PasetoException
from paseto.keys.asymmetric_key import AsymmetricPublicKey, AsymmetricSecretKey
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v3 import ProtocolVersion3


def test_v3_local_keygen():
    test_v3_local_key = ProtocolVersion3.generate_symmetric_key()
    assert test_v3_local_key.protocol is ProtocolVersion3


def test_v3_public_keygen():
    test_v3_public_secret_key = ProtocolVersion3.generate_asymmetric_secret_key()
    assert test_v3_public_secret_key.protocol is ProtocolVersion3
    test_v3_public_public_key = test_v3_public_secret_key.get_public_key()
    assert test_v3_public_public_key.protocol is ProtocolVersion3


def test_create_local():
    test_v3_local_key = ProtocolVersion3.generate_symmetric_key()
    token = paseto.create(
        key=test_v3_local_key,
        claims={"test": [1, 2, 3]},
        purpose="local",
        exp_seconds=100,
        footer="hello",
    )
    assert token is not None
    assert token.startswith("v3.")

    parsed = paseto.parse(test_v3_local_key, token)
    assert parsed


def test_create_public():
    test_v3_public_secret_key = ProtocolVersion3.generate_asymmetric_secret_key()
    test_v3_public_public_key = test_v3_public_secret_key.get_public_key()

    token = paseto.create(
        key=test_v3_public_secret_key,
        claims={"test": [1, 2, 3]},
        purpose="public",
        exp_seconds=100,
        footer="hello",
    )
    assert token is not None

    assert token.startswith("v3.")
    parsed = paseto.parse(key=test_v3_public_public_key, token=token)
    assert parsed


def test_key_gen():
    symmetric = ProtocolVersion3.generate_symmetric_key()
    secret = ProtocolVersion3.generate_asymmetric_secret_key()

    assert isinstance(symmetric, SymmetricKey)
    assert isinstance(secret, AsymmetricSecretKey)
    assert isinstance(secret.get_public_key(), AsymmetricPublicKey)

    assert ProtocolVersion3.symmetric_key_byte_length == len(symmetric.key)
    assert len(secret.key) >= 48

    # TODO: support importing secret key from this format
    asymmmetric2 = AsymmetricSecretKey(
        key_material=b"\x7f" + secrets.token_bytes(47), protocol=ProtocolVersion3
    )

    pk = asymmmetric2.get_public_key()
    assert isinstance(pk, AsymmetricPublicKey)


def test_invalid_public_key_point_rejected():
    # right length and prefix, but not a point on P-384
    with pytest.raises(PasetoException, match="Invalid v3 public key"):
        AsymmetricPublicKey(b"\x02" + b"\xff" * 48, ProtocolVersion3)


@pytest.mark.parametrize("curve", ["P-256", "P-521", "Ed25519"])
def test_keys_on_other_curves_rejected(curve):
    other = ECC.generate(curve=curve)
    with pytest.raises(PasetoException, match="must be on P-384"):
        AsymmetricSecretKey(other.export_key(format="PEM").encode(), ProtocolVersion3)
    with pytest.raises(PasetoException, match="must be on P-384"):
        AsymmetricPublicKey(
            other.public_key().export_key(format="PEM").encode(), ProtocolVersion3
        )
    if curve != "Ed25519":  # raw SEC1 points of another size are just invalid
        with pytest.raises(PasetoException):
            AsymmetricPublicKey(
                other.public_key().export_key(format="SEC1"), ProtocolVersion3
            )


def test_out_of_range_secret_scalar_rejected():
    with pytest.raises(PasetoException, match="Invalid v3 secret key"):
        AsymmetricSecretKey(bytes(48), ProtocolVersion3)


@pytest.mark.parametrize(
    "encode",
    [
        lambda k: k.export_key(format="SEC1", compress=True),  # 49 bytes
        lambda k: k.export_key(format="SEC1"),  # 97 bytes, uncompressed
        lambda k: k.export_key(format="PEM").encode(),
        lambda k: k.export_key(format="DER"),
    ],
    ids=["sec1-compressed", "sec1-uncompressed", "pem", "der"],
)
def test_public_key_formats_normalized(encode):
    secret = ProtocolVersion3.generate_asymmetric_secret_key()
    expected = secret.get_public_key().key
    public = AsymmetricPublicKey(encode(secret.ecc_key.public_key()), ProtocolVersion3)
    assert len(public.key) == 49
    assert public.key == expected
    token = ProtocolVersion3.sign(b"{}", secret)
    assert ProtocolVersion3.verify(token, public) == b"{}"


def _s(token: str) -> int:
    from paseto.helpers import PasetoMessage

    return int.from_bytes(PasetoMessage.from_string(token).payload[-48:], "big")


def test_signatures_are_low_s():
    # paragonie/paseto rejects v3 signatures with s > n/2 (malleable form).
    # Without normalization about half of all signatures would be high-S.
    from paseto.protocols.v3 import P384_ORDER

    secret = ProtocolVersion3.generate_asymmetric_secret_key()
    public = secret.get_public_key()
    for i in range(64):
        token = ProtocolVersion3.sign(str(i).encode(), secret).decode()
        assert _s(token) <= P384_ORDER // 2
        assert ProtocolVersion3.verify(token.encode(), public) == str(i).encode()


def test_high_s_signatures_still_verify():
    # Tokens signed by earlier pypaseto versions may be high-S; rejecting
    # them would be a breaking change, so verification still accepts them.
    from paseto.helpers import PasetoMessage
    from paseto.protocols.v3 import P384_ORDER

    secret = ProtocolVersion3.generate_asymmetric_secret_key()
    token = ProtocolVersion3.sign(b"{}", secret)
    message = PasetoMessage.from_string(token)
    data, r, s = message.payload[:-96], message.payload[-96:-48], _s(token.decode())
    high = r + (P384_ORDER - s).to_bytes(48, "big")
    flipped = bytes(PasetoMessage(message.header, data + high, message.footer))
    assert flipped != token
    assert ProtocolVersion3.verify(flipped, secret.get_public_key()) == b"{}"


def test_p384_order_matches_upstream_libraries():
    # The constant used for low-S normalization must be the P-384 group
    # order; check it against both crypto libraries rather than trust it.
    from cryptography.hazmat.primitives.asymmetric import ec

    from paseto.protocols.v3 import P384_ORDER

    assert ec.SECP384R1().group_order == P384_ORDER
    assert ECC.generate(curve="P-384")._curve.order == P384_ORDER


def test_altered_public_key_rejected():
    """verify() re-checks the key, in case key.key was changed after loading."""
    secret = AsymmetricSecretKey.generate(ProtocolVersion3)
    token = ProtocolVersion3.sign(b"{}", secret)
    public = secret.get_public_key()
    public.key = public.key[:-1]
    with pytest.raises(PasetoException, match="Invalid public key length"):
        ProtocolVersion3.verify(token, public)
    public.key = b"\x02" + b"\xff" * 48  # not a point on the curve
    with pytest.raises(PasetoException, match="Invalid public key"):
        ProtocolVersion3.verify(token, public)


def test_wrong_signature_length_never_emitted(monkeypatch):
    monkeypatch.setattr("paseto.protocols.v3._low_s", lambda signature: signature[1:])
    with pytest.raises(PasetoException, match="Invalid signature length"):
        ProtocolVersion3.sign(b"{}", AsymmetricSecretKey.generate(ProtocolVersion3))
