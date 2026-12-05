import pytest

import paseto
from paseto.exceptions import PasetoException
from paseto.keys.asymmetric_key import AsymmetricPublicKey, AsymmetricSecretKey
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v2 import ProtocolVersion2

pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")


def test_v2_local_keygen():
    test_v2_local_key = ProtocolVersion2.generate_symmetric_key()
    assert test_v2_local_key.protocol is ProtocolVersion2


def test_v2_public_keygen():
    test_v2_public_secret_key = ProtocolVersion2.generate_asymmetric_secret_key()
    assert test_v2_public_secret_key.protocol is ProtocolVersion2
    test_v2_public_public_key = test_v2_public_secret_key.get_public_key()
    assert test_v2_public_public_key.protocol is ProtocolVersion2


def test_create_local():
    test_v2_local_key = ProtocolVersion2.generate_symmetric_key()
    token = paseto.create(
        key=test_v2_local_key,
        claims={"test": [1, 2, 3]},
        purpose="local",
        exp_seconds=100,
        footer="hello",
    )
    assert token is not None


def test_key_gen():
    symmetric = ProtocolVersion2.generate_symmetric_key()
    secret = ProtocolVersion2.generate_asymmetric_secret_key()

    assert isinstance(symmetric, SymmetricKey)
    assert isinstance(secret, AsymmetricSecretKey)
    assert isinstance(secret.get_public_key(), AsymmetricPublicKey)

    assert ProtocolVersion2.symmetric_key_byte_length == len(symmetric.key)
    assert 64 == len(secret.key)


def test_create_and_parse_roundtrip():
    """parse() on v2 tokens used to raise NameError (extract_footer)."""
    local = ProtocolVersion2.generate_symmetric_key()
    token = paseto.create(key=local, claims={"a": 1}, exp_seconds=100, footer="hi")
    parsed = paseto.parse(local, token)
    assert parsed["message"]["a"] == 1
    assert parsed["footer"] == "hi"

    secret = ProtocolVersion2.generate_asymmetric_secret_key()
    token = paseto.create(key=secret, claims={"b": 2}, footer={"kid": "x"})
    parsed = paseto.parse(secret.get_public_key(), token)
    assert parsed["message"] == {"b": 2}
    assert parsed["footer"] == {"kid": "x"}


def test_tampered_tokens_rejected():
    local = ProtocolVersion2.generate_symmetric_key()
    token = paseto.create(key=local, claims={"a": 1})
    other = ProtocolVersion2.generate_symmetric_key()
    with pytest.raises(PasetoException):
        paseto.parse(other, token)

    secret = ProtocolVersion2.generate_asymmetric_secret_key()
    token = paseto.create(key=secret, claims={"a": 1})
    wrong_pk = ProtocolVersion2.generate_asymmetric_secret_key().get_public_key()
    with pytest.raises(PasetoException):
        paseto.parse(wrong_pk, token)


@pytest.mark.filterwarnings("default::DeprecationWarning")
def test_v2_emits_deprecation_warning_at_caller():
    local = ProtocolVersion2.generate_symmetric_key()
    with pytest.warns(DeprecationWarning, match="PASETO v2 is deprecated") as record:
        paseto.create(key=local, claims={})
    assert record[0].filename == __file__
