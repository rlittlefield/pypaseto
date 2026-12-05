import pytest

import paseto
from paseto.exceptions import PasetoException
from paseto.helpers import b64decode, b64encode, pre_auth_encode
from paseto.protocols.v4 import ProtocolVersion4


def test_pae_spec_examples():
    assert pre_auth_encode() == b"\x00" * 8
    assert pre_auth_encode(b"") == b"\x01" + b"\x00" * 7 + b"\x00" * 8
    assert pre_auth_encode(b"test") == (
        b"\x01" + b"\x00" * 7 + b"\x04" + b"\x00" * 7 + b"test"
    )


@pytest.mark.parametrize("data", [b"", b"f", b"fo", b"foo", bytes(range(256))])
def test_b64_roundtrip(data):
    assert b64decode(b64encode(data)) == data


@pytest.mark.parametrize(
    "bad",
    [
        b"Zg==",  # padding
        b"Zh",  # non-canonical trailing bits ("f" is "Zg")
        b"Z+8",  # standard (not url-safe) alphabet
        b"Zm9v!",  # invalid character
        b"Z",  # impossible length
    ],
)
def test_b64_rejects_noncanonical(bad):
    with pytest.raises(PasetoException):
        b64decode(bad)


def test_malleated_token_rejected():
    key = ProtocolVersion4.generate_symmetric_key()
    token = paseto.create(key=key, claims={"a": 1})
    assert paseto.parse(key, token)
    for tampered in (token + "==", token[:-1] + chr(ord(token[-1]) ^ 1)):
        with pytest.raises(PasetoException):
            paseto.parse(key, tampered)
