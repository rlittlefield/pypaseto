import pytest

import paseto
from paseto import _crypto
from paseto.exceptions import PasetoException
from paseto.helpers import (
    PasetoMessage,
    _extract_footer_unsafe,
    b64decode,
    b64encode,
    pre_auth_encode,
)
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


def test_paseto_message_string_roundtrip():
    text = "v4.local.cGF5bG9hZA.Zm9vdGVy"
    message = PasetoMessage.from_string(text)
    assert (message.header, message.payload, message.footer) == (
        b"v4.local.",
        b"payload",
        b"footer",
    )
    assert str(message) == text
    for bad in ("v4.local", "v4.local.a.b.c"):
        with pytest.raises(PasetoException, match="Truncated"):
            PasetoMessage.from_string(bad)


def test_extract_footer_accepts_str():
    assert _extract_footer_unsafe("v4.local.cGF5bG9hZA.Zm9vdGVy") == b"footer"
    assert _extract_footer_unsafe("v4.local.cGF5bG9hZA") == b""


def test_crypto_wrappers_check_sizes():
    # a 12-byte nonce would silently select a different cipher (ChaCha20)
    with pytest.raises(ValueError, match="24 bytes"):
        _crypto.xchacha20_xor(b"data", bytes(12), bytes(32))
    # crypto_sign_open takes signature || message, so a short signature would
    # otherwise borrow bytes from the message
    with pytest.raises(_crypto.SignatureError):
        _crypto.verify_detached(bytes(63), b"message", bytes(32))
    with pytest.raises(_crypto.SignatureError):
        _crypto.verify_detached(bytes(64), b"message", bytes(31))
