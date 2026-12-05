from __future__ import annotations

import hmac
import os
import secrets
import sys
import warnings
from typing import TYPE_CHECKING

from paseto import _crypto
from paseto.exceptions import (
    InvalidPurposeException,
    InvalidVersionException,
    PasetoException,
)
from paseto.helpers import PasetoMessage, b64decode, pre_auth_encode, split_footer

from .protocol import Protocol

if TYPE_CHECKING:
    from paseto.keys.asymmetric_key import AsymmetricSecretKey
    from paseto.keys.symmetric_key import SymmetricKey

V2_DEPRECATION_MESSAGE = (
    "PASETO v2 is deprecated by the PASETO specification and will be removed "
    "in a future release of paseto. Use ProtocolVersion4 instead."
)


_PACKAGE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _warn_deprecated() -> None:
    # Attribute the warning to the first caller outside the paseto package,
    # so it is shown for both direct protocol use and paseto.create/parse.
    stacklevel = 2
    frame = sys._getframe(1)
    while frame.f_back is not None and os.path.abspath(
        frame.f_code.co_filename
    ).startswith(_PACKAGE_DIR + os.sep):
        frame = frame.f_back
        stacklevel += 1
    warnings.warn(V2_DEPRECATION_MESSAGE, DeprecationWarning, stacklevel=stacklevel)


class ProtocolVersion2(Protocol):
    """PASETO v2. Deprecated: use ProtocolVersion4 for new tokens."""

    symmetric_key_byte_length = 32
    nonce_size = _crypto.XCHACHA20POLY1305_NPUBBYTES
    mac_size = 32
    sign_size = _crypto.SIGN_BYTES
    header = b"v2"

    @classmethod
    def generate_asymmetric_secret_key(cls) -> AsymmetricSecretKey:
        from paseto.keys.asymmetric_key import AsymmetricSecretKey

        return AsymmetricSecretKey.generate(protocol=cls)

    @classmethod
    def generate_symmetric_key(cls) -> SymmetricKey:
        from paseto.keys.symmetric_key import SymmetricKey

        return SymmetricKey.generate(protocol=cls)

    @classmethod
    def encrypt(
        cls, data: bytes, key, footer: bytes = b"", implicit: bytes = b""
    ) -> bytes:
        _warn_deprecated()
        return cls._encrypt(data, key, footer, implicit)

    @classmethod
    def _encrypt(
        cls,
        data: bytes,
        key,
        footer: bytes = b"",
        implicit: bytes = b"",
        _nonce_for_unit_testing: bytes = b"",
    ) -> bytes:
        if key.protocol is not cls:
            raise InvalidVersionException(
                "The given key is not intended for this version of PASETO."
            )
        if key.key_type != "local":
            raise InvalidPurposeException(
                "The given key is not intended for this purpose."
            )

        return cls.aead_encrypt(
            data=data,
            header=cls.header + b".local.",
            key=key,
            footer=footer,
            _nonce_for_unit_testing=_nonce_for_unit_testing,
        )

    @classmethod
    def decrypt(
        cls,
        data: bytes,
        key,
        footer: bytes | None = None,
        implicit: bytes = b"",
    ) -> bytes:
        _warn_deprecated()
        if key.protocol is not cls:
            raise InvalidVersionException(
                "The given key is not intended for this version of PASETO."
            )
        if key.key_type != "local":
            raise InvalidPurposeException(
                "The given key is not intended for this purpose."
            )

        data, footer = split_footer(data, footer)
        return cls.aead_decrypt(
            message=data,
            header=cls.header + b".local.",
            key=key,
            footer=footer,
        )

    @classmethod
    def sign(
        cls, data: bytes, key, footer: bytes = b"", implicit: bytes = b""
    ) -> bytes:
        _warn_deprecated()
        if key.protocol is not cls:
            raise InvalidVersionException(
                "The given key is not intended for this version of PASETO."
            )
        if key.key_type != "public_sk":
            raise InvalidPurposeException(
                "The given key is not intended for this purpose."
            )

        header = cls.header + b".public."
        signature = _crypto.sign_detached(
            pre_auth_encode(header, data, footer), key.key
        )
        return bytes(
            PasetoMessage(header=header, payload=data + signature, footer=footer)
        )

    @classmethod
    def verify(
        cls,
        sign_msg: bytes,
        key,
        footer: bytes | None = None,
        implicit: bytes = b"",
    ) -> bytes:
        _warn_deprecated()
        if key.protocol is not cls:
            raise InvalidVersionException(
                "The given key is not intended for this version of PASETO."
            )
        if key.key_type not in ("public_pk", "public_sk"):
            raise InvalidPurposeException(
                "The given key is not intended for this purpose."
            )
        public_key = key.get_public_key()
        sign_msg, footer = split_footer(sign_msg, footer)

        expected_header = cls.header + b".public."
        header_length = len(expected_header)
        given_header = sign_msg[:header_length]
        if not hmac.compare_digest(expected_header, given_header):
            raise PasetoException("Invalid message header.")

        decoded = b64decode(sign_msg[header_length:])
        if len(decoded) < cls.sign_size:
            raise PasetoException("Invalid signature for this message")
        message = decoded[: -cls.sign_size]
        signature = decoded[-cls.sign_size :]

        try:
            _crypto.verify_detached(
                signature,
                pre_auth_encode(given_header, message, footer),
                public_key.key,
            )
        except _crypto.SignatureError as e:
            raise PasetoException("Invalid signature for this message") from e
        return message

    @classmethod
    def aead_encrypt(
        cls,
        data: bytes,
        header: bytes,
        key,
        footer: bytes = b"",
        implicit: bytes = b"",
        _nonce_for_unit_testing: bytes = b"",
    ) -> bytes:
        if _nonce_for_unit_testing:
            nonce_key = _nonce_for_unit_testing
        else:
            nonce_key = secrets.token_bytes(cls.nonce_size)

        # v2 derives the nonce from the random bytes and the message (BLAKE2b)
        nonce = _crypto.generichash(data, key=nonce_key, outlen=cls.nonce_size)

        ciphertext = _crypto.aead_xchacha20poly1305_encrypt(
            message=data,
            ad=pre_auth_encode(header, nonce, footer),
            nonce=nonce,
            key=key.key,
        )

        return bytes(
            PasetoMessage(header=header, payload=nonce + ciphertext, footer=footer)
        )

    @classmethod
    def aead_decrypt(
        cls,
        message: bytes,
        header: bytes,
        key,
        footer: bytes = b"",
        implicit: bytes = b"",
    ) -> bytes:
        expected_len = len(header)
        given_header = message[:expected_len]
        if not hmac.compare_digest(header, given_header):
            raise PasetoException("Invalid message header.")

        decoded = b64decode(message[expected_len:])
        nonce = decoded[: cls.nonce_size]
        ciphertext = decoded[cls.nonce_size :]
        try:
            return _crypto.aead_xchacha20poly1305_decrypt(
                ciphertext=ciphertext,
                ad=pre_auth_encode(header, nonce, footer),
                nonce=nonce,
                key=key.key,
            )
        except ValueError as e:
            raise PasetoException("Invalid MAC for given ciphertext.") from e
