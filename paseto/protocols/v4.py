from __future__ import annotations

import hmac
import secrets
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


class ProtocolVersion4(Protocol):
    """
    PASETO v4: XChaCha20 with BLAKE2b-MAC (``local``) and Ed25519
    (``public``). Recommended for new ``local`` tokens.
    """

    symmetric_key_byte_length = 32
    nonce_size = 32
    mac_size = 32
    sign_size = _crypto.SIGN_BYTES
    header = b"v4"
    _paserk_version = "k4"
    supports_implicit_assertions = True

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
            plaintext=data,
            header=cls.header + b".local.",
            key=key,
            footer=footer,
            implicit=implicit,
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
            implicit=implicit,
        )

    @classmethod
    def aead_encrypt(
        cls,
        plaintext: bytes,
        header: bytes,
        key,
        footer: bytes = b"",
        implicit: bytes = b"",
        _nonce_for_unit_testing: bytes = b"",
    ) -> bytes:
        if _nonce_for_unit_testing:
            nonce = _nonce_for_unit_testing
        else:
            nonce = secrets.token_bytes(cls.nonce_size)

        enc_key, auth_key, nonce2 = key.splitV4(nonce)
        ciphertext = _crypto.xchacha20_xor(plaintext, nonce2, enc_key)
        mac = _crypto.generichash(
            pre_auth_encode(header, nonce, ciphertext, footer, implicit),
            key=auth_key,
            outlen=cls.mac_size,
        )

        return bytes(
            PasetoMessage(
                header=header, payload=nonce + ciphertext + mac, footer=footer
            )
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
        if len(decoded) < cls.nonce_size + cls.mac_size:
            raise PasetoException("Truncated or invalid token")

        nonce = decoded[: cls.nonce_size]
        ciphertext = decoded[cls.nonce_size : -cls.mac_size]
        mac = decoded[-cls.mac_size :]
        enc_key, auth_key, nonce2 = key.splitV4(nonce)
        calc = _crypto.generichash(
            pre_auth_encode(header, nonce, ciphertext, footer, implicit),
            key=auth_key,
            outlen=cls.mac_size,
        )
        if not hmac.compare_digest(calc, mac):
            raise PasetoException("Invalid MAC for given ciphertext.")

        return _crypto.xchacha20_xor(ciphertext, nonce2, enc_key)

    @classmethod
    def sign(
        cls, data: bytes, key, footer: bytes = b"", implicit: bytes = b""
    ) -> bytes:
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
            pre_auth_encode(header, data, footer, implicit), key.key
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
                pre_auth_encode(given_header, message, footer, implicit),
                public_key.key,
            )
        except _crypto.SignatureError as e:
            raise PasetoException("Invalid signature for this message") from e
        return message
