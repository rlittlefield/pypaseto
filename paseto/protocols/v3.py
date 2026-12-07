from __future__ import annotations

import hmac
import secrets
from hashlib import sha384
from typing import TYPE_CHECKING

from Cryptodome.Cipher import AES
from Cryptodome.Hash import SHA384
from Cryptodome.PublicKey import ECC
from Cryptodome.Signature import DSS

from paseto.exceptions import (
    InvalidPurposeException,
    InvalidVersionException,
    PasetoException,
    PasetoValidationError,
)
from paseto.helpers import PasetoMessage, b64decode, pre_auth_encode, split_footer

from .protocol import Protocol

# Order of the P-384 group (SEC 2 / FIPS 186-5), for low-S normalization.
P384_ORDER = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
    "581a0db248b0a77aecec196accc52973",
    16,
)


def _low_s(signature: bytes) -> bytes:
    """
    Return the low-S form of an r||s ECDSA signature.

    (r, s) and (r, n - s) are both valid signatures for the same message.
    paragonie/paseto (the reference implementation) only creates and accepts
    s <= n/2, so emitting the other form makes about half of all v3 public
    tokens unverifiable there. pycryptodome has no option for this.
    """
    r, s = signature[:48], int.from_bytes(signature[48:], "big")
    if s > P384_ORDER // 2:
        s = P384_ORDER - s
    return r + s.to_bytes(48, "big")


if TYPE_CHECKING:
    from paseto.keys.asymmetric_key import AsymmetricSecretKey
    from paseto.keys.symmetric_key import SymmetricKey


class ProtocolVersion3(Protocol):
    """
    PASETO v3, built from NIST-approved algorithms: AES-256-CTR with
    HMAC-SHA384 (``local``) and ECDSA over P-384 (``public``). Recommended
    for new ``public`` tokens.
    """

    symmetric_key_byte_length = 32
    nonce_size = 32
    mac_size = 48
    sign_size = 96
    header = b"v3"
    _paserk_version = "k3"
    supports_implicit_assertions = True
    cipher_mode = AES.MODE_CTR
    hash_algorithm = sha384

    @classmethod
    def generate_asymmetric_secret_key(cls) -> AsymmetricSecretKey:
        from paseto.keys.asymmetric_key import AsymmetricSecretKey

        return AsymmetricSecretKey.generate(protocol=cls)

    @classmethod
    def generate_symmetric_key(cls) -> SymmetricKey:
        from paseto.keys.symmetric_key import SymmetricKey

        return SymmetricKey.generate(protocol=cls)

    @classmethod
    def encrypt(cls, data, key, footer: bytes = b"", implicit: bytes = b""):
        return cls._encrypt(data=data, key=key, footer=footer, implicit=implicit)

    @classmethod
    def _encrypt(
        cls,
        data,
        key,
        footer: bytes = b"",
        implicit: bytes = b"",
        _nonce_for_unit_testing: bytes = b"",
    ):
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
    def decrypt(cls, data, key, footer: bytes | None = None, implicit: bytes = b""):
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
    def sign(cls, data: bytes, key, footer: bytes = b"", implicit: bytes = b""):
        if key.protocol is not cls:
            raise InvalidVersionException(
                "The given key is not intended for this version of PASETO."
            )
        if key.key_type != "public_sk":
            raise InvalidPurposeException(
                "The given key is not intended for this purpose."
            )

        header = cls.header + b".public."
        signer = DSS.new(
            key=key.ecc_key, mode="deterministic-rfc6979", encoding="binary"
        )
        pubkey = key.get_public_key().key
        hash_obj = SHA384.new(pre_auth_encode(pubkey, header, data, footer, implicit))
        signature = _low_s(signer.sign(hash_obj))
        if len(signature) != 96:
            raise PasetoException("Invalid signature length")
        return bytes(
            PasetoMessage(header=header, payload=data + signature, footer=footer)
        )

    @classmethod
    def verify(cls, sign_msg: bytes, key, footer: bytes | None = None, implicit=b""):
        if key.protocol is not cls:
            raise InvalidVersionException(
                "The given key is not intended for this version of PASETO."
            )
        if key.key_type not in ("public_pk", "public_sk"):
            raise InvalidPurposeException(
                "The given key is not intended for this purpose."
            )
        sign_msg, footer = split_footer(sign_msg, footer)
        expected_header = cls.header + b".public."
        header_length = len(expected_header)
        given_header = sign_msg[:header_length]
        if not hmac.compare_digest(expected_header, given_header):
            raise PasetoException("Invalid message header.")
        decoded = b64decode(sign_msg[header_length:])
        if len(decoded) < cls.sign_size:
            raise PasetoValidationError("Invalid signature for this message")
        message = decoded[: -cls.sign_size]
        signature = decoded[-cls.sign_size :]
        pubkey = key.get_public_key()
        if len(pubkey.key) != 49:
            raise PasetoException("Invalid public key length")
        try:
            # 49-byte compressed SEC1 point, as the v3 spec requires
            ecc_key = ECC.import_key(pubkey.key, curve_name="P-384")
        except ValueError as e:
            raise PasetoException("Invalid public key") from e
        verifier = DSS.new(key=ecc_key, mode="deterministic-rfc6979", encoding="binary")
        hash_obj = SHA384.new(
            pre_auth_encode(pubkey.key, given_header, message, footer, implicit)
        )
        try:
            verifier.verify(
                hash_obj,
                signature,
            )
        except ValueError as e:
            raise PasetoValidationError("Invalid signature for this message") from e
        return message

    @classmethod
    def aead_encrypt(
        cls,
        plaintext,
        header,
        key,
        footer: bytes = b"",
        implicit=b"",
        _nonce_for_unit_testing=b"",
    ):
        if _nonce_for_unit_testing:
            nonce = _nonce_for_unit_testing
        else:
            nonce = secrets.token_bytes(cls.nonce_size)

        enc_key, auth_key, nonce2 = key.splitV3(nonce)
        cipher = AES.new(enc_key, cls.cipher_mode, initial_value=nonce2, nonce=b"")
        ciphertext = cipher.encrypt(plaintext)
        mac = hmac.new(
            key=auth_key,
            msg=pre_auth_encode(header, nonce, ciphertext, footer, implicit),
            digestmod=cls.hash_algorithm,
        ).digest()
        return bytes(
            PasetoMessage(
                header=header, payload=nonce + ciphertext + mac, footer=footer
            )
        )

    @classmethod
    def aead_decrypt(cls, message, header, key, footer=b"", implicit=b""):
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
        enc_key, auth_key, nonce2 = key.splitV3(nonce)
        calc = hmac.new(
            key=auth_key,
            msg=pre_auth_encode(header, nonce, ciphertext, footer, implicit),
            digestmod=cls.hash_algorithm,
        ).digest()
        if not hmac.compare_digest(calc, mac):
            raise PasetoException("Invalid MAC for given ciphertext.")

        cipher = AES.new(enc_key, cls.cipher_mode, initial_value=nonce2, nonce=b"")
        return cipher.decrypt(ciphertext)
