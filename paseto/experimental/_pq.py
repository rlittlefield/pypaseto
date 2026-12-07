"""Shared implementation of the PASETO v5/v6 ("post-quantum") protocols.

v5 and v6 reuse the v3 and v4 ``local`` constructions unchanged except for
the header, and sign ``public`` tokens with pure ML-DSA (FIPS 204) using a
32-byte seed as the secret key. They also tighten token parsing; see
``_split_token``.
"""

from __future__ import annotations

import hmac
from typing import TYPE_CHECKING, ClassVar

from paseto.exceptions import (
    InvalidPurposeException,
    InvalidVersionException,
    PasetoException,
)
from paseto.helpers import PasetoMessage, b64decode, pre_auth_encode
from paseto.protocols.protocol import Protocol
from paseto.protocols.v3 import ProtocolVersion3
from paseto.protocols.v4 import ProtocolVersion4

from . import _mldsa

if TYPE_CHECKING:
    from paseto.keys.asymmetric_key import AsymmetricSecretKey
    from paseto.keys.symmetric_key import SymmetricKey


class PostQuantumProtocol(Protocol):
    symmetric_key_byte_length = 32
    nonce_size = 32
    supports_implicit_assertions = True
    _unique_json_keys = True

    # the v3/v4 protocol whose local construction this version reuses
    _local_construction: ClassVar[type[ProtocolVersion3] | type[ProtocolVersion4]]
    _signature_scheme: ClassVar[_mldsa.ParameterSet]

    @classmethod
    def generate_asymmetric_secret_key(cls) -> AsymmetricSecretKey:
        from paseto.keys.asymmetric_key import AsymmetricSecretKey

        return AsymmetricSecretKey.generate(protocol=cls)

    @classmethod
    def generate_symmetric_key(cls) -> SymmetricKey:
        from paseto.keys.symmetric_key import SymmetricKey

        return SymmetricKey.generate(protocol=cls)

    # -- key handling (used by AsymmetricSecretKey / AsymmetricPublicKey) --

    @classmethod
    def _load_secret_key(cls, key_material: bytes) -> bytes:
        if len(key_material) != _mldsa.SEED_BYTES:
            raise PasetoException(
                f"{cls._signature_scheme.name} secret keys must be a {_mldsa.SEED_BYTES}-byte "
                f"seed; {len(key_material)} bytes given"
            )
        return key_material

    @classmethod
    def _load_public_key(cls, key_material: bytes) -> bytes:
        if len(key_material) != cls._signature_scheme.public_key_bytes:
            raise PasetoException(
                f"{cls._signature_scheme.name} public keys must be "
                f"{cls._signature_scheme.public_key_bytes} bytes; {len(key_material)} given"
            )
        return key_material

    @classmethod
    def _generate_secret_key(cls) -> bytes:
        return cls._signature_scheme.generate_seed()

    @classmethod
    def _public_key_from_secret(cls, secret_key: bytes) -> bytes:
        return cls._signature_scheme.public_key_from_seed(secret_key)

    # -- token structure --

    @classmethod
    def _split_token(
        cls, token: bytes, purpose: bytes, expected_footer: bytes | None
    ) -> tuple[bytes, bytes, bytes]:
        """
        Apply the v5/v6 "Token Parsing and Footer Handling" rules.

        Returns (header, encoded_payload, actual_footer). The actual footer is
        always returned so it is authenticated even when the caller supplied
        no expected footer; an expected footer (even b"") must match it.
        """
        if isinstance(token, str):
            token = token.encode()
        header = cls.header + b"." + purpose + b"."
        parts = token.split(b".")
        if len(parts) not in (3, 4):
            raise PasetoException("Truncated or invalid token")
        if not hmac.compare_digest(parts[0] + b"." + parts[1] + b".", header):
            raise PasetoException("Invalid message header.")
        if not parts[2]:
            raise PasetoException("Empty token payload")
        footer = b""
        if len(parts) == 4:
            if not parts[3]:
                raise PasetoException("Empty token footer")
            footer = b64decode(parts[3])
        if expected_footer is not None and not hmac.compare_digest(
            expected_footer, footer
        ):
            raise PasetoException("Invalid message footer")
        return header, parts[2], footer

    @classmethod
    def _check_key(cls, key, allowed_types: tuple[str, ...]) -> None:
        # algorithm lucidity: the key, not the token header, picks the algorithm
        if key.protocol is not cls:
            raise InvalidVersionException(
                "The given key is not intended for this version of PASETO."
            )
        if key.key_type not in allowed_types:
            raise InvalidPurposeException(
                "The given key is not intended for this purpose."
            )

    # -- local --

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
        cls._check_key(key, ("local",))
        if len(key.key) != cls.symmetric_key_byte_length:
            raise PasetoException("Local keys must be 32 bytes")
        return cls._local_construction.aead_encrypt(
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
        cls._check_key(key, ("local",))
        if len(key.key) != cls.symmetric_key_byte_length:
            raise PasetoException("Local keys must be 32 bytes")
        header, payload, actual_footer = cls._split_token(data, b"local", footer)
        return cls._local_construction.aead_decrypt(
            message=header + payload,
            header=header,
            key=key,
            footer=actual_footer,
            implicit=implicit,
        )

    # -- public --

    @classmethod
    def sign(
        cls, data: bytes, key, footer: bytes = b"", implicit: bytes = b""
    ) -> bytes:
        cls._check_key(key, ("public_sk",))
        header = cls.header + b".public."
        public_key = key.get_public_key().key
        signature = cls._signature_scheme.sign(
            key.key, pre_auth_encode(public_key, header, data, footer, implicit)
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
        cls._check_key(key, ("public_pk", "public_sk"))
        public_key = key.get_public_key().key
        if len(public_key) != cls._signature_scheme.public_key_bytes:
            raise PasetoException("Invalid public key length")

        header, payload, actual_footer = cls._split_token(sign_msg, b"public", footer)
        decoded = b64decode(payload)
        if len(decoded) < cls.sign_size:
            raise PasetoException("Invalid signature for this message")
        message = decoded[: -cls.sign_size]
        signature = decoded[-cls.sign_size :]
        try:
            cls._signature_scheme.verify(
                public_key,
                signature,
                pre_auth_encode(public_key, header, message, actual_footer, implicit),
            )
        except _mldsa.SignatureError as e:
            raise PasetoException("Invalid signature for this message") from e
        return message
