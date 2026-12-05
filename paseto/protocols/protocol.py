from __future__ import annotations

from typing import Any, ClassVar


class Protocol:
    """Base class for the PASETO protocol versions."""

    symmetric_key_byte_length: ClassVar[int]
    nonce_size: ClassVar[int]
    mac_size: ClassVar[int]
    sign_size: ClassVar[int]
    header: ClassVar[bytes]
    supports_implicit_assertions: ClassVar[bool] = False

    @classmethod
    def encrypt(
        cls, data: bytes, key: Any, footer: bytes = b"", implicit: bytes = b""
    ) -> bytes:
        raise NotImplementedError

    @classmethod
    def decrypt(
        cls,
        data: bytes,
        key: Any,
        footer: bytes | None = None,
        implicit: bytes = b"",
    ) -> bytes:
        raise NotImplementedError

    @classmethod
    def sign(
        cls, data: bytes, key: Any, footer: bytes = b"", implicit: bytes = b""
    ) -> bytes:
        raise NotImplementedError

    @classmethod
    def verify(
        cls,
        sign_msg: bytes,
        key: Any,
        footer: bytes | None = None,
        implicit: bytes = b"",
    ) -> bytes:
        raise NotImplementedError

    # Asymmetric key handling for protocols beyond the built-in v2/v3/v4.
    # AsymmetricSecretKey / AsymmetricPublicKey delegate to these, so new
    # protocols (e.g. paseto.experimental) don't need changes to the key
    # classes.

    @classmethod
    def _load_secret_key(cls, key_material: bytes) -> bytes:
        """Validate/normalize secret key material; return what to store."""
        raise NotImplementedError

    @classmethod
    def _load_public_key(cls, key_material: bytes) -> bytes:
        """Validate/normalize public key material; return what to store."""
        raise NotImplementedError

    @classmethod
    def _generate_secret_key(cls) -> bytes:
        raise NotImplementedError

    @classmethod
    def _public_key_from_secret(cls, secret_key: bytes) -> bytes:
        raise NotImplementedError
