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
