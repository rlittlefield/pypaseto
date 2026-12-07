from __future__ import annotations

from typing import Any, ClassVar


class Protocol:
    """
    Base class for the PASETO protocol versions.

    Pass a subclass, such as ``ProtocolVersion4``, wherever a ``protocol`` is
    expected. The methods here are the low-level operations on raw bytes: they
    don't check claims, not even ``exp``. Use ``Builder`` and ``Parser`` instead.
    """

    symmetric_key_byte_length: ClassVar[int]
    nonce_size: ClassVar[int]
    mac_size: ClassVar[int]
    sign_size: ClassVar[int]
    header: ClassVar[bytes]
    supports_implicit_assertions: ClassVar[bool] = False
    # reject JSON claims and footers with duplicate keys, as the spec requires;
    # v2-v4 accepted them before it did, and will until pypaseto 4.0
    _unique_json_keys: ClassVar[bool] = False
    # the PASERK version of this protocol's keys, such as "k4"
    _paserk_version: ClassVar[str | None] = None

    @classmethod
    def encrypt(
        cls, data: bytes, key: Any, footer: bytes = b"", implicit: bytes = b""
    ) -> bytes:
        """Encrypt ``data`` into a ``local`` token."""
        raise NotImplementedError

    @classmethod
    def decrypt(
        cls,
        data: bytes,
        key: Any,
        footer: bytes | None = None,
        implicit: bytes = b"",
    ) -> bytes:
        """Decrypt a ``local`` token. If ``footer`` is given, it must match."""
        raise NotImplementedError

    @classmethod
    def sign(
        cls, data: bytes, key: Any, footer: bytes = b"", implicit: bytes = b""
    ) -> bytes:
        """Sign ``data`` into a ``public`` token."""
        raise NotImplementedError

    @classmethod
    def verify(
        cls,
        sign_msg: bytes,
        key: Any,
        footer: bytes | None = None,
        implicit: bytes = b"",
    ) -> bytes:
        """
        Verify a ``public`` token and return its payload. If ``footer`` is
        given, it must match.
        """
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
