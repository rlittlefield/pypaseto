from __future__ import annotations

import secrets
from typing import cast

from Cryptodome.Hash import SHA384
from Cryptodome.Protocol.KDF import HKDF

from paseto import _crypto
from paseto.exceptions import PasetoException
from paseto.helpers import b64decode, b64encode
from paseto.protocols.protocol import Protocol
from paseto.protocols.v2 import ProtocolVersion2
from paseto.protocols.v3 import ProtocolVersion3
from paseto.protocols.v4 import ProtocolVersion4


class SymmetricKey:
    """
    A key for ``local`` tokens, which both encrypts and decrypts.

    ``key_material`` must be 32 random bytes; use ``generate()`` to make a
    new key. ``protocol`` defaults to v4.
    """

    key_type = "local"

    INFO_ENCRYPTION = b"paseto-encryption-key"
    INFO_AUTHENTICATION = b"paseto-auth-key-for-aead"

    def __init__(
        self, key_material: bytes, protocol: type[Protocol] | None = None
    ) -> None:
        self.key = key_material
        self.protocol: type[Protocol] = protocol or ProtocolVersion4

    def __repr__(self) -> str:
        # never include key material in reprs/logs
        return f"<SymmetricKey {self.protocol.header.decode()}>"

    @classmethod
    def generate(cls, protocol: type[Protocol] | None = None) -> SymmetricKey:
        """A new random key. ``protocol`` defaults to v4."""
        protocol = protocol or ProtocolVersion4
        return cls(
            key_material=secrets.token_bytes(protocol.symmetric_key_byte_length),
            protocol=protocol,
        )

    def to_paserk(self) -> str:
        """This key as a PASERK string (contains the key: keep it secret)."""
        from paseto import paserk

        return paserk.serialize(self)

    def paserk_id(self) -> str:
        """This key's PASERK ID (``k4.lid.…``), safe to use as a footer ``kid``."""
        from paseto import paserk

        return paserk.key_id(self)

    @classmethod
    def from_paserk(cls, paserk_string: str, protocol: type[Protocol]) -> SymmetricKey:
        """Load a ``local`` PASERK for the expected protocol version."""
        from paseto import paserk

        key = paserk.deserialize(paserk_string, protocol)
        if not isinstance(key, cls):
            raise PasetoException(f"expected a local PASERK, got {type(key).__name__}")
        return key

    @classmethod
    def v2(cls, key_material: bytes) -> SymmetricKey:
        """A v2 key from its 32 raw bytes (deprecated version)."""
        return cls(key_material=key_material, protocol=ProtocolVersion2)

    @classmethod
    def v3(cls, key_material: bytes) -> SymmetricKey:
        """A v3 key from its 32 raw bytes."""
        return cls(key_material=key_material, protocol=ProtocolVersion3)

    @classmethod
    def v4(cls, key_material: bytes) -> SymmetricKey:
        """A v4 key from its 32 raw bytes."""
        return cls(key_material=key_material, protocol=ProtocolVersion4)

    def encode(self) -> bytes:
        """The key as unpadded base64url."""
        return b64encode(self.key)

    @classmethod
    def from_encoded_string(
        cls, encoded: str | bytes, protocol: type[Protocol] | None = None
    ) -> SymmetricKey:
        """Load a key from ``encode()``'s output. ``protocol`` defaults to v4."""
        return cls(key_material=b64decode(encoded), protocol=protocol)

    def splitV3(self, salt: bytes) -> tuple[bytes, bytes, bytes]:
        """Derive v3's encryption key, authentication key and nonce (internal)."""
        # with num_keys=1, HKDF returns a single bytes key
        tmp = cast(
            bytes,
            HKDF(
                master=self.key,
                key_len=48,
                context=self.INFO_ENCRYPTION + salt,
                hashmod=SHA384,
                num_keys=1,
                salt=b"",
            ),
        )
        enc_key = tmp[:32]
        nonce = tmp[32:]
        auth_key = cast(
            bytes,
            HKDF(
                master=self.key,
                key_len=48,
                context=self.INFO_AUTHENTICATION + salt,
                hashmod=SHA384,
                num_keys=1,
                salt=b"",
            ),
        )
        return enc_key, auth_key, nonce

    def splitV4(self, salt: bytes) -> tuple[bytes, bytes, bytes]:
        """Derive v4's encryption key, authentication key and nonce (internal)."""
        tmp = _crypto.generichash(self.INFO_ENCRYPTION + salt, key=self.key, outlen=56)
        enc_key = tmp[:32]
        nonce = tmp[32:]
        auth_key = _crypto.generichash(
            self.INFO_AUTHENTICATION + salt, key=self.key, outlen=32
        )
        return enc_key, auth_key, nonce
