from __future__ import annotations

import secrets
from typing import cast

from Cryptodome.Hash import SHA384
from Cryptodome.Protocol.KDF import HKDF

from paseto import _crypto
from paseto.helpers import b64decode, b64encode
from paseto.protocols.protocol import Protocol
from paseto.protocols.v2 import ProtocolVersion2
from paseto.protocols.v3 import ProtocolVersion3
from paseto.protocols.v4 import ProtocolVersion4


class SymmetricKey:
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
        protocol = protocol or ProtocolVersion4
        return cls(
            key_material=secrets.token_bytes(protocol.symmetric_key_byte_length),
            protocol=protocol,
        )

    @classmethod
    def v2(cls, key_material: bytes) -> SymmetricKey:
        return cls(key_material=key_material, protocol=ProtocolVersion2)

    @classmethod
    def v3(cls, key_material: bytes) -> SymmetricKey:
        return cls(key_material=key_material, protocol=ProtocolVersion3)

    @classmethod
    def v4(cls, key_material: bytes) -> SymmetricKey:
        return cls(key_material=key_material, protocol=ProtocolVersion4)

    def encode(self) -> bytes:
        """The key as unpadded base64url."""
        return b64encode(self.key)

    @classmethod
    def from_encoded_string(
        cls, encoded: str | bytes, protocol: type[Protocol] | None = None
    ) -> SymmetricKey:
        return cls(key_material=b64decode(encoded), protocol=protocol)

    def splitV3(self, salt: bytes) -> tuple[bytes, bytes, bytes]:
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
        tmp = _crypto.generichash(self.INFO_ENCRYPTION + salt, key=self.key, outlen=56)
        enc_key = tmp[:32]
        nonce = tmp[32:]
        auth_key = _crypto.generichash(
            self.INFO_AUTHENTICATION + salt, key=self.key, outlen=32
        )
        return enc_key, auth_key, nonce
