"""
Keys for sealing v5 and v6 local keys (``k5.seal`` and ``k6.seal``).
**Experimental**; see :mod:`paseto.experimental`.

v2, v3 and v4 seal to the same keys that sign ``public`` tokens. ML-DSA keys
can only sign, so v5 and v6 need separate keys: ML-KEM-1024 for v5, and X-Wing
(ML-KEM-768 and X25519) for v6. Requires ``pip install "paseto[experimental]"``.
"""

from __future__ import annotations

import secrets

from paseto import _paserk_ops
from paseto.exceptions import InvalidVersionException, PasetoException
from paseto.helpers import b64decode, b64encode
from paseto.protocols.protocol import Protocol

from . import _kem
from .v5 import ProtocolVersion5
from .v6 import ProtocolVersion6


def _kem_for(protocol: type[Protocol]) -> _kem.MLKEM | _kem.XWing:
    if protocol is ProtocolVersion5:
        return _kem.ML_KEM_1024
    if protocol is ProtocolVersion6:
        return _kem.X_WING
    raise InvalidVersionException(
        "sealing keys are only for v5 and v6; other versions seal to an "
        "AsymmetricPublicKey"
    )


def _check_length(name: str, expected: int, key_material: bytes) -> None:
    if len(key_material) != expected:
        raise PasetoException(
            f"{name} keys must be {expected} bytes; {len(key_material)} given"
        )


class SealingSecretKey:
    """
    Opens sealed v5 or v6 local keys, with ``paseto.paserk.unseal()``.

    ``key_material`` is the 64-byte ML-KEM-1024 seed (``d || z``) for v5, or
    the 32-byte X-Wing seed for v6.
    """

    def __init__(self, key_material: bytes, protocol: type[Protocol]) -> None:
        self._kem = _kem_for(protocol)
        _check_length(
            f"{self._kem.name} secret", self._kem.secret_key_bytes, key_material
        )
        self.key = key_material
        self.protocol = protocol

    def __repr__(self) -> str:
        return f"<SealingSecretKey {self.protocol.header.decode()}>"

    @classmethod
    def generate(cls, protocol: type[Protocol]) -> SealingSecretKey:
        """A new random key for v5 or v6."""
        return cls(secrets.token_bytes(_kem_for(protocol).secret_key_bytes), protocol)

    def get_public_key(self) -> SealingPublicKey:
        """The matching public key, to give to whoever seals keys for you."""
        return SealingPublicKey(self._kem.public_key(self.key), self.protocol)

    def raw_bytes(self) -> bytes:
        """The raw secret key: a 64-byte seed for v5, or 32 bytes for v6."""
        return self.key

    def encode(self) -> bytes:
        """
        The raw secret key as unpadded base64url. PASERK has no type for
        sealing keys, so this is how to store one.
        """
        return b64encode(self.key)

    @classmethod
    def from_encoded_string(
        cls, encoded: str | bytes, protocol: type[Protocol]
    ) -> SealingSecretKey:
        """Load a key from ``encode()``'s output."""
        return cls(b64decode(encoded), protocol)

    def _unseal(self, header: bytes, data: bytes) -> bytes:
        size = self._kem.ciphertext_bytes
        v5 = self.protocol is ProtocolVersion5
        tag_size = 48 if v5 else 32
        if len(data) != tag_size + size + 32:
            raise PasetoException("invalid sealed key")
        tag, xc, edk = _paserk_ops._split(data, tag_size, size)
        xk = self._kem.decapsulate(self.key, xc)
        op = _paserk_ops.pke_decrypt_v3 if v5 else _paserk_ops.pke_decrypt_v6
        return op(header, tag, edk, xk, xc, self._kem.public_key(self.key))


class SealingPublicKey:
    """
    Seals v5 or v6 local keys, with ``paseto.paserk.seal()``.

    ``key_material`` is the 1568-byte ML-KEM-1024 encapsulation key for v5, or
    the 1216-byte X-Wing one for v6.
    """

    def __init__(self, key_material: bytes, protocol: type[Protocol]) -> None:
        self._kem = _kem_for(protocol)
        _check_length(
            f"{self._kem.name} public", self._kem.public_key_bytes, key_material
        )
        self._kem.check_public_key(key_material)
        self.key = key_material
        self.protocol = protocol

    def __repr__(self) -> str:
        return f"<SealingPublicKey {self.protocol.header.decode()}>"

    def raw_bytes(self) -> bytes:
        """The raw public key: 1568 bytes for v5, or 1216 for v6."""
        return self.key

    def encode(self) -> bytes:
        """The raw public key as unpadded base64url."""
        return b64encode(self.key)

    @classmethod
    def from_encoded_string(
        cls, encoded: str | bytes, protocol: type[Protocol]
    ) -> SealingPublicKey:
        """Load a key from ``encode()``'s output."""
        return cls(b64decode(encoded), protocol)

    def _seal(self, header: bytes, plaintext: bytes) -> bytes:
        xk, xc = self._kem.encapsulate(self.key)
        v5 = self.protocol is ProtocolVersion5
        op = _paserk_ops.pke_encrypt_v3 if v5 else _paserk_ops.pke_encrypt_v6
        return op(header, plaintext, xk, xc, self.key)


__all__ = ["SealingPublicKey", "SealingSecretKey"]
