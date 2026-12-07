"""
The KEMs (key encapsulation mechanisms) behind ``k5.seal`` and ``k6.seal``.

ML-KEM (FIPS 203) comes from the optional ``cryptography`` dependency. X-Wing
(draft-connolly-cfrg-xwing-kem) combines ML-KEM-768 with libsodium's X25519,
and stays secure as long as either of them does.
"""

from __future__ import annotations

import hashlib
import secrets
from typing import Any

import nacl.bindings as _nacl
import nacl.exceptions

from paseto.exceptions import PasetoException

_INSTALL_HINT = (
    'sealing v5/v6 keys needs ML-KEM support: pip install "paseto[experimental]"'
)
_X25519_BYTES = 32


class MLKEM:
    """ML-KEM. The secret key is the 64-byte seed, ``d || z``."""

    secret_key_bytes = 64

    def __init__(self, size: int, public_key_bytes: int, ciphertext_bytes: int) -> None:
        self.name = f"ML-KEM-{size}"
        self.public_key_bytes = public_key_bytes
        self.ciphertext_bytes = ciphertext_bytes
        self._class_prefix = f"MLKEM{size}"

    def _load(self, kind: str, constructor: str, data: bytes) -> Any:
        try:
            from cryptography.exceptions import UnsupportedAlgorithm
            from cryptography.hazmat.primitives.asymmetric import mlkem
        except ImportError as e:  # cryptography missing, or too old
            raise PasetoException(_INSTALL_HINT) from e
        try:
            key_class = getattr(mlkem, f"{self._class_prefix}{kind}Key")
            return getattr(key_class, constructor)(data)
        except UnsupportedAlgorithm as e:  # built against old OpenSSL
            raise PasetoException(
                f"{self.name} is not supported by this build of cryptography "
                "(needs OpenSSL 3.5+, AWS-LC or BoringSSL)"
            ) from e
        except ValueError as e:  # e.g. fails FIPS 203's modulus check
            raise PasetoException(f"invalid {self.name} {kind.lower()} key") from e

    def _secret_key(self, seed: bytes) -> Any:
        return self._load("Private", "from_seed_bytes", seed)

    def _public_key(self, public_key: bytes) -> Any:
        return self._load("Public", "from_public_bytes", public_key)

    def public_key(self, secret_key: bytes) -> bytes:
        public: bytes = self._secret_key(secret_key).public_key().public_bytes_raw()
        return public

    def check_public_key(self, public_key: bytes) -> None:
        self._public_key(public_key)

    def encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]:
        """Return (shared secret, ciphertext)."""
        shared, ciphertext = self._public_key(public_key).encapsulate()
        return shared, ciphertext

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        # A tampered ciphertext of the right length doesn't fail here: it gives
        # an unrelated secret, so the PASERK's tag check fails.
        shared: bytes = self._secret_key(secret_key).decapsulate(ciphertext)
        return shared


def _x25519(secret: bytes, public: bytes) -> bytes:
    try:
        return bytes(_nacl.crypto_scalarmult(secret, public))
    except (nacl.exceptions.CryptoError, nacl.exceptions.RuntimeError) as e:
        # A low-order point, which no honest key or ciphertext contains.
        # X-Wing allows it, but libsodium (so paserk-php too) refuses it.
        raise PasetoException("invalid X25519 public key") from e


class XWing:
    """X-Wing: ML-KEM-768 and X25519. The secret key is a 32-byte seed."""

    name = "X-Wing"
    secret_key_bytes = 32
    public_key_bytes = 1184 + _X25519_BYTES
    ciphertext_bytes = 1088 + _X25519_BYTES

    _LABEL = b"\\.//^\\"

    def __init__(self, mlkem: MLKEM) -> None:
        self._mlkem = mlkem

    @staticmethod
    def _expand(secret_key: bytes) -> tuple[bytes, bytes, bytes]:
        """Return (ML-KEM seed, X25519 secret key, X25519 public key)."""
        expanded = hashlib.shake_256(secret_key).digest(96)
        x_secret = expanded[64:]
        return expanded[:64], x_secret, bytes(_nacl.crypto_scalarmult_base(x_secret))

    def _combine(self, *parts: bytes) -> bytes:
        return hashlib.sha3_256(b"".join(parts) + self._LABEL).digest()

    def public_key(self, secret_key: bytes) -> bytes:
        seed, _, x_public = self._expand(secret_key)
        return self._mlkem.public_key(seed) + x_public

    def check_public_key(self, public_key: bytes) -> None:
        self._mlkem.check_public_key(public_key[:-_X25519_BYTES])

    def encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]:
        """Return (shared secret, ciphertext)."""
        x_public = public_key[-_X25519_BYTES:]
        m_shared, m_ciphertext = self._mlkem.encapsulate(public_key[:-_X25519_BYTES])
        ephemeral = secrets.token_bytes(_X25519_BYTES)
        x_ciphertext = bytes(_nacl.crypto_scalarmult_base(ephemeral))
        x_shared = _x25519(ephemeral, x_public)
        shared = self._combine(m_shared, x_shared, x_ciphertext, x_public)
        return shared, m_ciphertext + x_ciphertext

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        seed, x_secret, x_public = self._expand(secret_key)
        x_ciphertext = ciphertext[-_X25519_BYTES:]
        m_shared = self._mlkem.decapsulate(seed, ciphertext[:-_X25519_BYTES])
        x_shared = _x25519(x_secret, x_ciphertext)
        return self._combine(m_shared, x_shared, x_ciphertext, x_public)


ML_KEM_1024 = MLKEM(1024, public_key_bytes=1568, ciphertext_bytes=1568)
X_WING = XWing(MLKEM(768, public_key_bytes=1184, ciphertext_bytes=1088))
