"""ML-DSA (FIPS 204) via the optional ``cryptography`` dependency."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any

from paseto.exceptions import PasetoException

SEED_BYTES = 32

_INSTALL_HINT = (
    'PASETO v5/v6 public tokens need ML-DSA support: pip install "paseto[experimental]"'
)


class SignatureError(ValueError):
    """Raised when an ML-DSA signature does not verify."""


@dataclass(frozen=True)
class ParameterSet:
    name: str
    public_key_bytes: int
    signature_bytes: int

    def _backend(self) -> tuple[Any, Any, Any]:
        """Return (private key class, public key class, cryptography.exceptions)."""
        try:
            from cryptography import exceptions
            from cryptography.hazmat.primitives.asymmetric import mldsa
        except ImportError as e:  # cryptography missing, or older than 48
            raise PasetoException(_INSTALL_HINT) from e
        suffix = self.name.split("-")[-1]  # "44" / "87"
        return (
            getattr(mldsa, f"MLDSA{suffix}PrivateKey"),
            getattr(mldsa, f"MLDSA{suffix}PublicKey"),
            exceptions,
        )

    def _private_key(self, seed: bytes) -> Any:
        private_cls, _, exceptions = self._backend()
        try:
            return private_cls.from_seed_bytes(seed)
        except exceptions.UnsupportedAlgorithm as e:  # built against old OpenSSL
            raise PasetoException(
                f"{self.name} is not supported by this build of cryptography "
                "(needs OpenSSL 3.5+, AWS-LC or BoringSSL)"
            ) from e

    def generate_seed(self) -> bytes:
        return secrets.token_bytes(SEED_BYTES)

    def public_key_from_seed(self, seed: bytes) -> bytes:
        public_key: bytes = self._private_key(seed).public_key().public_bytes_raw()
        if len(public_key) != self.public_key_bytes:
            raise PasetoException(f"Invalid {self.name} public key length")
        return public_key

    def sign(self, seed: bytes, message: bytes) -> bytes:
        # pure ML-DSA.Sign with an empty context string (not HashML-DSA)
        signature: bytes = self._private_key(seed).sign(message)
        if len(signature) != self.signature_bytes:
            raise PasetoException(f"Invalid {self.name} signature length")
        return signature

    def verify(self, public_key: bytes, signature: bytes, message: bytes) -> None:
        _, public_cls, exceptions = self._backend()
        try:
            key = public_cls.from_public_bytes(public_key)
            key.verify(signature, message)
        except (exceptions.InvalidSignature, ValueError) as e:
            raise SignatureError("invalid signature") from e


ML_DSA_44 = ParameterSet("ML-DSA-44", public_key_bytes=1312, signature_bytes=2420)
ML_DSA_87 = ParameterSet("ML-DSA-87", public_key_bytes=2592, signature_bytes=4627)
