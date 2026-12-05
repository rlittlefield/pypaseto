"""Thin wrappers around the libsodium primitives PASETO v2/v4 need.

libsodium is provided by PyNaCl, which ships it inside its wheels, so no
system library is needed. Raw XChaCha20 (without Poly1305), used by v4.local,
is not exposed by PyNaCl and comes from pycryptodomex instead.
"""

from __future__ import annotations

import nacl.bindings as _nacl
from Cryptodome.Cipher import ChaCha20
from nacl.exceptions import CryptoError

SIGN_BYTES: int = _nacl.crypto_sign_BYTES  # 64
SIGN_PUBLICKEYBYTES: int = _nacl.crypto_sign_PUBLICKEYBYTES  # 32
SIGN_SECRETKEYBYTES: int = _nacl.crypto_sign_SECRETKEYBYTES  # 64
SIGN_SEEDBYTES: int = _nacl.crypto_sign_SEEDBYTES  # 32
XCHACHA20POLY1305_NPUBBYTES: int = _nacl.crypto_aead_xchacha20poly1305_ietf_NPUBBYTES


class SignatureError(ValueError):
    """Raised when a detached signature does not verify."""


def generichash(data: bytes, key: bytes = b"", outlen: int = 32) -> bytes:
    """Keyed or unkeyed BLAKE2b."""
    return _nacl.crypto_generichash_blake2b_salt_personal(
        data, digest_size=outlen, key=key
    )


def xchacha20_xor(data: bytes, nonce: bytes, key: bytes) -> bytes:
    """Raw XChaCha20 keystream XOR (libsodium's crypto_stream_xchacha20_xor)."""
    if len(nonce) != 24:
        raise ValueError("XChaCha20 nonce must be 24 bytes")
    return ChaCha20.new(key=key, nonce=nonce).encrypt(data)


def aead_xchacha20poly1305_encrypt(
    message: bytes, ad: bytes, nonce: bytes, key: bytes
) -> bytes:
    return _nacl.crypto_aead_xchacha20poly1305_ietf_encrypt(message, ad, nonce, key)


def aead_xchacha20poly1305_decrypt(
    ciphertext: bytes, ad: bytes, nonce: bytes, key: bytes
) -> bytes:
    try:
        return _nacl.crypto_aead_xchacha20poly1305_ietf_decrypt(
            ciphertext, ad, nonce, key
        )
    except CryptoError as e:
        raise ValueError("decryption failed") from e


def sign_keypair() -> tuple[bytes, bytes]:
    """Return a fresh Ed25519 (public_key, secret_key) pair."""
    return _nacl.crypto_sign_keypair()


def sign_seed_keypair(seed: bytes) -> tuple[bytes, bytes]:
    """Return the Ed25519 (public_key, secret_key) pair for a 32-byte seed."""
    return _nacl.crypto_sign_seed_keypair(seed)


def sign_sk_to_pk(secret_key: bytes) -> bytes:
    return _nacl.crypto_sign_ed25519_sk_to_pk(secret_key)


def sign_detached(message: bytes, secret_key: bytes) -> bytes:
    # crypto_sign returns signature || message; Ed25519 signatures are a fixed
    # 64 bytes, so the detached signature is the prefix.
    return _nacl.crypto_sign(message, secret_key)[:SIGN_BYTES]


def verify_detached(signature: bytes, message: bytes, public_key: bytes) -> None:
    if len(signature) != SIGN_BYTES or len(public_key) != SIGN_PUBLICKEYBYTES:
        raise SignatureError("invalid signature")
    try:
        _nacl.crypto_sign_open(signature + message, public_key)
    except CryptoError as e:
        raise SignatureError("invalid signature") from e
