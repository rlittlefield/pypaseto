"""
PASERK key-wrapping operations: pie (symmetric), PBKW (password) and PKE
(seal). Byte layouts follow the PASERK spec and paragonie/paserk-php.

Everything here composes primitives from PyNaCl (libsodium), pycryptodome
and the standard library; nothing is implemented from scratch. Every
function takes and returns raw bytes; ``paseto.paserk`` handles key objects,
headers and base64.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import struct

import nacl.bindings as _nacl
import nacl.exceptions
import nacl.pwhash.argon2id
from Cryptodome.Cipher import AES
from Cryptodome.Protocol import DH
from Cryptodome.PublicKey import ECC
from Cryptodome.PublicKey.ECC import EccKey

from . import _crypto
from .exceptions import PasetoException

# Domain separation prefixes from the spec.
_PIE_ENCRYPT, _PIE_AUTH = b"\x80", b"\x81"
_PBKW_ENCRYPT, _PBKW_AUTH = b"\xff", b"\xfe"
_PKE_ENCRYPT, _PKE_AUTH = b"\x01", b"\x02"
_PKE_V6_ENCRYPT, _PKE_V6_AUTH, _PKE_V6_NONCE = b"\x03", b"\x04", b"\xff"


def _aes_ctr(key: bytes, counter_block: bytes, data: bytes) -> bytes:
    # The 16-byte value is the whole initial counter block, as OpenSSL's
    # aes-256-ctr IV (and PASETO v3) uses it.
    return AES.new(key, AES.MODE_CTR, nonce=b"", initial_value=counter_block).encrypt(
        data
    )


def _hmac_sha384(key: bytes, message: bytes) -> bytes:
    return hmac.new(key, message, hashlib.sha384).digest()


def _check_tag(expected: bytes, given: bytes, what: str) -> None:
    if not hmac.compare_digest(expected, given):
        raise PasetoException(f"invalid {what}: wrong key or tampered data")


def _split(data: bytes, *sizes: int) -> list[bytes]:
    """Split fixed-size fields off the front; the rest is the last element."""
    if len(data) < sum(sizes):
        raise PasetoException("the wrapped key is too short")
    parts, offset = [], 0
    for size in sizes:
        parts.append(data[offset : offset + size])
        offset += size
    parts.append(data[offset:])
    return parts


# -- pie: symmetric key wrapping ---------------------------------------------


def _pie_v3_auth_key(header: bytes, wrapping_key: bytes, nonce: bytes) -> bytes:
    # k3 truncates this to 32 bytes: the spec text says HMAC-SHA384 without
    # truncation, but paragonie/paserk-php truncates and the official
    # vectors follow it. k5 follows the spec text in all three.
    auth_key = _hmac_sha384(wrapping_key, _PIE_AUTH + nonce)
    return auth_key[:32] if header.startswith(b"k3.") else auth_key


def pie_wrap_v3(header: bytes, plaintext: bytes, wrapping_key: bytes) -> bytes:
    nonce = secrets.token_bytes(32)
    x = _hmac_sha384(wrapping_key, _PIE_ENCRYPT + nonce)
    auth_key = _pie_v3_auth_key(header, wrapping_key, nonce)
    ciphertext = _aes_ctr(x[:32], x[32:], plaintext)
    tag = _hmac_sha384(auth_key, header + nonce + ciphertext)
    return tag + nonce + ciphertext


def pie_unwrap_v3(header: bytes, data: bytes, wrapping_key: bytes) -> bytes:
    tag, nonce, ciphertext = _split(data, 48, 32)
    auth_key = _pie_v3_auth_key(header, wrapping_key, nonce)
    _check_tag(_hmac_sha384(auth_key, header + nonce + ciphertext), tag, "pie tag")
    x = _hmac_sha384(wrapping_key, _PIE_ENCRYPT + nonce)
    return _aes_ctr(x[:32], x[32:], ciphertext)


def pie_wrap_v4(header: bytes, plaintext: bytes, wrapping_key: bytes) -> bytes:
    nonce = secrets.token_bytes(32)
    x = _crypto.generichash(_PIE_ENCRYPT + nonce, wrapping_key, 56)
    auth_key = _crypto.generichash(_PIE_AUTH + nonce, wrapping_key, 32)
    ciphertext = _crypto.xchacha20_xor(plaintext, x[32:], x[:32])
    tag = _crypto.generichash(header + nonce + ciphertext, auth_key, 32)
    return tag + nonce + ciphertext


def pie_unwrap_v4(header: bytes, data: bytes, wrapping_key: bytes) -> bytes:
    tag, nonce, ciphertext = _split(data, 32, 32)
    auth_key = _crypto.generichash(_PIE_AUTH + nonce, wrapping_key, 32)
    _check_tag(
        _crypto.generichash(header + nonce + ciphertext, auth_key, 32), tag, "pie tag"
    )
    x = _crypto.generichash(_PIE_ENCRYPT + nonce, wrapping_key, 56)
    return _crypto.xchacha20_xor(ciphertext, x[32:], x[:32])


# -- PBKW: password-based key wrapping ---------------------------------------


def _password_bytes(password: str | bytes) -> bytes:
    if isinstance(password, str):
        return password.encode("utf-8")
    if isinstance(password, bytes):
        return password
    raise TypeError("password must be str or bytes")


def pbkw_wrap_v3(
    header: bytes, plaintext: bytes, password: str | bytes, iterations: int
) -> bytes:
    if not 1 <= iterations <= 0xFFFFFFFF:
        raise ValueError("iterations must be between 1 and 2**32 - 1")
    salt = secrets.token_bytes(32)
    pre_key = hashlib.pbkdf2_hmac(
        "sha384", _password_bytes(password), salt, iterations, 32
    )
    encryption_key = hashlib.sha384(_PBKW_ENCRYPT + pre_key).digest()[:32]
    auth_key = hashlib.sha384(_PBKW_AUTH + pre_key).digest()
    nonce = secrets.token_bytes(16)
    edk = _aes_ctr(encryption_key, nonce, plaintext)
    params = salt + struct.pack(">I", iterations) + nonce
    tag = _hmac_sha384(auth_key, header + params + edk)
    return params + edk + tag


def pbkw_unwrap_v3(
    header: bytes,
    data: bytes,
    password: str | bytes,
    key_length: int,
    max_iterations: int,
) -> bytes:
    salt, iteration_bytes, nonce, rest = _split(data, 32, 4, 16)
    if len(rest) != key_length + 48:  # checked before the slow PBKDF2
        raise PasetoException("the wrapped key has the wrong length")
    edk, tag = rest[:-48], rest[-48:]
    (iterations,) = struct.unpack(">I", iteration_bytes)
    if not 1 <= iterations <= max_iterations:
        raise PasetoException(
            f"the PASERK asks for {iterations} PBKDF2 iterations; the limit is "
            f"{max_iterations} (raise max_iterations to allow it)"
        )
    pre_key = hashlib.pbkdf2_hmac(
        "sha384", _password_bytes(password), salt, iterations, 32
    )
    auth_key = hashlib.sha384(_PBKW_AUTH + pre_key).digest()
    expected = _hmac_sha384(auth_key, header + salt + iteration_bytes + nonce + edk)
    _check_tag(expected, tag, "password or wrapped key")
    encryption_key = hashlib.sha384(_PBKW_ENCRYPT + pre_key).digest()[:32]
    return _aes_ctr(encryption_key, nonce, edk)


def _argon2id(
    password: str | bytes, salt: bytes, opslimit: int, memlimit: int
) -> bytes:
    try:
        return nacl.pwhash.argon2id.kdf(
            32, _password_bytes(password), salt, opslimit, memlimit
        )
    except (nacl.exceptions.CryptoError, ValueError) as e:
        raise PasetoException(f"invalid Argon2id parameters: {e}") from e


def pbkw_wrap_v4(
    header: bytes,
    plaintext: bytes,
    password: str | bytes,
    memlimit: int,
    opslimit: int,
) -> bytes:
    salt = secrets.token_bytes(16)
    pre_key = _argon2id(password, salt, opslimit, memlimit)
    encryption_key = _crypto.generichash(_PBKW_ENCRYPT + pre_key)
    auth_key = _crypto.generichash(_PBKW_AUTH + pre_key)
    nonce = secrets.token_bytes(24)
    edk = _crypto.xchacha20_xor(plaintext, nonce, encryption_key)
    # parallelism is always 1: libsodium (and so PHP) supports nothing else
    params = salt + struct.pack(">QII", memlimit, opslimit, 1) + nonce
    tag = _crypto.generichash(header + params + edk, auth_key, 32)
    return params + edk + tag


def pbkw_unwrap_v4(
    header: bytes,
    data: bytes,
    password: str | bytes,
    key_length: int,
    max_memlimit: int,
    max_opslimit: int,
) -> bytes:
    salt, packed, nonce, rest = _split(data, 16, 16, 24)
    if len(rest) != key_length + 32:  # checked before the slow Argon2id
        raise PasetoException("the wrapped key has the wrong length")
    edk, tag = rest[:-32], rest[-32:]
    memlimit, opslimit, parallelism = struct.unpack(">QII", packed)
    if parallelism != 1:
        raise PasetoException("only Argon2id parallelism 1 is supported")
    if memlimit > max_memlimit or opslimit > max_opslimit:
        raise PasetoException(
            f"the PASERK asks for Argon2id memlimit={memlimit}, opslimit={opslimit};"
            f" the limits are {max_memlimit} and {max_opslimit} (raise "
            "max_memlimit / max_opslimit to allow it)"
        )
    pre_key = _argon2id(password, salt, opslimit, memlimit)
    auth_key = _crypto.generichash(_PBKW_AUTH + pre_key)
    expected = _crypto.generichash(header + salt + packed + nonce + edk, auth_key, 32)
    _check_tag(expected, tag, "password or wrapped key")
    encryption_key = _crypto.generichash(_PBKW_ENCRYPT + pre_key)
    return _crypto.xchacha20_xor(edk, nonce, encryption_key)


# -- PKE: seal a local key to a public key ------------------------------------
#
# xk is the shared secret, epk the ephemeral public key (the KEM ciphertext in
# k5 and k6), and pk the recipient's public key.


def pke_encrypt_v3(
    header: bytes, plaintext: bytes, xk: bytes, epk: bytes, pk: bytes
) -> bytes:
    """k3 and k5."""
    material = header + xk + epk + pk
    tmp = hashlib.sha384(_PKE_ENCRYPT + material).digest()
    auth_key = hashlib.sha384(_PKE_AUTH + material).digest()
    edk = _aes_ctr(tmp[:32], tmp[32:], plaintext)
    tag = _hmac_sha384(auth_key, header + epk + edk)
    return tag + epk + edk


def pke_decrypt_v3(
    header: bytes, tag: bytes, edk: bytes, xk: bytes, epk: bytes, pk: bytes
) -> bytes:
    """k3 and k5."""
    material = header + xk + epk + pk
    auth_key = hashlib.sha384(_PKE_AUTH + material).digest()
    _check_tag(_hmac_sha384(auth_key, header + epk + edk), tag, "sealed key tag")
    tmp = hashlib.sha384(_PKE_ENCRYPT + material).digest()
    return _aes_ctr(tmp[:32], tmp[32:], edk)


def _pke_v6_keys(
    header: bytes, xk: bytes, xc: bytes, pk: bytes
) -> tuple[bytes, bytes, bytes]:
    material = header + xk + xc + pk
    encryption_key = _crypto.generichash(_PKE_V6_ENCRYPT + material)
    auth_key = _crypto.generichash(_PKE_V6_AUTH + material)
    nonce = _crypto.generichash(_PKE_V6_NONCE + xc + pk, outlen=24)
    return encryption_key, auth_key, nonce


def pke_encrypt_v6(
    header: bytes, plaintext: bytes, xk: bytes, xc: bytes, pk: bytes
) -> bytes:
    encryption_key, auth_key, nonce = _pke_v6_keys(header, xk, xc, pk)
    edk = _crypto.xchacha20_xor(plaintext, nonce, encryption_key)
    tag = _crypto.generichash(header + xc + edk, auth_key)
    return tag + xc + edk


def pke_decrypt_v6(
    header: bytes, tag: bytes, edk: bytes, xk: bytes, xc: bytes, pk: bytes
) -> bytes:
    encryption_key, auth_key, nonce = _pke_v6_keys(header, xk, xc, pk)
    _check_tag(_crypto.generichash(header + xc + edk, auth_key), tag, "sealed key tag")
    return _crypto.xchacha20_xor(edk, nonce, encryption_key)


def _compressed(key: EccKey) -> bytes:
    return key.public_key().export_key(format="SEC1", compress=True)


def _ecdh(private: EccKey, public: EccKey) -> bytes:
    # The x-coordinate of the shared point, 48 bytes big-endian: the same
    # value paragonie/easy-ecc's scalarmult returns.
    shared = DH.key_agreement(
        static_priv=private, static_pub=public, kdf=lambda z: bytes(z)
    )
    return bytes(shared)


def seal_v3(header: bytes, plaintext: bytes, recipient_public: bytes) -> bytes:
    pk = ECC.import_key(recipient_public, curve_name="P-384")
    ephemeral = ECC.generate(curve="P-384")
    xk = _ecdh(ephemeral, pk)
    return pke_encrypt_v3(
        header, plaintext, xk, _compressed(ephemeral), recipient_public
    )


def unseal_v3(header: bytes, data: bytes, recipient_secret: EccKey) -> bytes:
    tag, epk, edk = _split(data, 48, 49)
    if len(edk) != 32 or epk[:1] not in (b"\x02", b"\x03"):
        raise PasetoException("invalid sealed key")
    try:
        ephemeral = ECC.import_key(epk, curve_name="P-384")
    except ValueError as e:
        raise PasetoException("invalid sealed key") from e
    xk = _ecdh(recipient_secret, ephemeral)
    return pke_decrypt_v3(header, tag, edk, xk, epk, _compressed(recipient_secret))


def _x25519(secret: bytes, public: bytes) -> bytes:
    try:
        return bytes(_nacl.crypto_scalarmult(secret, public))
    except (nacl.exceptions.CryptoError, nacl.exceptions.RuntimeError) as e:
        # e.g. a low-order ephemeral key, which gives an all-zero secret
        raise PasetoException("invalid sealed key") from e


def _pke_v4_keys(
    header: bytes, xk: bytes, epk: bytes, xpk: bytes
) -> tuple[bytes, bytes, bytes]:
    material = header + xk + epk + xpk
    encryption_key = _crypto.generichash(_PKE_ENCRYPT + material)
    auth_key = _crypto.generichash(_PKE_AUTH + material)
    nonce = _crypto.generichash(epk + xpk, outlen=24)
    return encryption_key, auth_key, nonce


def seal_v4(header: bytes, plaintext: bytes, recipient_public: bytes) -> bytes:
    try:
        xpk = _nacl.crypto_sign_ed25519_pk_to_curve25519(recipient_public)
    except (nacl.exceptions.CryptoError, nacl.exceptions.RuntimeError) as e:
        raise PasetoException("invalid recipient public key") from e
    epk, esk = _nacl.crypto_box_keypair()
    xk = _x25519(esk, xpk)
    encryption_key, auth_key, nonce = _pke_v4_keys(header, xk, epk, xpk)
    edk = _crypto.xchacha20_xor(plaintext, nonce, encryption_key)
    tag = _crypto.generichash(header + epk + edk, auth_key)
    return tag + epk + edk


def unseal_v4(header: bytes, data: bytes, recipient_secret: bytes) -> bytes:
    tag, epk, edk = _split(data, 32, 32)
    if len(edk) != 32:
        raise PasetoException("invalid sealed key")
    xsk = _nacl.crypto_sign_ed25519_sk_to_curve25519(recipient_secret)
    xpk = _nacl.crypto_sign_ed25519_pk_to_curve25519(recipient_secret[32:])
    xk = _x25519(xsk, epk)
    encryption_key, auth_key, nonce = _pke_v4_keys(header, xk, epk, xpk)
    _check_tag(_crypto.generichash(header + epk + edk, auth_key), tag, "sealed key tag")
    return _crypto.xchacha20_xor(edk, nonce, encryption_key)
