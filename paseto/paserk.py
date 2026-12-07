"""
PASERK: Platform-Agnostic Serialized Keys.

Serializes keys as ``k<version>.<type>.<data>`` strings and derives key IDs,
following the PASERK specification (https://github.com/paseto-standard/paserk)
and paragonie/paserk-php, its reference implementation.

Supported for PASETO v2, v3 and v4 (``k2``, ``k3``, ``k4``), and for the
experimental v5 and v6 (``k5``, ``k6``). Like the rest of v5 and v6, ``k5`` and
``k6`` are exempt from semantic versioning.

=================== ============================================ =================
Type                What                                         Safe in a footer?
=================== ============================================ =================
``local``           a ``SymmetricKey``                           **no**
``public``          an ``AsymmetricPublicKey``                   **no**
``secret``          an ``AsymmetricSecretKey``                   **no**
``lid``             ID of a ``local`` key                        yes
``pid``             ID of a ``public`` key                       yes
``sid``             ID of a ``secret`` key                       yes
``local-wrap.pie``  a local key encrypted with a symmetric key   yes
``secret-wrap.pie`` a secret key encrypted with a symmetric key  yes
``local-pw``        a local key encrypted with a password        **no**
``secret-pw``       a secret key encrypted with a password       **no**
``seal``            a local key encrypted to a public key        yes
=================== ============================================ =================

Decoding always takes the expected protocol, or a key that fixes it: a
``k3`` string is rejected when a v4 key is expected, so the string can never
choose the algorithm. IDs are one-way hashes and can't be decoded.

Password-wrapped PASERKs (``*-pw``) aren't safe in a footer because anyone
who sees one can try to guess the password offline.
"""

from __future__ import annotations

import hashlib
import hmac
from typing import TYPE_CHECKING, Literal

from . import _crypto, _paserk_ops
from .exceptions import InvalidVersionException, PasetoException
from .helpers import b64decode, b64encode
from .keys.asymmetric_key import AsymmetricPublicKey, AsymmetricSecretKey
from .keys.symmetric_key import SymmetricKey
from .protocols.protocol import Protocol
from .protocols.v2 import _warn_deprecated

if TYPE_CHECKING:
    from .experimental.sealing import SealingPublicKey, SealingSecretKey

__all__ = [
    "deserialize",
    "key_id",
    "password_unwrap",
    "password_wrap",
    "seal",
    "serialize",
    "unseal",
    "unwrap",
    "wrap",
]

Key = SymmetricKey | AsymmetricSecretKey | AsymmetricPublicKey

# Exact length of each type's raw key bytes, per version.
_LENGTHS: dict[str, dict[str, int]] = {
    "k2": {"local": 32, "public": 32, "secret": 64},
    "k3": {"local": 32, "public": 49, "secret": 48},
    "k4": {"local": 32, "public": 32, "secret": 64},
    # ML-DSA-87 and ML-DSA-44; the secret key is the seed
    "k5": {"local": 32, "public": 2592, "secret": 32},
    "k6": {"local": 32, "public": 1312, "secret": 32},
}

# k3 and k5 use AES-CTR, HMAC-SHA384 and PBKDF2. The others use XChaCha20,
# BLAKE2b and Argon2id.
_NIST = ("k3", "k5")
_ED25519 = ("k2", "k4")
# ML-DSA keys can only sign, so these seal to separate KEM keys.
_SEPARATE_SEALING_KEYS = ("k5", "k6")

_ID_TYPES = {"local": "lid", "public": "pid", "secret": "sid"}
_ENCRYPTED = {
    "local-wrap": "unwrap()",
    "secret-wrap": "unwrap()",
    "local-pw": "password_unwrap()",
    "secret-pw": "password_unwrap()",
    "seal": "unseal()",
}

# Password-wrapping defaults: PHP's (libsodium INTERACTIVE for Argon2id).
DEFAULT_MEMLIMIT = 64 * 1024 * 1024
DEFAULT_OPSLIMIT = 2
DEFAULT_ITERATIONS = 100_000
# Unwrapping refuses costs above these unless raised explicitly, so a hostile
# PASERK can't make us spend unbounded memory or CPU (4x the defaults).
MAX_MEMLIMIT = 4 * DEFAULT_MEMLIMIT
MAX_OPSLIMIT = 4 * DEFAULT_OPSLIMIT
MAX_ITERATIONS = 4 * DEFAULT_ITERATIONS


def _version(protocol: type[Protocol]) -> str:
    # not inherited: a subclass is a different protocol
    version: str | None = vars(protocol).get("_paserk_version")
    if version is None:
        raise InvalidVersionException(
            f"PASERK isn't defined for {protocol.header.decode()} keys"
        )
    if version == "k2":
        _warn_deprecated()
    return version


def _type_of(key: Key) -> str:
    if isinstance(key, SymmetricKey):
        return "local"
    if isinstance(key, AsymmetricSecretKey):
        return "secret"
    if isinstance(key, AsymmetricPublicKey):
        return "public"
    raise TypeError(
        "expected a SymmetricKey, AsymmetricSecretKey or AsymmetricPublicKey"
    )


def _check_length(version: str, key_type: str, data: bytes) -> None:
    expected = _LENGTHS[version][key_type]
    if len(data) != expected:
        raise PasetoException(
            f"a {version}.{key_type} key must be {expected} bytes, not {len(data)}"
        )


def _check_ed25519_secret(data: bytes) -> None:
    # The 64-byte form is seed || public key; a mismatched public half would
    # make every signature unverifiable, so reject it.
    expected = _crypto.sign_seed_keypair(data[:32])[1]
    if not hmac.compare_digest(expected, data):
        raise PasetoException("the secret key's public half doesn't match its seed")


def serialize(key: Key) -> str:
    """
    Serialize a key as a PASERK: ``k4.local.…``, ``k4.public.…`` or
    ``k4.secret.…`` (for a v4 key).

    **These strings contain the key itself**: store them like the key, and
    never put them in a token footer. Use ``key_id()`` for that.
    """
    key_type = _type_of(key)
    version = _version(key.protocol)
    data = key.key if isinstance(key, SymmetricKey) else key.raw_bytes()
    _check_length(version, key_type, data)
    if key_type == "secret" and version in _ED25519:
        _check_ed25519_secret(data)
    return f"{version}.{key_type}.{b64encode(data).decode()}"


def deserialize(paserk: str, protocol: type[Protocol]) -> Key:
    """
    Load a key from a ``local``, ``public`` or ``secret`` PASERK.

    ``protocol`` is the version you expect; a PASERK for any other version
    raises ``InvalidVersionException``. Malformed strings, wrong lengths and
    invalid keys raise ``PasetoException``.
    """
    if not isinstance(paserk, str):
        raise TypeError("paserk must be a str")
    version = _version(protocol)
    parts = paserk.split(".", 2)
    if len(parts) != 3:
        raise PasetoException("a PASERK has the form k<version>.<type>.<data>")
    given_version, key_type, encoded = parts
    if given_version != version:
        raise InvalidVersionException(
            f"expected a {version} PASERK, not {given_version!r}"
        )
    if key_type in _ID_TYPES.values():
        raise PasetoException(f"{key_type} is a key ID, which can't be deserialized")
    if key_type in _ENCRYPTED:
        raise PasetoException(
            f"{key_type} is an encrypted key; use paseto.paserk.{_ENCRYPTED[key_type]}"
        )
    if key_type not in _ID_TYPES:
        raise PasetoException(f"unknown PASERK type {key_type!r}")
    if "." in encoded:
        raise PasetoException("a PASERK has the form k<version>.<type>.<data>")
    data = b64decode(encoded)  # strict: canonical, unpadded base64url
    _check_length(version, key_type, data)
    if key_type == "local":
        return SymmetricKey(data, protocol)
    if key_type == "public":
        if version == "k3" and data[:1] not in (b"\x02", b"\x03"):
            raise PasetoException("a k3.public key must be a compressed point")
        return AsymmetricPublicKey(data, protocol)
    if version in _ED25519:
        _check_ed25519_secret(data)
    return AsymmetricSecretKey(data, protocol)


def key_id(key: Key) -> str:
    """
    The key's PASERK ID: ``lid`` for a ``SymmetricKey``, ``pid`` for an
    ``AsymmetricPublicKey``, ``sid`` for an ``AsymmetricSecretKey``.

    IDs are one-way hashes of the serialized key, safe to put in a token
    footer as its ``kid``.
    """
    serialized = serialize(key)
    version, key_type, _ = serialized.split(".")
    header = f"{version}.{_ID_TYPES[key_type]}."
    message = (header + serialized).encode()
    if version in _NIST:
        digest = hashlib.sha384(message).digest()[:33]
    else:
        digest = _crypto.generichash(message, outlen=33)
    return header + b64encode(digest).decode()


# -- encrypted keys -----------------------------------------------------------


def _split_encrypted(paserk: str, version: str, prefix: str) -> tuple[str, bytes]:
    """
    Check that ``paserk`` is ``<version>.<prefix>.<data>`` and decode the data.
    Returns the type and the data; ``prefix`` may name several types.
    """
    if not isinstance(paserk, str):
        raise TypeError("paserk must be a str")
    given_version, _, rest = paserk.partition(".")
    if given_version != version:
        raise InvalidVersionException(
            f"expected a {version} PASERK, not {given_version!r}"
        )
    for key_type in prefix.split("|"):
        if rest.startswith(key_type + "."):
            encoded = rest[len(key_type) + 1 :]
            if not encoded or "." in encoded:
                break
            return key_type, b64decode(encoded)
    raise PasetoException(f"expected a {version}.{prefix.replace('|', ' or ')} PASERK")


def _plaintext_key(
    version: str, key_type: str, data: bytes, protocol: type[Protocol]
) -> SymmetricKey | AsymmetricSecretKey:
    """Build the key decrypted from a wrapped PASERK, checking its size."""
    _check_length(version, key_type, data)
    if key_type == "local":
        return SymmetricKey(data, protocol)
    if version in _ED25519:
        _check_ed25519_secret(data)
    return AsymmetricSecretKey(data, protocol)


def _wrappable(key: Key, what: str) -> str:
    key_type = _type_of(key)
    if key_type == "public":
        raise TypeError(f"public keys aren't secret; only local and secret keys {what}")
    return key_type


def wrap(key: SymmetricKey | AsymmetricSecretKey, wrapping_key: SymmetricKey) -> str:
    """
    Encrypt ``key`` with the symmetric ``wrapping_key`` (the ``pie`` protocol):
    ``k4.local-wrap.pie.…`` or ``k4.secret-wrap.pie.…``. Both keys must be for
    the same version.
    """
    key_type = _wrappable(key, "can be wrapped")
    if not isinstance(wrapping_key, SymmetricKey):
        raise TypeError("the wrapping key must be a SymmetricKey")
    version = _version(wrapping_key.protocol)
    if key.protocol is not wrapping_key.protocol:
        raise InvalidVersionException(
            "the key and the wrapping key must be for the same version"
        )
    _check_length(version, "local", wrapping_key.key)
    plaintext = serialize(key).split(".", 2)[2]  # validates the key
    header = f"{version}.{key_type}-wrap.pie."
    op = _paserk_ops.pie_wrap_v3 if version in _NIST else _paserk_ops.pie_wrap_v4
    data = op(header.encode(), b64decode(plaintext), wrapping_key.key)
    return header + b64encode(data).decode()


def unwrap(
    paserk: str, wrapping_key: SymmetricKey
) -> SymmetricKey | AsymmetricSecretKey:
    """
    Decrypt a ``local-wrap.pie`` or ``secret-wrap.pie`` PASERK with the
    symmetric key it was wrapped with. The PASERK must be for the wrapping
    key's version.
    """
    if not isinstance(wrapping_key, SymmetricKey):
        raise TypeError("the wrapping key must be a SymmetricKey")
    version = _version(wrapping_key.protocol)
    _check_length(version, "local", wrapping_key.key)
    wrap_type, data = _split_encrypted(
        paserk, version, "local-wrap.pie|secret-wrap.pie"
    )
    key_type = wrap_type.split("-")[0]
    header = f"{version}.{wrap_type}.".encode()
    op = _paserk_ops.pie_unwrap_v3 if version in _NIST else _paserk_ops.pie_unwrap_v4
    plaintext = op(header, data, wrapping_key.key)
    return _plaintext_key(version, key_type, plaintext, wrapping_key.protocol)


def password_wrap(
    key: SymmetricKey | AsymmetricSecretKey,
    password: str | bytes,
    *,
    memlimit: int = DEFAULT_MEMLIMIT,
    opslimit: int = DEFAULT_OPSLIMIT,
    iterations: int = DEFAULT_ITERATIONS,
) -> str:
    """
    Encrypt ``key`` with a password: ``k4.local-pw.…`` or ``k4.secret-pw.…``.

    v2/v4/v6 use Argon2id (``memlimit`` bytes, ``opslimit`` passes); v3/v5 use
    PBKDF2-SHA384 with ``iterations``. The defaults match paragonie/paserk-php.
    Don't put the result in a token footer: anyone who sees it can try to
    guess the password offline.
    """
    key_type = _wrappable(key, "can be password-wrapped")
    version = _version(key.protocol)
    plaintext = b64decode(serialize(key).split(".", 2)[2])  # validates the key
    header = f"{version}.{key_type}-pw."
    if version in _NIST:
        data = _paserk_ops.pbkw_wrap_v3(
            header.encode(), plaintext, password, iterations
        )
    else:
        data = _paserk_ops.pbkw_wrap_v4(
            header.encode(), plaintext, password, memlimit, opslimit
        )
    return header + b64encode(data).decode()


def password_unwrap(
    paserk: str,
    password: str | bytes,
    protocol: type[Protocol],
    *,
    max_memlimit: int = MAX_MEMLIMIT,
    max_opslimit: int = MAX_OPSLIMIT,
    max_iterations: int = MAX_ITERATIONS,
) -> SymmetricKey | AsymmetricSecretKey:
    """
    Decrypt a ``local-pw`` or ``secret-pw`` PASERK for ``protocol`` with its
    password.

    The PASERK says how expensive its key derivation is, so a hostile one
    could ask for huge amounts of memory or CPU. It's rejected, before any
    work, if it asks for more than ``max_memlimit`` / ``max_opslimit``
    (Argon2id) or ``max_iterations`` (PBKDF2); the defaults allow 4x the
    defaults of ``password_wrap()``.
    """
    version = _version(protocol)
    pw_type, data = _split_encrypted(paserk, version, "local-pw|secret-pw")
    key_type = pw_type.split("-")[0]
    key_length = _LENGTHS[version][key_type]
    header = f"{version}.{pw_type}.".encode()
    if version in _NIST:
        plaintext = _paserk_ops.pbkw_unwrap_v3(
            header, data, password, key_length, max_iterations
        )
    else:
        plaintext = _paserk_ops.pbkw_unwrap_v4(
            header, data, password, key_length, max_memlimit, max_opslimit
        )
    return _plaintext_key(version, key_type, plaintext, protocol)


def _sealing_version(key: object, kind: Literal["Public", "Secret"]) -> str:
    """
    Check that ``key`` is the right class to seal to (or unseal with) for its
    version, and return the version.
    """
    protocol = getattr(key, "protocol", None)
    if protocol is None:
        raise TypeError(f"expected an Asymmetric{kind}Key, or a Sealing{kind}Key")
    version = _version(protocol)
    expected: type
    if version in _SEPARATE_SEALING_KEYS:
        # Imported here because paseto.experimental warns when it's imported.
        # Anyone with a v5/v6 key has already imported it.
        from .experimental import sealing

        expected = getattr(sealing, f"Sealing{kind}Key")
    else:
        expected = AsymmetricPublicKey if kind == "Public" else AsymmetricSecretKey
    if not isinstance(key, expected):
        raise TypeError(
            f"{protocol.header.decode()} keys are "
            f"{'sealed to' if kind == 'Public' else 'unsealed with'} "
            f"{'a' if version in _SEPARATE_SEALING_KEYS else 'an'} "
            f"{expected.__name__}, not {type(key).__name__}"
        )
    return version


def seal(key: SymmetricKey, public_key: AsymmetricPublicKey | SealingPublicKey) -> str:
    """
    Encrypt the local ``key`` to ``public_key`` (``k4.seal.…``): only the
    holder of the matching secret key can recover it, with ``unseal()``.
    Both keys must be for the same version.

    v5 and v6 can't seal to signing keys: use a
    ``paseto.experimental.sealing.SealingPublicKey``.
    """
    if not isinstance(key, SymmetricKey):
        raise TypeError("only local keys (SymmetricKey) can be sealed")
    version = _sealing_version(public_key, "Public")
    if key.protocol is not public_key.protocol:
        raise InvalidVersionException(
            "the key and the public key must be for the same version"
        )
    plaintext = b64decode(serialize(key).split(".", 2)[2])  # validates the key
    header = f"{version}.seal."
    if isinstance(public_key, AsymmetricPublicKey):
        recipient = b64decode(serialize(public_key).split(".", 2)[2])
        op = _paserk_ops.seal_v3 if version == "k3" else _paserk_ops.seal_v4
        data = op(header.encode(), plaintext, recipient)
    else:
        data = public_key._seal(header.encode(), plaintext)
    return header + b64encode(data).decode()


def unseal(
    paserk: str, secret_key: AsymmetricSecretKey | SealingSecretKey
) -> SymmetricKey:
    """
    Decrypt a ``seal`` PASERK with the secret key matching the public key it
    was sealed to: a ``paseto.experimental.sealing.SealingSecretKey`` for v5
    and v6. The PASERK must be for the secret key's version.
    """
    version = _sealing_version(secret_key, "Secret")
    _, data = _split_encrypted(paserk, version, "seal")
    header = f"{version}.seal.".encode()
    plaintext: bytes
    if not isinstance(secret_key, AsymmetricSecretKey):
        plaintext = secret_key._unseal(header, data)
    else:
        raw = b64decode(serialize(secret_key).split(".", 2)[2])  # validates the key
        if version == "k3":
            plaintext = _paserk_ops.unseal_v3(header, data, secret_key.ecc_key)
        else:
            plaintext = _paserk_ops.unseal_v4(header, data, raw)
    _check_length(version, "local", plaintext)
    return SymmetricKey(plaintext, secret_key.protocol)
