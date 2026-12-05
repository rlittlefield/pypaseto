"""
PASERK: Platform-Agnostic Serialized Keys.

Serializes keys as ``k<version>.<type>.<data>`` strings and derives key IDs,
following the PASERK specification (https://github.com/paseto-standard/paserk)
and paragonie/paserk-php, its reference implementation.

Supported for PASETO v2, v3 and v4 (``k2``, ``k3``, ``k4``):

========== ====================================== =================
Type       What                                   Safe in a footer?
========== ====================================== =================
``local``  a ``SymmetricKey``                     **no**
``public`` an ``AsymmetricPublicKey``             **no**
``secret`` an ``AsymmetricSecretKey``             **no**
``lid``    ID of a ``local`` key                  yes
``pid``    ID of a ``public`` key                 yes
``sid``    ID of a ``secret`` key                 yes
========== ====================================== =================

Deserializing always takes the expected protocol: a ``k3`` string is
rejected when ``ProtocolVersion4`` is expected, so the string can never
choose the algorithm. IDs are one-way hashes and can't be deserialized.
"""

from __future__ import annotations

import hashlib
import hmac

from . import _crypto
from .exceptions import InvalidVersionException, PasetoException
from .helpers import b64decode, b64encode
from .keys.asymmetric_key import AsymmetricPublicKey, AsymmetricSecretKey
from .keys.symmetric_key import SymmetricKey
from .protocols.protocol import Protocol
from .protocols.v2 import ProtocolVersion2, _warn_deprecated
from .protocols.v3 import ProtocolVersion3
from .protocols.v4 import ProtocolVersion4

__all__ = ["deserialize", "key_id", "serialize"]

Key = SymmetricKey | AsymmetricSecretKey | AsymmetricPublicKey

_VERSIONS: dict[type[Protocol], str] = {
    ProtocolVersion2: "k2",
    ProtocolVersion3: "k3",
    ProtocolVersion4: "k4",
}

# Exact length of each type's raw key bytes, per version.
_LENGTHS: dict[str, dict[str, int]] = {
    "k2": {"local": 32, "public": 32, "secret": 64},
    "k3": {"local": 32, "public": 49, "secret": 48},
    "k4": {"local": 32, "public": 32, "secret": 64},
}

_ID_TYPES = {"local": "lid", "public": "pid", "secret": "sid"}
_NOT_YET = {"local-wrap", "secret-wrap", "local-pw", "secret-pw", "seal"}


def _version(protocol: type[Protocol]) -> str:
    try:
        version = _VERSIONS[protocol]
    except KeyError:
        raise InvalidVersionException(
            f"PASERK isn't defined for {protocol.header.decode()} keys"
        ) from None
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
    if key_type == "secret" and version != "k3":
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
    if key_type in _NOT_YET:
        raise PasetoException(f"PASERK type {key_type} isn't supported yet")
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
    if version != "k3":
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
    if version == "k3":
        digest = hashlib.sha384(message).digest()[:33]
    else:
        digest = _crypto.generichash(message, outlen=33)
    return header + b64encode(digest).decode()
