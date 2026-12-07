from __future__ import annotations

import binascii
from collections.abc import Callable

from Cryptodome.PublicKey import ECC
from Cryptodome.PublicKey.ECC import EccKey

from paseto import _crypto
from paseto.exceptions import PasetoException
from paseto.helpers import b64decode, b64encode
from paseto.protocols.protocol import Protocol
from paseto.protocols.v2 import ProtocolVersion2
from paseto.protocols.v3 import ProtocolVersion3
from paseto.protocols.v4 import ProtocolVersion4

P384_SCALAR_BYTES = 48
P384_COMPRESSED_POINT_BYTES = 49
P384_UNCOMPRESSED_POINT_BYTES = 97


def _is_ed25519(protocol: type[Protocol]) -> bool:
    return protocol is ProtocolVersion2 or protocol is ProtocolVersion4


def _import_p384(key_material: bytes, what: str) -> EccKey:
    """
    Load a P-384 key for v3 with pycryptodome: a raw SEC1 point (49-byte
    compressed or 97-byte uncompressed) or PEM/DER. Any other curve is
    rejected here, rather than failing later in sign/verify.
    """
    is_sec1_point = (
        len(key_material) == P384_COMPRESSED_POINT_BYTES
        and key_material[:1] in (b"\x02", b"\x03")
    ) or (
        len(key_material) == P384_UNCOMPRESSED_POINT_BYTES
        and key_material[:1] == b"\x04"
    )
    try:
        if is_sec1_point:
            key = ECC.import_key(key_material, curve_name="P-384")
        else:
            key = ECC.import_key(key_material)
    except ValueError as e:
        raise PasetoException(f"Invalid v3 {what}") from e
    if key.curve != "NIST P-384":
        raise PasetoException(f"v3 keys must be on P-384, not {key.curve}")
    return key


def _protocol_hook(hook: Callable[..., bytes], *args: bytes) -> bytes:
    try:
        return hook(*args)
    except NotImplementedError as e:
        raise PasetoException("Unsupported protocol") from e


def _import_ed25519(key_material: bytes) -> EccKey:
    """Load an Ed25519 key from PEM or DER (PKCS#8 / SubjectPublicKeyInfo)."""
    try:
        key = ECC.import_key(key_material)
    except ValueError as e:
        raise PasetoException("Invalid Ed25519 key") from e
    if key.curve != "Ed25519":
        raise PasetoException("v2/v4 keys must be Ed25519")
    return key


class AsymmetricSecretKey:
    """
    A signing key for ``public`` tokens.

    v2/v4 (Ed25519): accepts a 64-byte libsodium secret key, a 32-byte seed,
    or a PEM/DER (PKCS#8) key.
    v3 (P-384): accepts a 48-byte big-endian secret scalar, or a P-384
    PEM/DER key.
    """

    key_type = "public_sk"

    def __init__(
        self, key_material: bytes, protocol: type[Protocol] | None = None
    ) -> None:
        protocol = protocol or ProtocolVersion4

        if _is_ed25519(protocol):
            key_length = len(key_material)
            if key_length == _crypto.SIGN_SECRETKEYBYTES + _crypto.SIGN_PUBLICKEYBYTES:
                key_material = key_material[: _crypto.SIGN_SECRETKEYBYTES]
            elif key_length == _crypto.SIGN_SEEDBYTES:
                key_material = _crypto.sign_seed_keypair(key_material)[1]
            elif key_length != _crypto.SIGN_SECRETKEYBYTES:
                try:
                    ed_key = _import_ed25519(key_material)
                except PasetoException as e:
                    raise PasetoException(
                        "Secret keys must be 32 or 64 bytes long, or PEM/DER; "
                        f"{key_length} bytes given"
                    ) from e
                if not ed_key.has_private():
                    raise PasetoException("A public key was given as a secret key")
                key_material = _crypto.sign_seed_keypair(ed_key.seed)[1]
        elif protocol is ProtocolVersion3:
            if len(key_material) == P384_SCALAR_BYTES:
                try:
                    self.ecc_key: EccKey = ECC.construct(
                        curve="NIST P-384",
                        d=int.from_bytes(key_material, byteorder="big"),
                    )
                except ValueError as e:  # scalar out of range
                    raise PasetoException("Invalid v3 secret key") from e
            else:
                self.ecc_key = _import_p384(key_material, "secret key")
                if not self.ecc_key.has_private():
                    raise PasetoException("A public key was given as a secret key")
        else:
            key_material = _protocol_hook(protocol._load_secret_key, key_material)

        self.key = key_material
        self.protocol: type[Protocol] = protocol

    def __repr__(self) -> str:
        return f"<AsymmetricSecretKey {self.protocol.header.decode()}>"

    def to_paserk(self) -> str:
        """This key as a PASERK string (contains the key: keep it secret)."""
        from paseto import paserk

        return paserk.serialize(self)

    def paserk_id(self) -> str:
        """This key's PASERK ID (``k4.sid.…``), safe to use as a footer ``kid``."""
        from paseto import paserk

        return paserk.key_id(self)

    @classmethod
    def from_paserk(
        cls, paserk_string: str, protocol: type[Protocol]
    ) -> AsymmetricSecretKey:
        """Load a ``secret`` PASERK for the expected protocol version."""
        from paseto import paserk

        key = paserk.deserialize(paserk_string, protocol)
        if not isinstance(key, cls):
            raise PasetoException(f"expected a secret PASERK, got {type(key).__name__}")
        return key

    @classmethod
    def v2(cls, key_material: bytes) -> AsymmetricSecretKey:
        """A v2 secret key, in any form the class accepts (deprecated version)."""
        return cls(key_material=key_material, protocol=ProtocolVersion2)

    @classmethod
    def v3(cls, key_material: bytes) -> AsymmetricSecretKey:
        """A v3 secret key, in any form the class accepts."""
        return cls(key_material=key_material, protocol=ProtocolVersion3)

    @classmethod
    def v4(cls, key_material: bytes) -> AsymmetricSecretKey:
        """A v4 secret key, in any form the class accepts."""
        return cls(key_material=key_material, protocol=ProtocolVersion4)

    @classmethod
    def generate(cls, protocol: type[Protocol] | None = None) -> AsymmetricSecretKey:
        """A new random secret key. ``protocol`` defaults to v4."""
        protocol = protocol or ProtocolVersion4
        if protocol is ProtocolVersion3:
            key_obj = ECC.generate(curve="NIST P-384")
            return cls(
                key_material=key_obj.export_key(format="PEM").encode(),
                protocol=protocol,
            )
        if _is_ed25519(protocol):
            return cls(key_material=_crypto.sign_keypair()[1], protocol=protocol)
        return cls(
            key_material=_protocol_hook(protocol._generate_secret_key),
            protocol=protocol,
        )

    def raw_bytes(self) -> bytes:
        """
        The raw secret key: the 64-byte Ed25519 secret key for v2/v4, the
        48-byte big-endian scalar for v3, or the 32-byte ML-DSA seed for v5/v6.
        """
        if self.protocol is ProtocolVersion3:
            return int(self.ecc_key.d).to_bytes(P384_SCALAR_BYTES, byteorder="big")
        return self.key

    def encode(self) -> bytes:
        """The raw secret key as unpadded base64url."""
        return b64encode(self.raw_bytes())

    @classmethod
    def from_encoded_string(
        cls, encoded: str | bytes, protocol: type[Protocol] | None = None
    ) -> AsymmetricSecretKey:
        """Load a key from ``encode()``'s output. ``protocol`` defaults to v4."""
        return cls(key_material=b64decode(encoded), protocol=protocol)

    def get_public_key(self) -> AsymmetricPublicKey:
        """The matching public key, for verifying tokens."""
        if self.protocol is ProtocolVersion3:
            public_key = self.ecc_key.public_key().export_key(
                format="SEC1", compress=True
            )
        elif _is_ed25519(self.protocol):
            public_key = _crypto.sign_sk_to_pk(self.key)
        else:
            public_key = _protocol_hook(self.protocol._public_key_from_secret, self.key)
        return AsymmetricPublicKey(key_material=public_key, protocol=self.protocol)


class AsymmetricPublicKey:
    """
    A verification key for ``public`` tokens.

    v2/v4 (Ed25519): accepts the 32-byte public key, its 64-char hex form, or
    a PEM/DER (SubjectPublicKeyInfo) key.
    v3 (P-384): accepts a compressed (49-byte) or uncompressed (97-byte) SEC1
    point, or a P-384 PEM/DER public key; stored as the compressed point.
    """

    key_type = "public_pk"

    def __init__(
        self, key_material: bytes, protocol: type[Protocol] | None = None
    ) -> None:
        protocol = protocol or ProtocolVersion4

        key_length = len(key_material)
        if _is_ed25519(protocol):
            if key_length == _crypto.SIGN_PUBLICKEYBYTES * 2:
                try:
                    key_material = binascii.unhexlify(key_material)
                except binascii.Error as e:
                    raise PasetoException("Invalid public key encoding") from e
            elif key_length != _crypto.SIGN_PUBLICKEYBYTES:
                try:
                    ed_key = _import_ed25519(key_material)
                except PasetoException as e:
                    raise PasetoException(
                        "Public keys must be 32 bytes long, or PEM/DER; "
                        f"{key_length} bytes given"
                    ) from e
                key_material = ed_key.public_key().export_key(format="raw")
        elif protocol is ProtocolVersion3:
            # always store the 49-byte compressed point the v3 spec signs over
            key_material = (
                _import_p384(key_material, "public key")
                .public_key()
                .export_key(format="SEC1", compress=True)
            )
        else:
            key_material = _protocol_hook(protocol._load_public_key, key_material)

        self.key = key_material
        self.protocol: type[Protocol] = protocol

    def __repr__(self) -> str:
        return f"<AsymmetricPublicKey {self.protocol.header.decode()}>"

    def to_paserk(self) -> str:
        """This key as a PASERK string. Not secret, but never put it in a footer."""
        from paseto import paserk

        return paserk.serialize(self)

    def paserk_id(self) -> str:
        """This key's PASERK ID (``k4.pid.…``), safe to use as a footer ``kid``."""
        from paseto import paserk

        return paserk.key_id(self)

    @classmethod
    def from_paserk(
        cls, paserk_string: str, protocol: type[Protocol]
    ) -> AsymmetricPublicKey:
        """Load a ``public`` PASERK for the expected protocol version."""
        from paseto import paserk

        key = paserk.deserialize(paserk_string, protocol)
        if not isinstance(key, cls):
            raise PasetoException(f"expected a public PASERK, got {type(key).__name__}")
        return key

    @classmethod
    def v2(cls, key_material: bytes) -> AsymmetricPublicKey:
        """A v2 public key, in any form the class accepts (deprecated version)."""
        return cls(key_material=key_material, protocol=ProtocolVersion2)

    @classmethod
    def v3(cls, key_material: bytes) -> AsymmetricPublicKey:
        """A v3 public key, in any form the class accepts."""
        return cls(key_material=key_material, protocol=ProtocolVersion3)

    @classmethod
    def v4(cls, key_material: bytes) -> AsymmetricPublicKey:
        """A v4 public key, in any form the class accepts."""
        return cls(key_material=key_material, protocol=ProtocolVersion4)

    def raw_bytes(self) -> bytes:
        """The raw public key (32 bytes for v2/v4, 49 compressed bytes for v3)."""
        return self.key

    def encode(self) -> bytes:
        """The raw public key as unpadded base64url."""
        return b64encode(self.key)

    def get_public_key(self) -> AsymmetricPublicKey:
        """This key itself, so secret and public keys can be used alike."""
        return self

    @classmethod
    def from_encoded_string(
        cls, encoded: str | bytes, protocol: type[Protocol] | None = None
    ) -> AsymmetricPublicKey:
        """Load a key from ``encode()``'s output. ``protocol`` defaults to v4."""
        return cls(key_material=b64decode(encoded), protocol=protocol)
