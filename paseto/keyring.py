"""Key rings: several keys for one (version, purpose), selected by key ID."""

from __future__ import annotations

from collections.abc import Iterator, Mapping

from .exceptions import (
    InvalidPurposeException,
    InvalidVersionException,
    KeyNotFoundException,
)
from .keys.asymmetric_key import AsymmetricPublicKey, AsymmetricSecretKey
from .keys.symmetric_key import SymmetricKey
from .protocols.protocol import Protocol

__all__ = ["KeyRing"]

AnyKey = SymmetricKey | AsymmetricSecretKey | AsymmetricPublicKey

_PURPOSES = ("local", "public")


class KeyRing:
    """
    A set of keys for exactly one protocol version and purpose, each with a
    key ID (``kid``). ``Builder`` and ``Parser`` select a key from the
    ``kid`` claim of the token's JSON footer.

    Every key is checked against the ring's version and purpose when it's
    added, as the PASETO spec requires. Looking up a key ID the ring doesn't
    have raises ``KeyNotFoundException``: there's no default key.

    A ``public`` ring can hold secret keys (to sign, and to verify with their
    public halves) and public keys (to verify only).
    """

    def __init__(
        self,
        protocol: type[Protocol],
        purpose: str,
        keys: Mapping[str, AnyKey] | None = None,
    ) -> None:
        if purpose not in _PURPOSES:
            raise ValueError("purpose must be 'local' or 'public'")
        self.protocol = protocol
        self.purpose = purpose
        self._keys: dict[str, AnyKey] = {}
        for kid, key in (keys or {}).items():
            self.add(key, kid)

    @classmethod
    def local(
        cls, protocol: type[Protocol], keys: Mapping[str, SymmetricKey] | None = None
    ) -> KeyRing:
        """A ring of ``SymmetricKey`` objects. ``keys`` maps each ``kid`` to its key."""
        return cls(protocol, "local", keys)

    @classmethod
    def public(
        cls,
        protocol: type[Protocol],
        keys: Mapping[str, AsymmetricSecretKey | AsymmetricPublicKey] | None = None,
    ) -> KeyRing:
        """A ring of asymmetric keys. ``keys`` maps each ``kid`` to its key."""
        return cls(protocol, "public", keys)

    def add(self, key: AnyKey, kid: str | None = None) -> str:
        """
        Add ``key`` under ``kid`` and return the ``kid``. Rejects keys of the
        wrong version or type.

        Without a ``kid``, the key's PASERK ID is used: its ``lid`` in a
        ``local`` ring, and the ``pid`` of its public key in a ``public``
        ring, for secret and public keys alike. That way a signer's ring and
        a verify-only ring give the same key the same ``kid``. (PASERK
        isn't defined for v5/v6, so those need an explicit ``kid``.)
        """
        if kid is None:
            kid = self._default_kid(key)
        if not isinstance(kid, str) or not kid:
            raise ValueError("kid must be a non-empty string")
        if kid in self._keys:
            raise ValueError(f"this key ring already has a key with kid {kid!r}")
        if self.purpose == "local":
            if not isinstance(key, SymmetricKey):
                raise InvalidPurposeException(
                    "a local key ring only holds SymmetricKeys"
                )
        elif not isinstance(key, (AsymmetricSecretKey, AsymmetricPublicKey)):
            raise InvalidPurposeException(
                "a public key ring only holds AsymmetricSecretKeys and AsymmetricPublicKeys"
            )
        if key.protocol is not self.protocol:
            raise InvalidVersionException(
                f"key is for {key.protocol.header.decode()}, "
                f"but the key ring is for {self.protocol.header.decode()}"
            )
        self._keys[kid] = key
        return kid

    def _default_kid(self, key: AnyKey) -> str:
        from . import paserk

        if isinstance(key, AsymmetricSecretKey):
            key = key.get_public_key()
        try:
            return paserk.key_id(key)
        except (InvalidVersionException, TypeError) as e:
            raise ValueError(f"give a kid for this key: {e}") from e

    def get(self, kid: str) -> AnyKey:
        """The key for ``kid``. Raises ``KeyNotFoundException`` if there's none."""
        try:
            return self._keys[kid]
        except (KeyError, TypeError):
            raise KeyNotFoundException(
                "the key ring has no key with that kid"
            ) from None

    def __contains__(self, kid: object) -> bool:
        return kid in self._keys

    def __iter__(self) -> Iterator[str]:
        return iter(list(self._keys))

    def __len__(self) -> int:
        return len(self._keys)

    def __repr__(self) -> str:
        return (
            f"<KeyRing {self.protocol.header.decode()}.{self.purpose} "
            f"kids={list(self._keys)!r}>"
        )
