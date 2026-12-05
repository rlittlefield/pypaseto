import pytest

from paseto import (
    InvalidPurposeException,
    InvalidVersionException,
    KeyNotFoundException,
    KeyRing,
)
from paseto.keys.asymmetric_key import AsymmetricSecretKey
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v3 import ProtocolVersion3
from paseto.protocols.v4 import ProtocolVersion4


def test_add_and_get():
    key = SymmetricKey.generate(ProtocolVersion4)
    ring = KeyRing.local(ProtocolVersion4)
    ring.add(key, "a")
    assert ring.get("a") is key
    assert "a" in ring and "b" not in ring
    assert len(ring) == 1
    assert list(ring) == ["a"]


def test_unknown_kid_raises():
    ring = KeyRing.local(ProtocolVersion4)
    for kid in ("missing", "", None, ["a"]):
        with pytest.raises(KeyNotFoundException):
            ring.get(kid)


def test_wrong_version_rejected():
    ring = KeyRing.local(ProtocolVersion4)
    with pytest.raises(InvalidVersionException, match="v3"):
        ring.add(SymmetricKey.generate(ProtocolVersion3), "a")


def test_wrong_key_type_rejected():
    secret = AsymmetricSecretKey.generate(ProtocolVersion4)
    with pytest.raises(InvalidPurposeException):
        KeyRing.local(ProtocolVersion4).add(secret, "a")
    with pytest.raises(InvalidPurposeException):
        KeyRing.public(ProtocolVersion4).add(
            SymmetricKey.generate(ProtocolVersion4), "a"
        )
    ring = KeyRing.public(ProtocolVersion4)
    ring.add(secret, "secret")
    ring.add(secret.get_public_key(), "public")


def test_kid_checks():
    key = SymmetricKey.generate(ProtocolVersion4)
    ring = KeyRing.local(ProtocolVersion4, {"a": key})
    with pytest.raises(ValueError, match="already"):
        ring.add(key, "a")
    for kid in ("", 1):
        with pytest.raises(ValueError, match="non-empty"):
            ring.add(key, kid)
    # None means "use the key's PASERK ID"
    assert ring.add(key, None) == key.paserk_id()
    with pytest.raises(ValueError, match="purpose"):
        KeyRing(ProtocolVersion4, "secret")


def test_repr_hides_key_material():
    key = SymmetricKey.generate(ProtocolVersion4)
    ring = KeyRing.local(ProtocolVersion4, {"a": key})
    assert repr(ring) == "<KeyRing v4.local kids=['a']>"
    assert key.key.hex() not in repr(ring)
