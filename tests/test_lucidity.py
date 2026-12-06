import pytest

from paseto.exceptions import (
    InvalidPurposeException,
    InvalidVersionException,
    PasetoException,
)
from paseto.helpers import b64decode, b64encode
from paseto.keys.asymmetric_key import AsymmetricPublicKey, AsymmetricSecretKey
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.protocol import Protocol
from paseto.protocols.v2 import ProtocolVersion2
from paseto.protocols.v3 import ProtocolVersion3
from paseto.protocols.v4 import ProtocolVersion4

v4_lk = ProtocolVersion4.generate_symmetric_key()
v4_sk = ProtocolVersion4.generate_asymmetric_secret_key()

v4_pk = v4_sk.get_public_key()

v2_lk = SymmetricKey(key_material=v4_lk.key, protocol=ProtocolVersion2)
v3_lk = SymmetricKey(key_material=v4_lk.key, protocol=ProtocolVersion3)


@pytest.mark.parametrize(
    "protocol,valid_key,invalid_key",
    [
        [ProtocolVersion4, v4_lk, v4_pk],
        [ProtocolVersion4, v4_lk, v4_sk],
        [ProtocolVersion4, v4_lk, v2_lk],
        [ProtocolVersion4, v4_lk, v3_lk],
    ],
)
def test_lucidity(protocol: Protocol, valid_key, invalid_key):
    dummy = b'{"test":true}'
    encode = protocol.encrypt(data=dummy, key=valid_key)
    decode = protocol.decrypt(data=encode, key=valid_key)

    assert decode == dummy

    with pytest.raises(PasetoException):
        protocol.decrypt(data=encode, key=invalid_key)


VERSIONS = [ProtocolVersion2, ProtocolVersion3, ProtocolVersion4]


@pytest.mark.filterwarnings("ignore:PASETO v2:DeprecationWarning")
@pytest.mark.parametrize("protocol", VERSIONS)
def test_every_operation_checks_the_key(protocol):
    other = VERSIONS[VERSIONS.index(protocol) - 1]
    local = SymmetricKey.generate(protocol)
    secret = AsymmetricSecretKey.generate(protocol)
    encrypted = protocol.encrypt(b"{}", local)
    signed = protocol.sign(b"{}", secret)

    other_local = SymmetricKey.generate(other)
    other_secret = AsymmetricSecretKey.generate(other)
    for operation, data, wrong_version, wrong_purpose in [
        (protocol.encrypt, b"{}", other_local, secret),
        (protocol.decrypt, encrypted, other_local, secret),
        (protocol.sign, b"{}", other_secret, secret.get_public_key()),
        (protocol.verify, signed, other_secret, local),
    ]:
        with pytest.raises(InvalidVersionException):
            operation(data, wrong_version)
        with pytest.raises(InvalidPurposeException):
            operation(data, wrong_purpose)


@pytest.mark.filterwarnings("ignore:PASETO v2:DeprecationWarning")
@pytest.mark.parametrize("protocol", VERSIONS)
def test_bad_signatures_rejected(protocol):
    secret = AsymmetricSecretKey.generate(protocol)
    signed = protocol.sign(b'{"admin":false}', secret)
    assert protocol.verify(signed, secret.get_public_key()) == b'{"admin":false}'

    header = protocol.header + b".public."
    payload = b64decode(signed.removeprefix(header))
    forged = header + b64encode(payload.replace(b"false", b"true "))
    truncated = header + b64encode(payload[-protocol.sign_size + 1 :])
    for token in (forged, truncated):
        with pytest.raises(PasetoException, match="Invalid signature"):
            protocol.verify(token, secret.get_public_key())
    with pytest.raises(PasetoException, match="Invalid signature"):
        protocol.verify(signed, AsymmetricSecretKey.generate(protocol))


def test_base_protocol_has_no_algorithms():
    class Unfinished(Protocol):
        header = b"v0"

    for operation in (
        Unfinished.encrypt,
        Unfinished.decrypt,
        Unfinished.sign,
        Unfinished.verify,
    ):
        with pytest.raises(NotImplementedError):
            operation(b"", None)
    with pytest.raises(NotImplementedError):
        Unfinished._public_key_from_secret(b"")
    for make_key in (
        lambda: AsymmetricSecretKey(b"", Unfinished),
        lambda: AsymmetricPublicKey(b"", Unfinished),
        lambda: AsymmetricSecretKey.generate(Unfinished),
    ):
        with pytest.raises(PasetoException, match="Unsupported protocol"):
            make_key()
