"""
Tests for the experimental PASETO v5/v6 protocols.

The official vectors are in test_experimental_vectors.py. Here, ``local``
tokens are also checked against an independent re-implementation of the spec
text below (hashlib / hmac / pycryptodome primitives directly, not paseto's
code paths); ``public`` tokens get round-trip, tamper, structure and key-size
tests.
"""

import base64
import dataclasses
import hashlib
import hmac
import struct
import subprocess
import sys

import pytest
from Cryptodome.Cipher import AES, ChaCha20

import paseto
from paseto.exceptions import (
    InvalidPurposeException,
    InvalidVersionException,
    PasetoException,
)
from paseto.experimental import _mldsa
from paseto.experimental.v5 import ProtocolVersion5
from paseto.experimental.v6 import ProtocolVersion6
from paseto.keys.asymmetric_key import AsymmetricPublicKey, AsymmetricSecretKey
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v3 import ProtocolVersion3
from paseto.protocols.v4 import ProtocolVersion4

PROTOCOLS = [ProtocolVersion5, ProtocolVersion6]
KEY = bytes(range(0x70, 0x90))
NONCE = bytes(range(32))


# -- independent reference implementation of the spec (local only) ----------


def _pae(*parts: bytes) -> bytes:
    out = struct.pack("<Q", len(parts))
    for p in parts:
        out += struct.pack("<Q", len(p)) + p
    return out


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _hkdf_sha384(ikm: bytes, info: bytes, length: int = 48) -> bytes:
    prk = hmac.new(b"\x00" * 48, ikm, hashlib.sha384).digest()  # salt = NULL
    okm, block, counter = b"", b"", 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha384).digest()
        okm += block
        counter += 1
    return okm[:length]


def reference_v5_local(m: bytes, k: bytes, n: bytes, f: bytes, i: bytes) -> str:
    h = b"v5.local."
    tmp = _hkdf_sha384(k, b"paseto-encryption-key" + n)
    ek, n2 = tmp[:32], tmp[32:]
    ak = _hkdf_sha384(k, b"paseto-auth-key-for-aead" + n)
    # full 128-bit big-endian counter starting at n2
    c = AES.new(ek, AES.MODE_CTR, nonce=b"", initial_value=n2).encrypt(m)
    t = hmac.new(ak, _pae(h, n, c, f, i), hashlib.sha384).digest()
    token = h.decode() + _b64(n + c + t)
    return token + "." + _b64(f) if f else token


def reference_v6_local(m: bytes, k: bytes, n: bytes, f: bytes, i: bytes) -> str:
    h = b"v6.local."
    tmp = hashlib.blake2b(b"paseto-encryption-key" + n, key=k, digest_size=56).digest()
    ek, n2 = tmp[:32], tmp[32:]
    ak = hashlib.blake2b(
        b"paseto-auth-key-for-aead" + n, key=k, digest_size=32
    ).digest()
    c = ChaCha20.new(key=ek, nonce=n2).encrypt(m)  # XChaCha20 (24-byte nonce)
    t = hashlib.blake2b(_pae(h, n, c, f, i), key=ak, digest_size=32).digest()
    token = h.decode() + _b64(n + c + t)
    return token + "." + _b64(f) if f else token


REFERENCE = {ProtocolVersion5: reference_v5_local, ProtocolVersion6: reference_v6_local}

LOCAL_CASES = [
    (
        b'{"data":"this is a secret message","exp":"2022-01-01T00:00:00+00:00"}',
        b"",
        b"",
    ),
    (b'{"data":"x"}', b'{"kid":"zVhMiPBP9fRf2snEcT7gFTioeA9COcNy9DfgL1W60haN"}', b""),
    (b'{"data":"x"}', b'{"kid":"k"}', b'{"test-vector":"implicit"}'),
    (b"", b"", b""),  # empty plaintext
    (b"a" * 1000, b"", b""),  # multi-block
]


@pytest.mark.parametrize("protocol", PROTOCOLS)
@pytest.mark.parametrize("m,f,i", LOCAL_CASES)
def test_local_matches_reference(protocol, m, f, i):
    key = SymmetricKey(KEY, protocol)
    token = protocol._encrypt(m, key, f, i, _nonce_for_unit_testing=NONCE)
    assert token.decode() == REFERENCE[protocol](m, KEY, NONCE, f, i)
    assert protocol.decrypt(token, key, implicit=i) == m
    assert protocol.decrypt(token, key, footer=f, implicit=i) == m


def test_v5_aes_ctr_counter_carries_across_128_bits():
    """Common.md: the counter is a full 128-bit big-endian integer."""

    def ctr(initial: str, length: int) -> bytes:
        return AES.new(
            bytes(32), AES.MODE_CTR, nonce=b"", initial_value=bytes.fromhex(initial)
        ).encrypt(bytes(length))

    # the second keystream block must come from the carried counter value
    assert ctr("000000000000000000000000ffffffff", 32) == ctr(
        "000000000000000000000000ffffffff", 16
    ) + ctr("00000000000000000000000100000000", 16)
    assert ctr("000000000000000000000000000000ff", 32)[16:] == ctr(
        "00000000000000000000000000000100", 16
    )


@pytest.mark.parametrize(
    "protocol,legacy",
    [(ProtocolVersion5, ProtocolVersion3), (ProtocolVersion6, ProtocolVersion4)],
)
def test_local_differs_from_legacy_only_in_header(protocol, legacy):
    m = b'{"a":1}'
    new = protocol._encrypt(
        m, SymmetricKey(KEY, protocol), _nonce_for_unit_testing=NONCE
    )
    old = legacy._encrypt(m, SymmetricKey(KEY, legacy), _nonce_for_unit_testing=NONCE)
    # the header is authenticated, so only the prefix and MAC differ
    mac = protocol.mac_size
    new_raw = base64.urlsafe_b64decode(new.split(b".")[2] + b"==")
    old_raw = base64.urlsafe_b64decode(old.split(b".")[2] + b"==")
    assert new_raw[:-mac] == old_raw[:-mac]
    assert new_raw[-mac:] != old_raw[-mac:]


# -- create/parse round trips ------------------------------------------------


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_local_roundtrip(protocol):
    key = protocol.generate_symmetric_key()
    token = paseto.create(key=key, claims={"a": 1}, footer={"kid": "x"}, exp_seconds=60)
    assert token.startswith(protocol.header.decode() + ".local.")
    parsed = paseto.parse(key, token)
    assert parsed["message"]["a"] == 1
    assert parsed["footer"] == {"kid": "x"}


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_public_roundtrip(protocol):
    secret = protocol.generate_asymmetric_secret_key()
    public = secret.get_public_key()
    token = paseto.create(key=secret, claims={"a": 1}, footer={"kid": "x"})
    assert token.startswith(protocol.header.decode() + ".public.")
    parsed = paseto.parse(public, token)
    assert parsed == {"message": {"a": 1}, "footer": {"kid": "x"}}

    signed = protocol.sign(b"msg", secret, b"f", b"implicit")
    assert protocol.verify(signed, public, implicit=b"implicit") == b"msg"
    with pytest.raises(PasetoException):
        protocol.verify(signed, public)  # implicit assertion is bound


@pytest.mark.parametrize(
    "protocol,pk_len,sig_len",
    [(ProtocolVersion5, 2592, 4627), (ProtocolVersion6, 1312, 2420)],
)
def test_public_sizes(protocol, pk_len, sig_len):
    secret = protocol.generate_asymmetric_secret_key()
    assert len(secret.key) == 32
    assert len(secret.get_public_key().key) == pk_len
    signed = protocol.sign(b"m", secret)
    raw = base64.urlsafe_b64decode(signed.split(b".")[2] + b"===")
    assert len(raw) == 1 + sig_len


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_public_key_derivation_is_deterministic(protocol):
    seed = bytes(range(32))
    a = AsymmetricSecretKey(seed, protocol).get_public_key().key
    b = AsymmetricSecretKey(seed, protocol).get_public_key().key
    assert a == b
    restored = AsymmetricPublicKey.from_encoded_string(
        AsymmetricPublicKey(a, protocol).encode(), protocol
    )
    signed = protocol.sign(b"m", AsymmetricSecretKey(seed, protocol))
    assert protocol.verify(signed, restored) == b"m"


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_public_rejects_tampering_and_wrong_key(protocol):
    secret = protocol.generate_asymmetric_secret_key()
    signed = protocol.sign(b'{"a":1}', secret, b'{"kid":"k"}')
    other = protocol.generate_asymmetric_secret_key().get_public_key()
    with pytest.raises(PasetoException):
        protocol.verify(signed, other)

    header, payload, footer = (
        signed.split(b".")[:2],
        signed.split(b".")[2],
        signed.split(b".")[3],
    )
    raw = bytearray(base64.urlsafe_b64decode(payload + b"=" * (-len(payload) % 4)))
    raw[0] ^= 1  # flip a message bit
    forged = b".".join(
        [*header, base64.urlsafe_b64encode(bytes(raw)).rstrip(b"="), footer]
    )
    with pytest.raises(PasetoException):
        protocol.verify(forged, secret)

    other_footer = (
        signed.rsplit(b".", 1)[0]
        + b"."
        + base64.urlsafe_b64encode(b'{"kid":"z"}').rstrip(b"=")
    )
    with pytest.raises(PasetoException):
        protocol.verify(other_footer, secret)


# -- spec: token parsing and footer handling ---------------------------------


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_strict_token_structure(protocol):
    key = protocol.generate_symmetric_key()
    token = protocol.encrypt(b"{}", key, b"footer")
    no_footer = protocol.encrypt(b"{}", key)
    h = protocol.header

    bad_tokens = [
        token + b".extra",  # extra component
        no_footer + b".",  # empty footer component
        h + b".local.",  # empty payload
        h + b".local..Zm9v",  # empty payload with footer
        token.replace(h + b".local.", h + b".public."),  # wrong purpose
        token.replace(h, b"v4"),  # wrong version
        token + b"==",  # padding
    ]
    for bad in bad_tokens:
        with pytest.raises(PasetoException):
            protocol.decrypt(bad, key)


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_footer_always_authenticated(protocol):
    key = protocol.generate_symmetric_key()
    token = protocol.encrypt(b"{}", key, b"real")
    # expected footer omitted: the actual footer is still authenticated
    swapped = (
        token.rsplit(b".", 1)[0] + b"." + base64.urlsafe_b64encode(b"fake").rstrip(b"=")
    )
    with pytest.raises(PasetoException):
        protocol.decrypt(swapped, key)
    # expected footer given: must match, including an explicit empty footer
    assert protocol.decrypt(token, key, footer=b"real") == b"{}"
    for expected in (b"fake", b""):
        with pytest.raises(PasetoException):
            protocol.decrypt(token, key, footer=expected)
    no_footer = protocol.encrypt(b"{}", key)
    assert protocol.decrypt(no_footer, key, footer=b"") == b"{}"
    with pytest.raises(PasetoException):
        protocol.decrypt(no_footer, key, footer=b"real")


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_truncated_local_payload_rejected(protocol):
    key = protocol.generate_symmetric_key()
    short = (
        protocol.header + b".local." + base64.urlsafe_b64encode(bytes(40)).rstrip(b"=")
    )
    with pytest.raises(PasetoException):
        protocol.decrypt(short, key)


# -- spec: payload processing --------------------------------------------------

EXP = b'"exp":"2099-01-01T00:00:00+00:00"'


@pytest.mark.parametrize("protocol", [*PROTOCOLS, ProtocolVersion4])
@pytest.mark.parametrize(
    "claims",
    [
        b'{"sub":"alice","sub":"admin",' + EXP + b"}",
        b'{"sub":"alice","\\u0073ub":"admin",' + EXP + b"}",  # escaped "s"
        b'{"sub":"admin","x":[{"a":1,"a":2}],' + EXP + b"}",  # nested
    ],
)
def test_duplicate_claims_rejected(protocol, claims):
    key = protocol.generate_symmetric_key()
    token = protocol.encrypt(claims, key)
    if protocol is ProtocolVersion4:  # accepted until pypaseto 4.0
        assert paseto.Parser.local(key).parse(token).subject == "admin"
        assert paseto.parse(key, token)["message"]["sub"] == "admin"
        return
    with pytest.raises(PasetoException, match="duplicate keys"):
        paseto.Parser.local(key).parse(token)
    with pytest.raises(PasetoException, match="duplicate keys"):
        paseto.parse(key, token)


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_duplicate_footer_keys_rejected(protocol):
    key = protocol.generate_symmetric_key()
    token = protocol.encrypt(b"{" + EXP + b"}", key, b'{"kid":"a","kid":"b"}')
    ring = paseto.KeyRing.local(protocol, {"a": key, "b": key})
    with pytest.raises(PasetoException, match="duplicate keys"):
        paseto.Parser.local(ring).parse(token)
    with pytest.raises(PasetoException, match="duplicate keys"):
        paseto.parse(key, token)
    # without a key ring, the Parser doesn't decode the footer until asked to
    parsed = paseto.Parser.local(key).parse(token)
    with pytest.raises(PasetoException, match="duplicate keys"):
        parsed.footer_json()


# -- algorithm lucidity ------------------------------------------------------


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_algorithm_lucidity(protocol):
    local = protocol.generate_symmetric_key()
    secret = protocol.generate_asymmetric_secret_key()
    token = protocol.encrypt(b"{}", local)

    for legacy in (ProtocolVersion3, ProtocolVersion4):
        same_bytes = SymmetricKey(local.key, legacy)
        with pytest.raises(InvalidVersionException):
            protocol.decrypt(token, same_bytes)
        with pytest.raises(PasetoException):
            legacy.decrypt(token, same_bytes)  # header check

    with pytest.raises(InvalidPurposeException):
        protocol.decrypt(token, secret)
    with pytest.raises(InvalidPurposeException):
        protocol.sign(b"{}", local)
    with pytest.raises(InvalidPurposeException):
        protocol.encrypt(b"{}", secret)

    other = PROTOCOLS[1] if protocol is PROTOCOLS[0] else PROTOCOLS[0]
    with pytest.raises(InvalidVersionException):
        other.decrypt(token, local)


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_key_sizes_enforced(protocol):
    with pytest.raises(PasetoException, match="32-byte seed"):
        AsymmetricSecretKey(bytes(64), protocol)
    with pytest.raises(PasetoException, match="public keys must be"):
        AsymmetricPublicKey(bytes(32), protocol)
    with pytest.raises(PasetoException, match="32 bytes"):
        protocol.encrypt(b"{}", SymmetricKey(bytes(16), protocol))


# -- the experimental opt-in -------------------------------------------------


def _run(code: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, check=False
    )


def test_import_emits_experimental_warning():
    result = _run(
        "import warnings; warnings.simplefilter('error');import paseto.experimental.v6"
    )
    assert result.returncode != 0
    assert "PasetoExperimentalWarning" in result.stderr


def test_core_import_does_not_warn():
    result = _run(
        "import warnings; warnings.simplefilter('error');"
        "import paseto, paseto.paseto, paseto.keys.asymmetric_key"
    )
    assert result.returncode == 0, result.stderr


def test_warning_can_be_acknowledged():
    result = _run(
        "import warnings, paseto; warnings.simplefilter('error');"
        "warnings.filterwarnings('ignore', category=paseto.PasetoExperimentalWarning);"
        "from paseto.experimental.v5 import ProtocolVersion5"
    )
    assert result.returncode == 0, result.stderr


def test_warning_shown_with_default_filters():
    """Unlike DeprecationWarning, it is shown in library code by default."""
    assert issubclass(paseto.PasetoExperimentalWarning, FutureWarning)
    result = _run("import paseto.experimental.v6")
    assert result.returncode == 0
    assert "PasetoExperimentalWarning" in result.stderr
    assert "is experimental" in result.stderr


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_missing_cryptography_gives_install_hint(monkeypatch, protocol):
    # simulate cryptography not being installed at all
    for name in list(sys.modules):
        if name == "cryptography" or name.startswith("cryptography."):
            monkeypatch.setitem(sys.modules, name, None)
    monkeypatch.setitem(sys.modules, "cryptography", None)

    secret = AsymmetricSecretKey(bytes(32), protocol)
    with pytest.raises(PasetoException, match=r"paseto\[experimental\]"):
        secret.get_public_key()
    with pytest.raises(PasetoException, match=r"paseto\[experimental\]"):
        protocol.sign(b"{}", secret)
    with pytest.raises(PasetoException, match=r"paseto\[experimental\]"):
        AsymmetricSecretKey.generate(protocol).get_public_key()
    # local tokens don't need cryptography
    key = protocol.generate_symmetric_key()
    assert protocol.decrypt(protocol.encrypt(b"{}", key), key) == b"{}"


# -- defensive checks --------------------------------------------------------


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_long_local_keys_rejected(protocol):
    """SymmetricKey only deprecates long keys, but v5/v6 never accepted them."""
    token = protocol.encrypt(b"{}", SymmetricKey(KEY, protocol))
    with pytest.warns(DeprecationWarning, match="must be 32 bytes"):
        long_key = SymmetricKey(bytes(64), protocol)
    with pytest.raises(PasetoException, match="32 bytes"):
        protocol.encrypt(b"{}", long_key)
    with pytest.raises(PasetoException, match="32 bytes"):
        protocol.decrypt(token, long_key)


@pytest.mark.parametrize("protocol", PROTOCOLS)
def test_verify_checks_sizes(protocol):
    secret = AsymmetricSecretKey.generate(protocol)
    public = secret.get_public_key()
    token = protocol.sign(b"{}", secret).decode()
    assert protocol.verify(token, public) == b"{}"  # str tokens work too

    short = f"{protocol.header.decode()}.public.{_b64(bytes(protocol.sign_size - 1))}"
    with pytest.raises(PasetoException, match="Invalid signature"):
        protocol.verify(short, public)
    public.key = public.key[:-1]  # changed after loading
    with pytest.raises(PasetoException, match="Invalid public key length"):
        protocol.verify(token, public)


def test_unexpected_mldsa_output_sizes_rejected():
    wrong = dataclasses.replace(_mldsa.ML_DSA_44, public_key_bytes=1, signature_bytes=1)
    with pytest.raises(PasetoException, match="public key length"):
        wrong.public_key_from_seed(KEY)
    with pytest.raises(PasetoException, match="signature length"):
        wrong.sign(KEY, b"message")


def test_cryptography_build_without_mldsa(monkeypatch):
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric import mldsa

    class Unsupported:
        @staticmethod
        def from_seed_bytes(seed):
            raise UnsupportedAlgorithm("ML-DSA")

    monkeypatch.setattr(mldsa, "MLDSA44PrivateKey", Unsupported)
    with pytest.raises(PasetoException, match="not supported by this build"):
        _mldsa.ML_DSA_44.sign(KEY, b"message")
