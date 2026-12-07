"""Official v5/v6 vectors, from paseto-standard/test-vectors commit 4170fae676d9."""

from binascii import unhexlify

import pytest

from paseto.exceptions import PasetoException
from paseto.experimental.v5 import ProtocolVersion5
from paseto.experimental.v6 import ProtocolVersion6
from paseto.helpers import b64decode, b64encode
from paseto.keys.asymmetric_key import AsymmetricPublicKey
from paseto.keys.symmetric_key import SymmetricKey

from .vector import load_vectors, vector_test

CASES = [
    pytest.param(protocol, vector, id=vector["name"])
    for protocol, version in ((ProtocolVersion5, 5), (ProtocolVersion6, 6))
    for vector in load_vectors(version)
]

# The error for each kind of failure when no expected footer is given.
FAILURES = {
    "Modified authentication tag or signature.": "Invalid (MAC|signature)",
    "Removed footer.": "Invalid (MAC|signature)",
    "Modified footer.": "Invalid (MAC|signature)",
    "Wrong version header.": "Invalid message header",
    "Extra token component.": "Truncated or invalid token",
    "Empty footer component.": "Empty token footer",
    "Truncated body.": "Truncated or invalid token|Invalid signature",
    "Padded Base64url.": "Invalid encoding",
    "Wrong implicit assertion.": "Invalid (MAC|signature)",
    "Wrong verification or decryption key.": "Invalid (MAC|signature)",
}


@pytest.mark.parametrize("protocol,vector", CASES)
def test_vectors(protocol, vector):
    vector_test(protocol=protocol, vector=vector)


@pytest.mark.parametrize("protocol,vector", CASES)
def test_vectors_without_expected_footer(protocol, vector):
    """
    The token's own footer is authenticated when the caller expects none.

    Several failure vectors have the wrong footer as well as the fault they are
    named for, so test_vectors only sees the footer comparison reject them.
    """
    token = vector["token"].encode()
    implicit = vector["implicit-assertion"].encode()

    def run():
        if "key" in vector:
            key = SymmetricKey(unhexlify(vector["key"]), protocol)
            return protocol.decrypt(token, key, implicit=implicit)
        public_key = AsymmetricPublicKey(unhexlify(vector["public-key"]), protocol)
        return protocol.verify(token, public_key, implicit=implicit)

    if vector["expect-fail"]:
        with pytest.raises(PasetoException, match=FAILURES[vector["comment"]]):
            run()
    else:
        assert run() == vector["payload"].encode()


@pytest.mark.parametrize("change", ["reorder", "duplicate", "padding"])
@pytest.mark.parametrize(
    "protocol,version,omega,k",
    [(ProtocolVersion5, 5, 75, 8), (ProtocolVersion6, 6, 80, 4)],
)
def test_signatures_are_not_malleable(protocol, version, omega, k, change):
    """
    ML-DSA has no equivalent of ECDSA's high-S signatures, if hints are checked.

    A signature ends with its hint: omega bytes of sorted positions, padded with
    zeros, then k running totals. FIPS 204 (HintBitUnpack) requires rejecting
    any other encoding of the same hint. Otherwise, anyone could turn a valid
    token into a different valid token. cryptography's backend checks this.
    """
    vector = next(v for v in load_vectors(version) if v["name"] == f"{version}-S-2")
    public_key = AsymmetricPublicKey(unhexlify(vector["public-key"]), protocol)
    header, body = vector["token"].encode().rsplit(b".", 1)
    raw = b64decode(body)
    start = len(raw) - omega - k
    totals = raw[-k:]
    positions = raw[start : start + totals[-1]]
    assert totals[0] >= 2  # the first two positions are in the same polynomial
    assert len(positions) < omega  # there is padding

    if change == "reorder":
        positions = positions[1::-1] + positions[2:]
    elif change == "duplicate":
        positions = positions[:1] + positions
        totals = bytes(total + 1 for total in totals)
    padding = bytes(omega - len(positions))
    if change == "padding":
        padding = padding[:-1] + b"\x01"
    changed = raw[:start] + positions + padding + totals
    assert len(changed) == len(raw)
    assert changed != raw

    assert protocol.verify(header + b"." + body, public_key)
    with pytest.raises(PasetoException, match="Invalid signature"):
        protocol.verify(header + b"." + b64encode(changed), public_key)
