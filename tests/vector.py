import json
from binascii import unhexlify
from pathlib import Path

import pytest

from paseto.exceptions import PasetoException
from paseto.keys.asymmetric_key import AsymmetricPublicKey, AsymmetricSecretKey
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v3 import ProtocolVersion3

VECTOR_DIR = Path(__file__).parent


def load_vectors(version: int) -> list[dict]:
    with open(VECTOR_DIR / f"v{version}_raw_vectors.json") as fh:
        return json.load(fh)["tests"]


def vector_ids(vectors: list[dict]) -> list[str]:
    return [v["name"] for v in vectors]


def vector_test(protocol, vector):
    footer = vector["footer"].encode()
    implicit = vector["implicit-assertion"].encode()
    token = vector["token"].encode()

    if "public-key" in vector:
        public_key = AsymmetricPublicKey(
            key_material=unhexlify(vector["public-key"]), protocol=protocol
        )

        def run():
            return protocol.verify(
                sign_msg=token, key=public_key, footer=footer, implicit=implicit
            )

    elif "key" in vector:
        key = SymmetricKey(key_material=unhexlify(vector["key"]), protocol=protocol)

        def run():
            return protocol.decrypt(
                data=token, key=key, footer=footer, implicit=implicit
            )

    else:
        pytest.fail("No key provided for vector")

    if vector["expect-fail"]:
        with pytest.raises(PasetoException):
            run()
        return

    assert run() == vector["payload"].encode()

    if "key" in vector:
        encoded = protocol._encrypt(
            data=vector["payload"].encode(),
            key=key,
            footer=footer,
            implicit=implicit,
            _nonce_for_unit_testing=unhexlify(vector["nonce"]),
        )
        assert encoded == token
        return

    # public vectors: the secret key must derive the published public key...
    secret_key = AsymmetricSecretKey(
        key_material=unhexlify(vector["secret-key"]), protocol=protocol
    )
    assert secret_key.get_public_key().key == public_key.key
    if "secret-key-seed" in vector:
        seeded = AsymmetricSecretKey(
            key_material=unhexlify(vector["secret-key-seed"]), protocol=protocol
        )
        assert seeded.key == secret_key.key
    if "secret-key-pem" in vector:
        from_pem = AsymmetricSecretKey(
            key_material=vector["secret-key-pem"].encode(), protocol=protocol
        )
        assert from_pem.get_public_key().key == public_key.key
    if "public-key-pem" in vector:
        from_pem_pk = AsymmetricPublicKey(
            key_material=vector["public-key-pem"].encode(), protocol=protocol
        )
        assert from_pem_pk.key == public_key.key

    # ...and signing must produce a token that verifies. Ed25519 (v2/v4) is
    # deterministic, so there it must reproduce the vector byte-for-byte. The
    # v5/v6 vectors fix ML-DSA's signing randomness, which cryptography can't.
    signed = protocol.sign(
        data=vector["payload"].encode(),
        key=secret_key,
        footer=footer,
        implicit=implicit,
    )
    if protocol is ProtocolVersion3 or "signing-randomness" in vector:
        assert (
            protocol.verify(
                sign_msg=signed, key=public_key, footer=footer, implicit=implicit
            )
            == vector["payload"].encode()
        )
    else:
        assert signed == token
