import pytest

from paseto.protocols.v3 import ProtocolVersion3

from .vector import load_vectors, vector_ids, vector_test

vectors = load_vectors(3)


@pytest.mark.parametrize("vector", vectors, ids=vector_ids(vectors))
def test_v3_vectors(vector):
    vector_test(protocol=ProtocolVersion3, vector=vector)
