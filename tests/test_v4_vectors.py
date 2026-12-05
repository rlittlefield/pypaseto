import pytest

from paseto.protocols.v4 import ProtocolVersion4

from .vector import load_vectors, vector_ids, vector_test

vectors = load_vectors(4)


@pytest.mark.parametrize("vector", vectors, ids=vector_ids(vectors))
def test_v4_vectors(vector):
    vector_test(protocol=ProtocolVersion4, vector=vector)
