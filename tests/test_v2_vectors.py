import pytest

from paseto.protocols.v2 import ProtocolVersion2

from .vector import load_vectors, vector_ids, vector_test

vectors = load_vectors(2)
pytestmark = pytest.mark.filterwarnings("ignore::DeprecationWarning")


@pytest.mark.parametrize("vector", vectors, ids=vector_ids(vectors))
def test_v2_vectors(vector):
    vector_test(protocol=ProtocolVersion2, vector=vector)
