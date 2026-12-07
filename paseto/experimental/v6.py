"""
PASETO v6 ("Sodium post-quantum"). **Experimental**; see :mod:`paseto.experimental`.

* ``v6.local``: XChaCha20 + BLAKE2b-MAC, identical to ``v4.local`` apart
  from the header.
* ``v6.public``: pure ML-DSA-44 (FIPS 204), 32-byte seed secret keys.
  Requires ``pip install "paseto[experimental]"``.

The v6 specification notes ML-DSA-44 is used "for now" because FN-DSA is not
yet available, so ``v6.public`` in particular may change.
"""

from __future__ import annotations

from paseto.protocols.v4 import ProtocolVersion4

from . import _mldsa
from ._pq import PostQuantumProtocol


class ProtocolVersion6(PostQuantumProtocol):
    """PASETO v6, with ML-DSA-44 signatures. **Experimental.**"""

    header = b"v6"
    _paserk_version = "k6"
    supports_implicit_assertions = True
    mac_size = ProtocolVersion4.mac_size
    sign_size = _mldsa.ML_DSA_44.signature_bytes
    _local_construction = ProtocolVersion4
    _signature_scheme = _mldsa.ML_DSA_44


__all__ = ["ProtocolVersion6"]
