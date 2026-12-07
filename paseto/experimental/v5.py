"""
PASETO v5 ("NIST post-quantum"). **Experimental**; see :mod:`paseto.experimental`.

* ``v5.local``: AES-256-CTR + HMAC-SHA384, identical to ``v3.local`` apart
  from the header.
* ``v5.public``: pure ML-DSA-87 (FIPS 204), 32-byte seed secret keys.
  Requires ``pip install "paseto[experimental]"``.
"""

from __future__ import annotations

from paseto.protocols.v3 import ProtocolVersion3

from . import _mldsa
from ._pq import PostQuantumProtocol


class ProtocolVersion5(PostQuantumProtocol):
    """PASETO v5, with ML-DSA-87 signatures. **Experimental.**"""

    header = b"v5"
    _paserk_version = "k5"
    supports_implicit_assertions = True
    mac_size = ProtocolVersion3.mac_size
    sign_size = _mldsa.ML_DSA_87.signature_bytes
    _local_construction = ProtocolVersion3
    _signature_scheme = _mldsa.ML_DSA_87


__all__ = ["ProtocolVersion5"]
