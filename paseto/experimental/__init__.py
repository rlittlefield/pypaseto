"""
Experimental PASETO features.

Everything under ``paseto.experimental`` is **exempt from semantic
versioning**: it may change incompatibly, or be removed, in any release
(including patch releases) while the underlying specifications settle.
Tokens created with an experimental protocol may not be readable by a later
version of this library or by other PASETO implementations.

Currently available:

* ``paseto.experimental.v5`` -- PASETO v5 ("NIST post-quantum"):
  ``v5.local`` (AES-256-CTR + HMAC-SHA384) and ``v5.public`` (ML-DSA-87).
* ``paseto.experimental.v6`` -- PASETO v6 ("Sodium post-quantum"):
  ``v6.local`` (XChaCha20 + BLAKE2b-MAC) and ``v6.public`` (ML-DSA-44).

``public`` tokens need the optional ML-DSA dependency::

    pip install "paseto[experimental]"

Importing this package emits a :class:`paseto.PasetoExperimentalWarning`.
To acknowledge it and silence the warning, filter it before importing::

    import warnings
    import paseto

    warnings.filterwarnings("ignore", category=paseto.PasetoExperimentalWarning)
    from paseto.experimental.v6 import ProtocolVersion6
"""

from paseto.exceptions import PasetoExperimentalWarning
from paseto.helpers import warn_at_caller

EXPERIMENTAL_WARNING_MESSAGE = (
    "paseto.experimental (PASETO v5/v6) is experimental: the PASETO v5/v6 "
    "specification is not final, and this API and its token format may change "
    "incompatibly in any release. Do not rely on it for long-lived tokens."
)

warn_at_caller(EXPERIMENTAL_WARNING_MESSAGE, PasetoExperimentalWarning)
