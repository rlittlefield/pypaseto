PASETO Tokens for Python
========================
[![PyPI](https://img.shields.io/pypi/v/paseto.svg)](https://pypi.org/project/paseto/)
[![Python versions](https://img.shields.io/pypi/pyversions/paseto.svg)](https://pypi.org/project/paseto/)
[![PyPI - License](https://img.shields.io/pypi/l/paseto.svg)](https://pypi.org/project/paseto/)
[![CI](https://github.com/rlittlefield/pypaseto/actions/workflows/main.yml/badge.svg)](https://github.com/rlittlefield/pypaseto/actions/workflows/main.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/rlittlefield/pypaseto/badge)](https://scorecard.dev/viewer/?uri=github.com/rlittlefield/pypaseto)

This is an unofficial implementation of
[PASETO: Platform-Agnostic Security Tokens](https://paseto.io/) for Python.

PASETO versions supported: v2 (deprecated), v3, and v4.

**Use v4 for new projects** (or v3 if you need NIST-approved algorithms).
PASETO v2 is deprecated by the specification; pypaseto still verifies and
creates v2 tokens but emits a `DeprecationWarning`, and v2 support will be
removed in a future major release.

Installation
------------

    pip install paseto

Python 3.10 or newer is required. All cryptographic dependencies ship as
wheels (libsodium is bundled in PyNaCl), so no system libraries are needed.


Usage
-----

To create/parse paseto tokens, use the `create`/`parse` functions. These will
automatically handle encoding/decoding the JSON payload for you, and validate
claims (currently just the `exp` expiration registered claim).

### Local (symmetric, encrypted) tokens

```python
import paseto
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v4 import ProtocolVersion4

my_key = SymmetricKey.generate(protocol=ProtocolVersion4)

# create a paseto token that expires in 5 minutes (300 seconds)
token = paseto.create(
    key=my_key,
    purpose="local",
    claims={"my claims": [1, 2, 3]},
    exp_seconds=300,
)

parsed = paseto.parse(
    key=my_key,
    purpose="local",
    token=token,
)
print(parsed)
# {'message': {'exp': '2026-12-05T16:45:00+00:00', 'my claims': [1, 2, 3]}, 'footer': None}
```

### Public (asymmetric, signed) tokens

You can also make signed tokens. These are readable by anyone, but can only
be created by the holder of the secret key, and verified with the public key:

```python
import paseto
from paseto.keys.asymmetric_key import AsymmetricSecretKey
from paseto.protocols.v4 import ProtocolVersion4

secret_key = AsymmetricSecretKey.generate(protocol=ProtocolVersion4)
public_key = secret_key.get_public_key()

token = paseto.create(
    key=secret_key,
    purpose="public",
    claims={"my claims": [1, 2, 3]},
    exp_seconds=300,
)

parsed = paseto.parse(
    key=public_key,
    purpose="public",
    token=token,
)
print(parsed)
```

### Storing and loading keys

Keys can be serialized as unpadded base64url and loaded again:

```python
from paseto.keys.asymmetric_key import AsymmetricPublicKey, AsymmetricSecretKey
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v4 import ProtocolVersion4

encoded = secret_key.encode()
secret_key = AsymmetricSecretKey.from_encoded_string(encoded, ProtocolVersion4)
public_key = AsymmetricPublicKey.from_encoded_string(
    secret_key.get_public_key().encode(), ProtocolVersion4
)
```

Asymmetric keys can also be constructed from PEM/DER (`AsymmetricSecretKey(pem_bytes,
ProtocolVersion4)`); v4 secret keys also accept a 32-byte Ed25519 seed.

### Footers and claim validation

```python
token = paseto.create(key=my_key, claims={"sub": "alice"}, footer={"kid": "key-1"})

parsed = paseto.parse(
    key=my_key,
    token=token,
    required_claims=["sub"],  # raise PasetoValidationError if missing
)
parsed["footer"]  # {'kid': 'key-1'}
```

Expired tokens raise `paseto.PasetoTokenExpired`. Pass `validate=False` to
skip claim validation (decryption and signature checks always happen).
All errors derive from `paseto.PasetoException`.


Experimental: PASETO v5 and v6 (post-quantum)
---------------------------------------------

pypaseto has **experimental** support for the draft PASETO v5 and v6
versions, which sign `public` tokens with the post-quantum ML-DSA algorithm
(FIPS 204):

| Version | `local`                        | `public`                     |
| ------- | ------------------------------ | ---------------------------- |
| v5      | AES-256-CTR + HMAC-SHA384 (as v3) | ML-DSA-87                 |
| v6      | XChaCha20 + BLAKE2b-MAC (as v4)   | ML-DSA-44                 |

> [!WARNING]
> The v5/v6 specification is not final, and there are no official test
> vectors yet. Everything under `paseto.experimental` is **exempt from
> semantic versioning**: its API and token format may change incompatibly in
> any release, including patch releases. Don't use it for long-lived tokens.

Opt in by importing from `paseto.experimental`, which emits a
`paseto.PasetoExperimentalWarning`. `public` tokens also need the optional
ML-DSA dependency:

    pip install "paseto[experimental]"

```python
import warnings

import paseto

# acknowledge the experimental status (optional; silences the warning)
warnings.filterwarnings("ignore", category=paseto.PasetoExperimentalWarning)

from paseto.experimental.v6 import ProtocolVersion6
from paseto.keys.asymmetric_key import AsymmetricSecretKey

secret_key = AsymmetricSecretKey.generate(protocol=ProtocolVersion6)
token = paseto.create(key=secret_key, claims={"sub": "alice"}, exp_seconds=300)
parsed = paseto.parse(key=secret_key.get_public_key(), token=token)
```

v5/v6 secret keys are 32-byte ML-DSA seeds; public keys are the raw ML-DSA
public keys (2592 bytes for v5, 1312 for v6). v5/v6 tokens are parsed more
strictly than earlier versions, as their specification requires (for
example, an empty footer component is rejected).

The spec's optional "opaque" token format is not supported yet.


Development
-----------

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately as
described in [SECURITY.md](SECURITY.md).

Changelog
---------

See [CHANGELOG.md](CHANGELOG.md).
