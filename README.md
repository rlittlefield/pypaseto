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


Development
-----------

See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately as
described in [SECURITY.md](SECURITY.md).

Changelog
---------

See [CHANGELOG.md](CHANGELOG.md).
