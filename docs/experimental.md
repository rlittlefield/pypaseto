# Experimental: v5 and v6

pypaseto has **experimental** support for PASETO v5 and v6, which sign `public`
tokens with the post-quantum ML-DSA algorithm (FIPS 204):

| Version | `local` | `public` |
| --- | --- | --- |
| v5 | AES-256-CTR + HMAC-SHA384 (as v3) | ML-DSA-87 |
| v6 | XChaCha20 + BLAKE2b-MAC (as v4) | ML-DSA-44 |

:::{warning}
PASETO v5 and v6 were only released in December 2026, in version 1.1 of the
specification, and few libraries support them yet. Until pypaseto's support has
been used more widely, everything under `paseto.experimental` is **exempt from
semantic versioning**: it may change incompatibly in any release, including
patch releases. Don't use it for long-lived tokens.

This includes PASERK for v5 and v6 keys (`k5` and `k6`): don't make one your
only copy of a key.
:::

Both versions are tested against the official
[PASETO and PASERK test vectors](https://github.com/paseto-standard/test-vectors).

`public` tokens and sealed keys need an optional dependency:

```sh
pip install "paseto[experimental]"
```

Importing from `paseto.experimental` emits a
`paseto.PasetoExperimentalWarning`, which you can silence:

```python
import warnings

import paseto

# acknowledge the experimental status (optional; silences the warning)
warnings.filterwarnings("ignore", category=paseto.PasetoExperimentalWarning)

from paseto.experimental.v6 import ProtocolVersion6
from paseto.keys.asymmetric_key import AsymmetricSecretKey

secret_key = AsymmetricSecretKey.generate(ProtocolVersion6)
token = paseto.Builder.public(secret_key).with_subject("alice").encode()
parsed = paseto.Parser.public(secret_key.get_public_key()).parse(token)
```

Secret keys are 32-byte ML-DSA seeds. Public keys are the raw ML-DSA public
keys: 2592 bytes for v5, and 1312 for v6.

v5/v6 tokens are parsed more strictly than earlier versions, as their
specification requires. For example, an empty footer component is rejected, and
so are JSON claims and footers with duplicate keys.

[PASERK](paserk.md) works for v5 and v6 keys too:

```python
stored = secret_key.to_paserk()  # 'k6.secret.…'
secret_key = AsymmetricSecretKey.from_paserk(stored, ProtocolVersion6)
secret_key.get_public_key().paserk_id()  # 'k6.pid.…'
```

## Sealing keys

v5 and v6 signing keys can't be used for
[sealing](paserk.md#to-a-public-key), so the recipient needs a separate key pair:

```python
from paseto import paserk
from paseto.experimental.sealing import SealingSecretKey
from paseto.keys.symmetric_key import SymmetricKey

sealing_key = SealingSecretKey.generate(ProtocolVersion6)
local_key = SymmetricKey.generate(ProtocolVersion6)

sealed = paserk.seal(local_key, sealing_key.get_public_key())  # 'k6.seal.…'
local_key = paserk.unseal(sealed, sealing_key)
```

v5 uses ML-KEM-1024. v6 uses X-Wing, which combines ML-KEM-768 with X25519 and
stays secure as long as either one does.

PASERK has no format for sealing keys themselves. Store them with `encode()`,
and load them with `from_encoded_string()`:

```python
stored = sealing_key.encode()  # secret: store it like any other key
sealing_key = SealingSecretKey.from_encoded_string(stored, ProtocolVersion6)
```

## Not supported

The specification's optional "opaque" token format isn't supported yet.
