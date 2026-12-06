# Migrating from 2.x

Your existing `paseto.create()` and `paseto.parse()` calls still work in 3.x.
Upgrade first, then move to `Builder` and `Parser` when it suits you.

## Upgrading to 3.x

Check these before you upgrade:

- **Python 3.10** or newer is required.
- **Tokens are decoded strictly**, as the PASETO specification requires. Tokens
  with base64 padding (`=`) or other non-canonical encoding are rejected.
  Tokens made by pypaseto aren't affected, but those from a non-compliant
  library may be.
- **v2 is deprecated** and emits a `DeprecationWarning`. Use v4 for new
  `local` tokens and v3 for new `public` ones
  ([why?](index.md#signed-tokens-and-256-bit-curves)).
- **Dependencies changed:** PyNaCl replaces pysodium, and pendulum is gone. You
  no longer need libsodium installed.
- **v3 secret keys given as 48 raw bytes** are now read as big-endian, as the
  specification requires. 2.x read them as little-endian, so reverse the bytes
  of any you stored to keep the same key.

The [changelog](changelog.md) has the full list.

## Moving to Builder and Parser

`create()` and `parse()` are less strict than the new API: `create()` adds no
`exp` unless you pass `exp_seconds`, and `parse()` accepts tokens without one.

Before:

```python
import paseto
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v4 import ProtocolVersion4

key = SymmetricKey.generate(ProtocolVersion4)

token = paseto.create(
    key=key, claims={"sub": "alice"}, exp_seconds=300, footer={"kid": "k1"}
)
parsed = paseto.parse(key=key, token=token, required_claims=["sub"])
parsed["message"]  # {'exp': '...', 'sub': 'alice'}
parsed["footer"]  # {'kid': 'k1'}
```

After:

```python
from datetime import timedelta

from paseto import Builder, Parser

token = (
    Builder.local(key)
    .with_claims({"sub": "alice"})
    .with_expiration(timedelta(seconds=300))
    .with_footer({"kid": "k1"})
    .encode()
)
parsed = Parser.local(key).parse(token)
parsed.claims  # {'sub': 'alice', 'exp': '...'}
parsed.footer_json()  # {'kid': 'k1'}
```

Tokens from either API can be read by the other, with these differences:

- Tokens made without `exp_seconds` have no `exp`, which a default `Parser`
  rejects. While old ones are still in use, parse them with
  `non_expiring=True`. That also stops checking `exp` on tokens that have one.
- `required_claims` has no direct equivalent. Each registered-claim rule
  already fails when its claim is missing, and a
  [custom rule](guide.md#custom-rules) can require any other claim.
- `parse()` returns a dict with the footer JSON-decoded. `Parser.parse()`
  returns a `Token` whose `footer` is the raw bytes; use `footer_json()` to
  decode it.
