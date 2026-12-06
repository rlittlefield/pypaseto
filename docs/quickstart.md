# Quickstart

Build tokens with `Builder` and read them with `Parser`. They follow the API
of [paragonie/paseto](https://github.com/paragonie/paseto), the reference
implementation.

There are two kinds of token:

- **`local`** tokens are encrypted. The same secret key creates and reads them.
- **`public`** tokens are signed, **not encrypted**. Anyone can read them, only
  the holder of the secret key can create them, and anyone with the public key
  can verify them.

## Local (encrypted) tokens

```python
from datetime import timedelta

from paseto import Builder, Parser
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v4 import ProtocolVersion4
from paseto.rules import ForAudience, IssuedBy

key = SymmetricKey.generate(ProtocolVersion4)

token = (
    Builder.local(key)
    .with_issuer("auth.example.com")
    .with_audience("api.example.com")
    .with_subject("user-123")
    .with_expiration(timedelta(minutes=5))  # default: 1 hour
    .with_claims({"roles": ["admin"]})
    .encode()
)

parser = Parser.local(
    key, rules=[IssuedBy("auth.example.com"), ForAudience("api.example.com")]
)
parsed = parser.parse(token)  # raises on any failure
parsed.subject  # 'user-123'
parsed.get("roles")  # ['admin']
parsed.expiration  # an aware datetime
parsed.claims  # all claims, as a dict
```

## Public (signed) tokens

```python
from paseto.keys.asymmetric_key import AsymmetricSecretKey
from paseto.protocols.v3 import ProtocolVersion3

secret_key = AsymmetricSecretKey.generate(ProtocolVersion3)
public_key = secret_key.get_public_key()

token = Builder.public(secret_key).with_subject("user-123").encode()
parsed = Parser.public(public_key).parse(token)
```

This uses v3 because v4 signs with Ed25519, a 256-bit curve. See
[which version to use](index.md#signed-tokens-and-256-bit-curves).

## Storing your key

Save a key as a [PASERK](paserk.md) string, for example in a secrets manager,
and load it again when your application starts:

```python
stored = key.to_paserk()  # 'k4.local.…': contains the key, so keep it secret
key = SymmetricKey.from_paserk(stored, ProtocolVersion4)
```

## Secure by default

- A Builder or Parser handles exactly one protocol version (taken from the
  key) and one purpose. Tokens of any other version or purpose are rejected.
- Tokens expire after **one hour** unless you set `exp`, and a Parser rejects
  tokens **without** an `exp` claim. Pass `non_expiring=True` to either one to
  turn this off.
- Registered claims (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`) are
  type-checked when building. When parsing, check them with
  [rules](guide.md#validation-rules).
