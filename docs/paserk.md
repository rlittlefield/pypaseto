# PASERK keys

[PASERK](https://github.com/paseto-standard/paserk) is the standard string
format for PASETO keys, shared with other PASETO libraries. pypaseto supports
every type for v2, v3 and v4, and for the [experimental](experimental.md) v5
and v6. The `k5` and `k6` formats may change
in any release, so don't make one your only copy of a key.

| Type | What it is | Safe in a footer? |
| --- | --- | --- |
| `local`, `secret` | a key; **store it like the key itself** | **No** |
| `public` | a public key | **No** |
| `lid`, `pid`, `sid` | the ID of a local, public or secret key | Yes |
| `local-wrap.pie`, `secret-wrap.pie` | a key encrypted with another symmetric key | Yes |
| `local-pw`, `secret-pw` | a key encrypted with a password | **No** |
| `seal` | a local key encrypted to a public key | Yes |

## Saving and loading keys

```python
from paseto.keys.asymmetric_key import AsymmetricSecretKey
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v3 import ProtocolVersion3
from paseto.protocols.v4 import ProtocolVersion4

secret_key = AsymmetricSecretKey.generate(ProtocolVersion3)
stored = secret_key.to_paserk()  # 'k3.secret.…'
secret_key = AsymmetricSecretKey.from_paserk(stored, ProtocolVersion3)

public_paserk = secret_key.get_public_key().to_paserk()  # 'k3.public.…'
local_paserk = SymmetricKey.generate(ProtocolVersion4).to_paserk()  # 'k4.local.…'
```

Loading always takes the version you expect: a `k3.…` string is rejected when
`ProtocolVersion4` is given, so the string can't choose the algorithm.

The same functions are available as `paseto.paserk.serialize()`,
`deserialize()` and `key_id()`.

## Key IDs

An ID is a one-way hash of the key, so it's safe to share. Use it as a footer's
`kid`, or let a [key ring](guide.md#key-rings-and-key-rotation) do it for you:

```python
secret_key.get_public_key().paserk_id()  # 'k3.pid.…'
```

## Encrypting keys

### With another key

```python
from paseto import paserk

wrapping_key = SymmetricKey.generate(ProtocolVersion4)
local_key = SymmetricKey.generate(ProtocolVersion4)

wrapped = paserk.wrap(local_key, wrapping_key)  # 'k4.local-wrap.pie.…'
local_key = paserk.unwrap(wrapped, wrapping_key)
```

### With a password

v2, v4 and v6 use Argon2id, and v3 and v5 use PBKDF2-SHA384.

```python
protected = paserk.password_wrap(local_key, "correct horse battery staple")
local_key = paserk.password_unwrap(
    protected, "correct horse battery staple", ProtocolVersion4
)
```

A password-wrapped PASERK states its own Argon2id or PBKDF2 cost, so a hostile
one could demand huge amounts of memory or CPU. `password_unwrap()` refuses
costs above 4× the defaults before doing any work. Raise `max_memlimit`,
`max_opslimit` or `max_iterations` if you deliberately use stronger settings.

Never put one in a token footer: anyone who sees it can guess passwords
offline.

### To a public key

Only the matching secret key can open a sealed key. Both keys must be for the
same version:

```python
v3_local_key = SymmetricKey.generate(ProtocolVersion3)

sealed = paserk.seal(v3_local_key, secret_key.get_public_key())  # 'k3.seal.…'
v3_local_key = paserk.unseal(sealed, secret_key)
```

This uses v3 because v4 seals with X25519, a 256-bit curve. See
[which version to use](index.md#signed-tokens-and-256-bit-curves). v5 and v6
need [separate sealing keys](experimental.md#sealing-keys).

## Other key formats

Keys can also be stored as raw unpadded base64url, with `key.encode()` and
`from_encoded_string()`. Asymmetric keys can be loaded from PEM or DER, for
example `AsymmetricSecretKey(pem_bytes, ProtocolVersion4)`. v2 and v4 secret
keys also accept a 32-byte Ed25519 seed.
