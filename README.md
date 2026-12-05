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

Build tokens with `paseto.Builder` and read them with `paseto.Parser`. These
follow the API of [paragonie/paseto](https://github.com/paragonie/paseto),
the reference implementation, and are secure by default:

- A Builder or Parser handles exactly one protocol version (taken from the
  key) and one purpose: `local` (encrypted) or `public` (signed). Tokens of
  any other version or purpose are rejected.
- Tokens expire after **one hour** unless you set `exp`, and a Parser
  rejects tokens **without** an `exp` claim. Both can be turned off
  explicitly with `non_expiring=True`.
- Registered claims (`iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti`) are
  type-checked when building, and validated with rules when parsing.

### Local (symmetric, encrypted) tokens

```python
from datetime import timedelta

from paseto import Builder, Parser
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v4 import ProtocolVersion4
from paseto.rules import ForAudience, IssuedBy

key = SymmetricKey.generate(protocol=ProtocolVersion4)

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
parsed.expiration  # datetime.datetime(2026, 12, 5, 16, 45, tzinfo=datetime.timezone.utc)
parsed.claims  # all claims, as a dict
```

Builders are immutable: each `with_*` method returns a new Builder, so you
can configure one once and reuse it. A `timedelta` is resolved when
`encode()` runs, not when it's set.

### Public (asymmetric, signed) tokens

Signed tokens are readable by anyone, but only the holder of the secret key
can create them; anyone with the public key can verify them:

```python
from paseto import Builder, Parser
from paseto.keys.asymmetric_key import AsymmetricSecretKey
from paseto.protocols.v4 import ProtocolVersion4

secret_key = AsymmetricSecretKey.generate(protocol=ProtocolVersion4)
public_key = secret_key.get_public_key()

token = Builder.public(secret_key).with_subject("user-123").encode()
parsed = Parser.public(public_key).parse(token)
```

### Validation rules

`Parser` always applies `NotExpired` (unless `non_expiring=True`). Add more
from `paseto.rules`:

| Rule | Checks |
| --- | --- |
| `NotExpired()` | `exp` is present and not in the past |
| `ValidAt()` | `iat` and `nbf` aren't in the future, and `exp` isn't in the past. **All three must be present.** |
| `IssuedBy(iss)` | `iss` equals the given string |
| `ForAudience(aud)` | `aud` equals the given string |
| `Subject(sub)` | `sub` equals the given string |
| `IdentifiedBy(jti)` | `jti` equals the given string |
| `FooterJSON()` | the footer is a JSON object within size limits |

As in the reference implementation, a rule fails when the claim it checks
is missing. The time rules accept `leeway=timedelta(seconds=30)` to tolerate
clock skew between servers (default: none).

A failed rule raises `paseto.RuleViolation`; expired tokens raise its
subclass `paseto.PasetoTokenExpired`. Custom rules are any object with a
`check(token)` method that raises `RuleViolation`:

```python
from paseto import RuleViolation


class AdminOnly:
    def check(self, token):
        if "admin" not in (token.get("roles") or []):
            raise RuleViolation("admins only")


parser = Parser.local(key, rules=[AdminOnly()])
```

All errors derive from `paseto.PasetoException`.

### Footers, key IDs and key rings

The footer is authenticated but **not encrypted**. It's typically used for a
key ID (`kid`), so the verifier can pick the right key, for example during
key rotation:

```python
from paseto import Builder, KeyRing, Parser

ring = KeyRing.local(ProtocolVersion4)
ring.add(old_key)
kid = ring.add(new_key)  # e.g. 'k4.lid.…', the key's PASERK ID

token = Builder.local(ring).with_footer({"kid": kid}).encode()
parsed = Parser.local(ring).parse(token)  # selects the key by the footer's kid
```

Without an explicit `kid`, `add()` uses the key's [PASERK](#serializing-keys-paserk)
ID: the `lid` for local keys, and the `pid` of the public key in a public
ring (so a signer's ring holding secret keys and a verifier's ring holding
public keys agree). You can also choose your own: `ring.add(key, "2026-01")`.

A key ring holds keys for one version and purpose only, and rejects any
other key. Parsing fails if the footer's `kid` is missing or unknown; there
is no fallback key. The footer is size-checked before it's decoded.

For signed tokens, `KeyRing.public(...)` can hold secret keys (to sign, and
to verify with their public halves) or only public keys (to verify).

A footer whose `kid` or `wpk` holds a [PASERK](https://github.com/paseto-standard/paserk)
that would reveal a key (`local`, `public`, `secret`, `local-pw` or
`secret-pw`) is rejected.

### Implicit assertions (v3 and newer)

Implicit assertions are authenticated like the footer but not stored in the
token, so the parser must supply the same value. Use them to bind a token to
a context, such as a tenant:

```python
token = Builder.local(key).with_implicit_assertions({"tenant": "acme"}).encode()
Parser.local(key, implicit_assertions={"tenant": "acme"}).parse(token)
```

Dicts are JSON-encoded byte-for-byte as PHP's `json_encode()` does, so
tokens interoperate with paragonie/paseto.

### Serializing keys (PASERK)

[PASERK](https://github.com/paseto-standard/paserk) is the standard string
format for PASETO keys, shared with other PASETO libraries (v2, v3 and v4):

```python
from paseto.keys.asymmetric_key import AsymmetricSecretKey
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v4 import ProtocolVersion4

secret_key = AsymmetricSecretKey.generate(protocol=ProtocolVersion4)
stored = secret_key.to_paserk()  # 'k4.secret.…': store it like the key itself
secret_key = AsymmetricSecretKey.from_paserk(stored, ProtocolVersion4)

public_paserk = secret_key.get_public_key().to_paserk()  # 'k4.public.…'
local_paserk = SymmetricKey.generate(ProtocolVersion4).to_paserk()  # 'k4.local.…'

secret_key.get_public_key().paserk_id()  # 'k4.pid.…': safe to share, e.g. as a kid
```

Loading always takes the version you expect: a `k3.…` string is rejected
when `ProtocolVersion4` is given, so the string can't choose the algorithm.
The same functions are available as `paseto.paserk.serialize()`,
`deserialize()` and `key_id()`.

`local`, `public` and `secret` PASERKs **contain the key**. Never put them
in a token footer (the Builder rejects that); use the ID instead.

#### Encrypting keys

PASERK can also store a key encrypted, in three ways:

```python
from paseto import paserk

wrapping_key = SymmetricKey.generate(ProtocolVersion4)
local_key = SymmetricKey.generate(ProtocolVersion4)

# with another symmetric key: 'k4.local-wrap.pie.…' / 'k4.secret-wrap.pie.…'
wrapped = paserk.wrap(local_key, wrapping_key)
local_key = paserk.unwrap(wrapped, wrapping_key)

# with a password (Argon2id for v2/v4, PBKDF2-SHA384 for v3): 'k4.local-pw.…'
protected = paserk.password_wrap(local_key, "correct horse battery staple")
local_key = paserk.password_unwrap(
    protected, "correct horse battery staple", ProtocolVersion4
)

# to a public key, so only its secret key can open it: 'k4.seal.…'
sealed = paserk.seal(local_key, secret_key.get_public_key())
local_key = paserk.unseal(sealed, secret_key)
```

- Opening always uses the version of the key you pass (or `protocol`), so
  the string can't choose the algorithm.
- A password-wrapped PASERK states its own Argon2id or PBKDF2 cost.
  `password_unwrap()` refuses costs above 4× the defaults before doing any
  work; raise `max_memlimit`, `max_opslimit` or `max_iterations` if you
  deliberately use stronger settings.
- `local-wrap`, `secret-wrap` and `seal` PASERKs are safe in a footer (for
  example as `wpk`). Password-wrapped ones aren't, since anyone who sees one
  can guess passwords offline, and the Builder rejects them.

Keys can also be stored as raw unpadded base64url (`key.encode()` and
`AsymmetricSecretKey.from_encoded_string(...)`), and asymmetric keys
constructed from PEM/DER (`AsymmetricSecretKey(pem_bytes, ProtocolVersion4)`);
v4 secret keys also accept a 32-byte Ed25519 seed.

### The legacy `create` / `parse` API

`paseto.create()` and `paseto.parse()` from pypaseto 2.x still work
unchanged, and their tokens are compatible with `Builder` and `Parser`. They
are less strict: `create()` adds no `exp` unless you pass `exp_seconds`, and
`parse()` accepts tokens without one. Prefer `Builder` and `Parser` for new
code.

```python
import paseto

token = paseto.create(
    key=key, claims={"sub": "alice"}, exp_seconds=300, footer={"kid": "k1"}
)
parsed = paseto.parse(key=key, token=token, required_claims=["sub"])
parsed["message"]  # {'exp': '...', 'sub': 'alice'}
parsed["footer"]  # {'kid': 'k1'}
```

To migrate, replace `create()` with a `Builder` and `parse()` with a
`Parser`:

- Tokens made without `exp_seconds` have no `exp`, which a default `Parser`
  rejects. Issue new tokens with a `Builder` (which sets `exp`), or parse
  old ones with `non_expiring=True`.
- `required_claims` has no direct equivalent: each registered-claim rule
  already fails when its claim is missing, and a custom rule can require
  any other claim.
- `parse()` returns a dict with the footer JSON-decoded; `Parser.parse()`
  returns a `Token` whose `footer` is the raw bytes (use `footer_json()`).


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
token = paseto.Builder.public(secret_key).with_subject("alice").encode()
parsed = paseto.Parser.public(secret_key.get_public_key()).parse(token)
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
