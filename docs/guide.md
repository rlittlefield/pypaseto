# Guide

The examples on this page use these keys:

```python
from paseto import Builder, KeyRing, Parser
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v4 import ProtocolVersion4

key = SymmetricKey.generate(ProtocolVersion4)
old_key = SymmetricKey.generate(ProtocolVersion4)
new_key = SymmetricKey.generate(ProtocolVersion4)
```

## Reusing Builders

Builders are immutable: each `with_*` method returns a new Builder, so you can
configure one once and reuse it. A `timedelta` is resolved when `encode()`
runs, not when it's set.

```python
base = Builder.local(key).with_issuer("auth.example.com")

alice = base.with_subject("alice").encode()
bob = base.with_subject("bob").encode()
```

## Validation rules

`Parser` always applies `NotExpired`, unless you pass `non_expiring=True`. Add
more rules from `paseto.rules`:

| Rule | Checks |
| --- | --- |
| `NotExpired()` | `exp` is present and not in the past |
| `ValidAt()` | `iat` and `nbf` aren't in the future, and `exp` isn't in the past. **All three must be present.** |
| `IssuedBy(iss)` | `iss` equals the given string |
| `ForAudience(aud)` | `aud` equals the given string |
| `Subject(sub)` | `sub` equals the given string |
| `IdentifiedBy(jti)` | `jti` equals the given string |
| `FooterJSON()` | the footer is a JSON object within size limits |

As in the reference implementation, a rule fails when the claim it checks is
missing.

### Clock skew

The time rules accept a `leeway` to tolerate clock differences between
servers. The default is none. The built-in `NotExpired` has no leeway and
always runs, so turn it off and add your own:

```python
from datetime import timedelta

from paseto.rules import NotExpired

parser = Parser.local(
    key,
    rules=[NotExpired(leeway=timedelta(seconds=30))],
    non_expiring=True,  # replaces the built-in NotExpired
)
```

:::{warning}
`non_expiring=True` without a `NotExpired` or `ValidAt` rule accepts expired
tokens.
:::

### Custom rules

A rule is any object with a `check(token)` method that raises `RuleViolation`:

```python
from paseto import RuleViolation


class AdminOnly:
    def check(self, token):
        if "admin" not in (token.get("roles") or []):
            raise RuleViolation("admins only")


parser = Parser.local(key, rules=[AdminOnly()])
```

## Handling errors

`Parser.parse()` raises a `PasetoException` if anything is wrong with a token.
Catch a subclass first if you need to tell failures apart:

```python
from paseto import PasetoException, PasetoTokenExpired


def authenticate(token):
    try:
        return Parser.local(key).parse(token).subject
    except PasetoTokenExpired:
        return None  # authentic, but expired: ask the user to log in again
    except PasetoException:
        return None  # forged, malformed, or rejected by a rule
```

See [exceptions](api.md#exceptions) for the full list.

## Footers

The footer is authenticated but **not encrypted**, so don't put secrets in it.
It's typically used for a key ID (`kid`):

```python
token = Builder.local(key).with_footer({"kid": key.paserk_id()}).encode()

parsed = Parser.local(key).parse(token)
parsed.footer  # the raw bytes
parsed.footer_json()  # {'kid': 'k4.lid.…'}
```

A footer whose `kid` or `wpk` holds a [PASERK](paserk.md) that would reveal a
key, or let someone guess its password (`local`, `public`, `secret`,
`local-pw` or `secret-pw`), is rejected.

## Key rings and key rotation

A `KeyRing` holds several keys, and the verifier picks the right one by the
footer's `kid`. This lets you start using a new key while tokens made with the
old one still work:

```python
ring = KeyRing.local(ProtocolVersion4)
ring.add(old_key)
kid = ring.add(new_key)  # 'k4.lid.…', the key's PASERK ID

token = Builder.local(ring).with_footer({"kid": kid}).encode()
parsed = Parser.local(ring).parse(token)
```

Without an explicit `kid`, `add()` uses the key's [PASERK ID](paserk.md): the
`lid` for local keys, and the `pid` of the public key in a public ring. A
signer's ring holding secret keys and a verifier's ring holding public keys
therefore agree. You can also choose your own: `ring.add(key, "2026-01")`.

A key ring holds keys for one version and purpose only, and rejects any other
key. Parsing fails if the footer's `kid` is missing or unknown: there's no
fallback key. The footer is size-checked before it's decoded.

For signed tokens, `KeyRing.public(...)` can hold secret keys (to sign, and to
verify with their public halves) or only public keys (to verify).

## Implicit assertions

Implicit assertions (v3 and newer) are authenticated like the footer but not
stored in the token, so the parser must supply the same value. Use them to
bind a token to a context, such as a tenant:

```python
token = Builder.local(key).with_implicit_assertions({"tenant": "acme"}).encode()
Parser.local(key, implicit_assertions={"tenant": "acme"}).parse(token)
```

Dicts are JSON-encoded byte-for-byte as PHP's `json_encode()` does, so tokens
interoperate with paragonie/paseto.
