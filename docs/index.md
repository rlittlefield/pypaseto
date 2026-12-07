# pypaseto

pypaseto is a Python implementation of [PASETO](https://paseto.io/)
(Platform-Agnostic Security Tokens), a safer alternative to JWT, and of
[PASERK](https://github.com/paseto-standard/paserk), its key format.

```sh
pip install paseto
```

Python 3.10 or newer is required. All cryptographic dependencies ship as
wheels, so no system libraries are needed.

New here? Start with the [quickstart](quickstart.md).

## Which version should I use?

- **`local` (encrypted) tokens: v4.**
- **`public` (signed) tokens: v3**, for now. See
  [below](#signed-tokens-and-256-bit-curves).
- **If you need NIST-approved algorithms:** v3 for both.

If the same people create and verify your tokens, prefer `local`.

| Version | `local` (encrypted) | `public` (signed) | PASERK | Status |
| --- | --- | --- | --- | --- |
| **v4** | XChaCha20 + BLAKE2b-MAC | Ed25519 | yes | **Recommended for `local`** |
| **v3** | AES-256-CTR + HMAC-SHA384 | ECDSA P-384 | yes | **Recommended for `public`** |
| v2 | XChaCha20-Poly1305 | Ed25519 | yes | Deprecated; emits a `DeprecationWarning` |
| v5, v6 | as v3 / v4 | ML-DSA (post-quantum) | all but `seal` | [Experimental](experimental.md) |

v2 is deprecated by the PASETO specification, and support for it will be
removed in a future major release. v1 isn't supported.

### Signed tokens and 256-bit curves

In December 2026 the NSA advised an immediate move to post-quantum
cryptography. It allows the P-384 curve in the meantime, but tells
organizations to look for uses of EdDSA and of curves other than P-384 and
P-521. No attack has been published, but cryptographer Filippo Valsorda
[reads this](https://words.filippo.io/nsa-advisory/) as a sign that 256-bit
curves, including Ed25519 and X25519, are broken or much weaker than was
thought.

Until more is known, pypaseto recommends avoiding them where that's easy:

| Uses a 256-bit curve | Use instead |
| --- | --- |
| `v4.public` and `v2.public` tokens (Ed25519) | `v3.public` tokens |
| `k4.seal` and `k2.seal` keys (X25519) | [wrap the key](paserk.md#with-another-key) with a symmetric key, or use v3 keys and `k3.seal` |

- `v4.local` tokens don't use elliptic curves, so this doesn't affect them.
- Existing v4 keys and tokens keep working, and v4 isn't deprecated.
- Someone who saved a sealed key could open it later if X25519 is broken. If a
  sealed key may have been exposed, replace the key inside it.
- P-384 is a stopgap, not post-quantum. The long-term replacement for
  signatures is ML-DSA, which PASETO v5 and v6 use. They're still [experimental](experimental.md).

```{toctree}
:hidden:

quickstart
guide
paserk
migrating
experimental
```

```{toctree}
:hidden:
:caption: Reference

api
changelog
```

```{toctree}
:hidden:
:caption: Project

GitHub <https://github.com/rlittlefield/pypaseto>
PyPI <https://pypi.org/project/paseto/>
```
