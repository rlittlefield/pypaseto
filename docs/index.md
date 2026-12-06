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

| Version | `local` (encrypted) | `public` (signed) | PASERK | Status |
| --- | --- | --- | --- | --- |
| **v4** | XChaCha20 + BLAKE2b-MAC | Ed25519 | yes | **Recommended** |
| v3 | AES-256-CTR + HMAC-SHA384 | ECDSA P-384 | yes | Use if you need NIST-approved algorithms |
| v2 | XChaCha20-Poly1305 | Ed25519 | yes | Deprecated; emits a `DeprecationWarning` |
| v5, v6 | as v3 / v4 | ML-DSA (post-quantum) | no | [Experimental](experimental.md) |

v2 is deprecated by the PASETO specification, and support for it will be
removed in a future major release. v1 isn't supported.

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
