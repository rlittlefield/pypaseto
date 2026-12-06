PASETO Tokens for Python
========================
[![PyPI](https://img.shields.io/pypi/v/paseto.svg)](https://pypi.org/project/paseto/)
[![Python versions](https://img.shields.io/pypi/pyversions/paseto.svg)](https://pypi.org/project/paseto/)
[![PyPI - License](https://img.shields.io/pypi/l/paseto.svg)](https://pypi.org/project/paseto/)
[![CI](https://github.com/rlittlefield/pypaseto/actions/workflows/main.yml/badge.svg)](https://github.com/rlittlefield/pypaseto/actions/workflows/main.yml)
[![Coverage](https://codecov.io/gh/rlittlefield/pypaseto/graph/badge.svg)](https://codecov.io/gh/rlittlefield/pypaseto)
[![Docs](https://readthedocs.org/projects/pypaseto/badge/?version=latest)](https://pypaseto.readthedocs.io/)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/rlittlefield/pypaseto/badge)](https://scorecard.dev/viewer/?uri=github.com/rlittlefield/pypaseto)

An unofficial Python implementation of
[PASETO](https://paseto.io/) (Platform-Agnostic Security Tokens) and
[PASERK](https://github.com/paseto-standard/paserk) keys.

**[Read the documentation](https://pypaseto.readthedocs.io/)**

| Version | `local` (encrypted) | `public` (signed) | PASERK keys | |
| :-: | :-: | :-: | :-: | --- |
| **v4** | ✅ | ✅ | ✅ | **Recommended for `local`** |
| **v3** | ✅ | ✅ | ✅ | **Recommended for `public`**, or if you need NIST-approved algorithms |
| v2 | ✅ | ✅ | ✅ | Deprecated |
| v5, v6 | 🧪 | 🧪 | ❌ | Post-quantum, [experimental](https://pypaseto.readthedocs.io/en/latest/experimental.html) |

Why not v4 for signed tokens? See
[which version to use](https://pypaseto.readthedocs.io/en/latest/#which-version-should-i-use).

Installation
------------

    pip install paseto

Usage
-----

Encrypted tokens, created and read with the same secret key:

```python
from paseto import Builder, Parser
from paseto.keys.symmetric_key import SymmetricKey
from paseto.protocols.v4 import ProtocolVersion4

key = SymmetricKey.generate(ProtocolVersion4)

token = Builder.local(key).with_subject("user-123").encode()  # expires in 1 hour
parsed = Parser.local(key).parse(token)  # raises if invalid or expired
parsed.subject  # 'user-123'
```

Signed tokens, which anyone with the public key can verify:

```python
from paseto.keys.asymmetric_key import AsymmetricSecretKey
from paseto.protocols.v3 import ProtocolVersion3

secret_key = AsymmetricSecretKey.generate(ProtocolVersion3)

token = Builder.public(secret_key).with_subject("user-123").encode()
parsed = Parser.public(secret_key.get_public_key()).parse(token)
```

Documentation
-------------

- [Quickstart](https://pypaseto.readthedocs.io/en/latest/quickstart.html)
- [Guide](https://pypaseto.readthedocs.io/en/latest/guide.html): validation rules, footers, key rotation
- [PASERK keys](https://pypaseto.readthedocs.io/en/latest/paserk.html): storing, identifying and encrypting keys
- [Migrating from 2.x](https://pypaseto.readthedocs.io/en/latest/migrating.html)
- [API reference](https://pypaseto.readthedocs.io/en/latest/api.html)
- [Changelog](https://github.com/rlittlefield/pypaseto/blob/main/CHANGELOG.md)

To contribute, see
[CONTRIBUTING.md](https://github.com/rlittlefield/pypaseto/blob/main/CONTRIBUTING.md).
Report security issues privately, as described in
[SECURITY.md](https://github.com/rlittlefield/pypaseto/blob/main/SECURITY.md).
