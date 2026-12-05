# Changelog

All notable changes to this project are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- **Experimental** support for PASETO v5 and v6 (post-quantum ML-DSA
  `public` tokens) under `paseto.experimental`. Importing it emits a
  `PasetoExperimentalWarning`; it is exempt from semantic versioning and may
  change in any release. `public` tokens need `pip install "paseto[experimental]"`
  (`cryptography>=48`).
- `paseto.PasetoExperimentalWarning`.

### Fixed
- v3: an invalid public key (not a point on P-384) raises `PasetoException`
  instead of a raw `ValueError`. Public keys are now imported as SEC1 points
  by pycryptodome rather than through a hand-built DER prefix.
- v3: keys on other curves (e.g. a P-256 or Ed25519 PEM) are rejected when
  the key is constructed, with a clear `PasetoException`. Previously they
  were accepted and failed later in `sign`/`verify` with misleading errors
  (or a raw `ValueError`).
- v3: public keys given as an uncompressed (97-byte) SEC1 point are accepted
  and normalized to the compressed form.

## [3.0.0]

### Security
- Reject non-canonical base64 in tokens (padding, or non-zero trailing bits).
  Previously one valid token could be rewritten into other distinct token
  strings that still authenticated and parsed to the same claims. This
  matters if you deduplicate, cache or revoke tokens by their string value.
  **This is a breaking change** (see below), so it is not backported to 2.x.

### Breaking
- Tokens are decoded strictly, as the PASETO spec requires: base64 padding
  (`=`), non-canonical trailing bits, and characters outside the base64url
  alphabet are rejected with `PasetoException`. Tokens from non-compliant
  libraries that pad their base64 will no longer parse.
- Python 3.10 or newer is required (3.8 and 3.9 are end-of-life).
- PASETO v2 emits a `DeprecationWarning`; it will be removed in a future
  major version. Use v4.
- `pysodium` is replaced by `PyNaCl` and `pendulum` is no longer a
  dependency.
- Protocol operations now reject keys of the wrong purpose (for example a
  local key passed to `sign`) with `InvalidPurposeException`, and a key for
  the wrong version raises `InvalidVersionException` for every operation.
- `exp` claims written by `create(exp_seconds=...)` are now always in UTC
  (`+00:00`) instead of the local timezone offset.

### Fixed
- `parse()` on v2 tokens raised `NameError`.
- `AsymmetricSecretKey` built from a 32-byte Ed25519 seed stored the public
  key instead of the secret key.
- v3 48-byte secret keys were decoded as little-endian; the spec is
  big-endian.
- `encode()` / `from_encoded_string()` on all key classes now work.
- `create()` no longer mutates the claims dict passed to it.
- Empty payloads no longer fail with "Encryption failed".
- Truncated tokens raise `PasetoException`.
- Key `repr()` no longer includes key material.

### Added
- Python 3.13 and 3.14 support; macOS is tested again.
- No system libsodium needed: it is bundled in PyNaCl's wheels.
- v2/v4 keys can be loaded from PEM/DER; v3 public keys from PEM/DER.
- Type hints and a `py.typed` marker; `paseto.__version__`.
- Test vectors synced with paseto-standard/test-vectors, including
  signing from the vector secret keys.

## [2.0.0] - 2024-06-04
- Dropping support for python 3.7
- Adding support for python 3.11 and 3.12
- Dependency updates for pendulum, pysodium, pycryptodomex

[Unreleased]: https://github.com/rlittlefield/pypaseto/compare/v3.0.0...HEAD
[3.0.0]: https://github.com/rlittlefield/pypaseto/compare/v2.0.0...v3.0.0
[2.0.0]: https://github.com/rlittlefield/pypaseto/releases/tag/v2.0.0
