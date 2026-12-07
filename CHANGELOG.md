# Changelog

All notable changes to this project are documented here. The format is based
on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [3.3.0] - 2026-12-07

### Changed
- The documentation now recommends v3 for `public` tokens and sealed keys, and
  v4 for `local` tokens. v4's Ed25519 and X25519 use a 256-bit curve, and the
  NSA's December 2026 advisory raised doubts about those. No attack has been
  published, and v4 isn't deprecated. See
  [which version to use](https://pypaseto.readthedocs.io/en/latest/#signed-tokens-and-256-bit-curves).
  The v2 deprecation warning gives the same advice.
- Experimental v5 and v6 tokens whose JSON claims or footer have duplicate keys
  are rejected, as the PASETO specification requires. v2, v3 and v4 still
  accept them, using the last value, and will reject them in 4.0.
- The documentation no longer calls the v5 and v6 specifications drafts: they
  were released in PASETO 1.1 and PASERK 1.1. pypaseto's support for them is
  still experimental.

### Added
- PASERK for the experimental v5 and v6 keys (`k5` and `k6`), tested against
  all official vectors. Key rings now give these keys a default `kid`.
- `paseto.experimental.sealing`, with the separate `SealingSecretKey` and
  `SealingPublicKey` that v5 and v6 need for `paserk.seal()` and
  `paserk.unseal()`: ML-KEM-1024 for v5, and X-Wing for v6.
- The experimental v5 and v6 protocols are tested against the official PASETO
  test vectors, published on 2026-12-05. All of them pass without changes to
  the library.

## [3.2.0] - 2026-12-06

### Security
- `SymmetricKey` rejects keys shorter than 32 bytes with `PasetoException`.
  v3 and v4 accepted keys of any length, even empty, so a misconfigured key
  (such as an unset environment variable) silently produced tokens that
  anyone could forge. If this error appears after upgrading, replace the key
  and treat tokens made with it as untrusted.

### Deprecated
- `SymmetricKey` with more than 32 bytes emits a `DeprecationWarning`, and
  will be rejected in 4.0. The PASETO specification requires exactly 32
  bytes. Such keys still work for v3 and v4; to fix the warning, generate a
  new key with `SymmetricKey.generate()`.

### Added
- Documentation at <https://pypaseto.readthedocs.io/>, with guides and an API
  reference. The README is now a short overview, and its links also work on
  PyPI.
- Docstrings for the rest of the public API.

## [3.1.0] - 2026-12-05

### Added
- PASERK key serialization (`paseto.paserk`) for v2, v3 and v4: `local`,
  `public` and `secret` keys, and their `lid` / `pid` / `sid` IDs. Also
  available as `key.to_paserk()`, `key.paserk_id()` and
  `SymmetricKey.from_paserk(...)` (and the asymmetric key classes).
  Loading requires the expected version, and rejects malformed strings,
  wrong lengths, invalid keys and Ed25519 secret keys whose public half
  doesn't match the seed. Tested against all official PASERK vectors for
  these types.
- Encrypted PASERKs: `paseto.paserk.wrap()` / `unwrap()` (`local-wrap.pie`,
  `secret-wrap.pie`), `password_wrap()` / `password_unwrap()` (`local-pw`,
  `secret-pw`) and `seal()` / `unseal()` (`seal`) for v2, v3 and v4. Built
  only from PyNaCl, pycryptodome and the standard library. Password
  unwrapping refuses Argon2id/PBKDF2 costs above 4x the defaults unless
  raised explicitly. Tested against all official vectors for these types,
  and pypaseto's output is opened by paragonie/paserk-php.
- `KeyRing.add()` now returns the `kid` and defaults it to the key's PASERK
  ID (the `pid` of the public key in a public ring).
- `paseto.Builder` and `paseto.Parser`, modeled on the reference
  implementation (paragonie/paseto) and now the recommended API. Each is
  fixed to one version (from the key) and one purpose; tokens of any other
  kind are rejected before any cryptography runs. Secure defaults: tokens
  expire after one hour unless `exp` is set, and the Parser rejects tokens
  without `exp` unless created with `non_expiring=True`.
- Validation rules in `paseto.rules`: `NotExpired`, `ValidAt`, `IssuedBy`,
  `ForAudience`, `Subject`, `IdentifiedBy` and `FooterJSON`, plus custom
  rules. Time rules take an optional `leeway` for clock skew.
- `paseto.Token`, returned by `Parser.parse()`, with typed accessors for the
  registered claims.
- `paseto.KeyRing`: several keys for one version and purpose, selected by
  the `kid` in a token's JSON footer. Keys of the wrong version or purpose
  are rejected, and an unknown or missing `kid` fails.
- `paseto.RuleViolation` (now the base of `PasetoTokenExpired`, which is
  still a `PasetoValidationError`) and `paseto.KeyNotFoundException`.
- Implicit assertions given as a dict are JSON-encoded exactly as PHP's
  `json_encode()` does, so they interoperate with paragonie/paseto.
- `scripts/php_interop/run.py`, a Docker-based cross-check against
  paragonie/paseto.

The existing `create()` / `parse()` functions are unchanged.

### Fixed
- Experimental v5/v6 reported that they don't support implicit assertions,
  although they do.
- v3 `public` tokens: signatures are now always in low-S form. About half
  of the signatures pypaseto made had a high S value, which
  paragonie/paseto (the reference implementation) rejects as malleable, so
  those tokens couldn't be verified there. Both forms are valid ECDSA, and
  pypaseto still verifies high-S signatures, so existing tokens keep
  working.

## [3.0.1] - 2026-12-05

The first 3.x release on PyPI. **3.0.0 was tagged on GitHub but never
published to PyPI**: its release workflow failed before publishing. 3.0.1
contains everything in the
[3.0.0 notes](https://github.com/rlittlefield/pypaseto/blob/main/CHANGELOG.md#300---2026-12-05-not-published-to-pypi);
if you're upgrading from 2.x, read them, including the breaking changes.

### Fixed
- Release workflow: the tag/version check compared against color-coded
  `uv` output, which failed the 3.0.0 release. (No library code changed.)

## [3.0.0] - 2026-12-05 (not published to PyPI)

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
- v3: an invalid public key (not a point on P-384) raises `PasetoException`
  instead of a raw `ValueError`. Public keys are now imported as SEC1 points
  by pycryptodome rather than through a hand-built DER prefix.
- v3: keys on other curves (e.g. a P-256 or Ed25519 PEM) are rejected when
  the key is constructed, with a clear `PasetoException`. Previously they
  were accepted and failed later in `sign`/`verify` with misleading errors
  (or a raw `ValueError`).
- v3: public keys given as an uncompressed (97-byte) SEC1 point are accepted
  and normalized to the compressed form.

### Added
- Python 3.13 and 3.14 support; macOS is tested again.
- No system libsodium needed: it is bundled in PyNaCl's wheels.
- v2/v4 keys can be loaded from PEM/DER; v3 public keys from PEM/DER.
- Type hints and a `py.typed` marker; `paseto.__version__`.
- Test vectors synced with paseto-standard/test-vectors, including
  signing from the vector secret keys.
- **Experimental** support for PASETO v5 and v6 (post-quantum ML-DSA
  `public` tokens) under `paseto.experimental`. Importing it emits a
  `PasetoExperimentalWarning`; it is exempt from semantic versioning and may
  change in any release. `public` tokens need `pip install "paseto[experimental]"`
  (`cryptography>=48`).
- `paseto.PasetoExperimentalWarning`.

## [2.0.0] - 2024-06-04
- Dropping support for python 3.7
- Adding support for python 3.11 and 3.12
- Dependency updates for pendulum, pysodium, pycryptodomex

[Unreleased]: https://github.com/rlittlefield/pypaseto/compare/v3.3.0...HEAD
[3.3.0]: https://github.com/rlittlefield/pypaseto/compare/v3.2.0...v3.3.0
[3.2.0]: https://github.com/rlittlefield/pypaseto/compare/v3.1.0...v3.2.0
[3.1.0]: https://github.com/rlittlefield/pypaseto/compare/v3.0.1...v3.1.0
[3.0.1]: https://github.com/rlittlefield/pypaseto/compare/v3.0.0...v3.0.1
[3.0.0]: https://github.com/rlittlefield/pypaseto/compare/c2c231d...v3.0.0
[2.0.0]: https://pypi.org/project/paseto/2.0.0/
