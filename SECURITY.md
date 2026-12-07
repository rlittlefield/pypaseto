# Security Policy

## Supported versions

| Version | Supported |
| ------- | --------- |
| 3.x     | Yes       |
| < 3.0   | No        |

## Reporting a vulnerability

Please **do not** open a public issue for security problems.

Report vulnerabilities privately through GitHub:
[Report a vulnerability](https://github.com/rlittlefield/pypaseto/security/advisories/new).

Please include the affected version, a description of the issue, and steps
or a proof of concept to reproduce it. You can expect an initial response
within a week. Fixes are released as soon as practical and disclosed through
a GitHub security advisory, crediting the reporter unless you prefer
otherwise.

## Verifying releases

Releases are built and published to PyPI by GitHub Actions using trusted
publishing; no maintainer uploads packages by hand. Each release's wheel and
sdist carry signed build provenance:

- On PyPI, as PEP 740 attestations (shown on each file's page).
- On GitHub, as artifact attestations. Verify a downloaded file with the
  GitHub CLI:

      gh attestation verify paseto-3.3.0-py3-none-any.whl --repo rlittlefield/pypaseto
