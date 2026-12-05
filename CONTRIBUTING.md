# Contributing

Please feel free to make pull requests to this project!

## Development setup

This project uses [uv](https://docs.astral.sh/uv/):

```sh
uv sync                 # create .venv with all dev dependencies
uv run pytest           # run the tests
uv run pytest --cov     # ...with coverage
uv run ruff check .     # lint
uv run ruff format .    # format
uv run mypy             # type-check
uv run pre-commit install   # optional: run lint/format on each commit
```

No system libraries are needed; libsodium ships inside PyNaCl's wheels.

## Guidelines

1. Make sure tests, lint and type checks pass (CI runs all of them).
2. Add tests covering any new functionality or bug fix. Cryptographic
   changes must keep the official test vectors in `tests/*_raw_vectors.json`
   passing; those files come from
   [paseto-standard/test-vectors](https://github.com/paseto-standard/test-vectors)
   and should only be updated from upstream.
3. Add an entry under "Unreleased" in [CHANGELOG.md](CHANGELOG.md).
4. We aren't doing a formal DCO. If you make a pull request here, you are
   certifying that the code you provided is yours to give, and you are
   licensing it under the MIT license as in the pypaseto project.
5. Be helpful with any questions/concerns/discussion about your
   contribution. Thank you!

Security issues: please follow [SECURITY.md](SECURITY.md) instead of opening
a public issue or pull request.

## Releasing (maintainers)

1. Bump `version` in `pyproject.toml` (`uv version --bump minor`, etc.) and
   move the "Unreleased" changelog entries under the new version.
2. Merge to `main`.
3. Publish a GitHub release with tag `vX.Y.Z`. CI verifies the tag matches
   the package version, attests build provenance for the wheel and sdist,
   and publishes to PyPI via trusted publishing (with PEP 740 attestations).
   Don't attach files to the GitHub release: the repository uses immutable
   releases.
