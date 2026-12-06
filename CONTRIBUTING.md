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
uv run --group docs sphinx-build -W docs docs/_build  # build the docs
uvx pre-commit install     # optional: run lint/format on each commit
```

No system libraries are needed; libsodium ships inside PyNaCl's wheels.

## Guidelines

1. Make sure tests, lint and type checks pass (CI runs all of them).
2. Add tests covering any new functionality or bug fix. Cryptographic
   changes must keep the official test vectors in `tests/*_raw_vectors.json`
   passing; those files come from
   [paseto-standard/test-vectors](https://github.com/paseto-standard/test-vectors)
   and should only be updated from upstream.
3. pypaseto follows [paragonie/paseto](https://github.com/paragonie/paseto),
   the reference implementation. If you change how tokens, claims, footers
   or implicit assertions are encoded, run the interop check against it
   (needs Docker; not run in CI):

   ```sh
   uv run python scripts/php_interop/run.py
   ```

4. Update the pages in `docs/` if you change how something is used. Their
   Python examples run as tests. Read the Docs publishes `main` to
   <https://pypaseto.readthedocs.io/>.
5. Add an entry under "Unreleased" in [CHANGELOG.md](CHANGELOG.md).
6. We aren't doing a formal DCO. If you make a pull request here, you are
   certifying that the code you provided is yours to give, and you are
   licensing it under the MIT license as in the pypaseto project.
7. Be helpful with any questions/concerns/discussion about your
   contribution. Thank you!

Security issues: please follow [SECURITY.md](SECURITY.md) instead of opening
a public issue or pull request.

## Releasing (maintainers)

See [RELEASING.md](RELEASING.md).
