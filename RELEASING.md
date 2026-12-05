# Releasing pypaseto

Releases are published to PyPI by GitHub Actions when a GitHub release is
published. Nobody uploads to PyPI by hand. This document is for
maintainers.

## How it works

Publishing a GitHub release triggers `.github/workflows/main.yml`:

1. **lint, audit, test, build** run as on every push. `build` also checks
   that the release tag matches `version` in `pyproject.toml`, and
   smoke-tests the wheel in a clean virtualenv.
2. **Publish to PyPI** runs in the `release` environment. It waits for a
   maintainer's approval, then a 15-minute timer, and then:
   - creates signed build provenance for the wheel and sdist
     (`actions/attest`), and
   - publishes to PyPI with trusted publishing. This also uploads PEP 740
     attestations.

Nothing is attached to the GitHub release itself.

## One-time setup (already done)

If these are ever reset, publishing breaks. Check them first if a release
fails.

| Where | Setting |
| --- | --- |
| PyPI → paseto → Publishing | Trusted publisher: repository `rlittlefield/pypaseto`, workflow `main.yml`, environment `release`. **Renaming `main.yml` breaks publishing.** |
| GitHub → Settings → Environments → `release` | Required reviewer: `rlittlefield`. Wait timer: 15 minutes. |
| Same environment → Deployment branches and tags | Branch `main` **and tag `v*`**. A release runs on its tag, so without the tag rule the publish job is rejected. |
| GitHub → Settings → General → Releases | Immutable releases enabled. Published releases and their tags can't be changed (this is what OpenSSF Scorecard checks for signed releases). |

## Releasing a new version

### 1. Prepare a release PR

On a new branch:

1. Bump the version. Follow semantic versioning; anything that makes
   previously accepted input fail is a breaking change (major bump).

   ```sh
   uv version --bump patch   # or minor / major
   ```

2. In `CHANGELOG.md`, rename `## [Unreleased]` to `## [X.Y.Z] - YYYY-MM-DD`,
   add a fresh empty `## [Unreleased]` above it, and update the links at
   the bottom:

   ```text
   [Unreleased]: https://github.com/rlittlefield/pypaseto/compare/vX.Y.Z...HEAD
   [X.Y.Z]: https://github.com/rlittlefield/pypaseto/compare/vPREVIOUS...vX.Y.Z
   ```

3. Check the notes come out right:

   ```sh
   uv run python scripts/release_notes.py X.Y.Z
   ```

4. Open the PR, wait for CI, and merge it.

### 2. Check `main` before releasing

```sh
git fetch
git rev-parse origin/main          # the commit to release
gh run list --branch main --workflow main.yml --limit 1
```

The latest run on that commit must have passed. Releasing an untested
commit is the main way to end up with a broken, permanent release.

### 3. Publish the GitHub release

Because releases are immutable, check the version and commit before
running this. Your local checkout doesn't matter: `--target` tells GitHub
which commit to tag.

```sh
uv run python scripts/release_notes.py X.Y.Z > /tmp/release-notes.md
gh release create vX.Y.Z --target <full commit SHA from step 2> \
  --title "vX.Y.Z" --notes-file /tmp/release-notes.md
```

Use the full commit SHA rather than `main`, so the tag lands on exactly
the commit you checked even if something merges in the meantime.

### 4. Approve the deployment

Open the run (`gh run list --workflow main.yml --event release --limit 1`,
or the Actions tab). When the CI jobs finish, **Publish to PyPI** waits
for approval: **Review deployments → release → Approve and deploy**. It
starts after the 15-minute wait timer.

### 5. Verify

- https://pypi.org/project/paseto/ shows the new version, and each file's
  page lists its attestations.
- `pip install paseto==X.Y.Z` works in a fresh virtualenv.
- Build provenance verifies:

  ```sh
  pip download paseto==X.Y.Z --no-deps -d /tmp/paseto-dist
  gh attestation verify /tmp/paseto-dist/paseto-X.Y.Z-py3-none-any.whl \
    --repo rlittlefield/pypaseto
  ```

## When something goes wrong

| Problem | Fix |
| --- | --- |
| Publish job rejected: tag "vX.Y.Z" is not allowed to deploy | Add the `v*` tag rule to the `release` environment (see one-time setup), then **Re-run failed jobs** on the same run. |
| `build` fails: release tag doesn't match package version | The release is immutable and the tag can't be moved or reused. Fix the version on `main` and release the next version number. Delete the broken GitHub release, but note it in the next release's notes. |
| A step fails because of a bug in the workflow itself | **Re-run failed jobs** won't help: a re-run uses the workflow file from the tagged commit, and the tag can't be moved. Fix the workflow on `main` and release the next version. This happened with v3.0.0: the version check compared against color-coded `uv` output. |
| Tests, audit, attestation or publish fails | Nothing reached PyPI. If the cause was transient or a setting, **Re-run failed jobs**. If the code needs changing, fix it on `main` and release the next version: a PyPI version number can never be reused. |
| A bad version reached PyPI | You can't replace or re-upload it. **Yank** it on PyPI (Manage → Releases → Options → Yank), so installers skip it unless it's pinned exactly, then release a fixed version. |

## Things not to do

- Don't attach files to a GitHub release. Immutable releases block it,
  and the workflow doesn't need it.
- Don't publish from a local machine with `uv publish` or `twine`. It
  bypasses CI, the review step and the attestations.
- Don't rename `.github/workflows/main.yml` or the `release` environment
  without updating PyPI's trusted publisher first.
