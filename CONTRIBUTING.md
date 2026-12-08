# Contributing to Knish.IO Crypto Core for Python

Thank you for helping. Security problems are not reported through issues or pull requests: follow [SECURITY.md](SECURITY.md).

## Build and test

```bash
python -m venv .venv && .venv/bin/pip install --require-hashes -r requirements-dev.lock
python scripts/fetch_kcore.py --host               # sha256-pinned kcore Release package -> knishio_kcore/_kcore/
PYTHONPATH="$PWD" .venv/bin/pytest                # the source tree against the fetched library (absolute: CLI tests run in a temp dir)
KNISHIO_KCORE_TARGET=<target> python -m build --wheel   # after fetch_kcore.py --target <target>
python scripts/check_wheel.py dist/<wheel> <target>
```

Before a kcore version is published, `fetch_kcore.py --from-dir <dir>` reads its package from a local directory; that writes `knishio_kcore/_kcore/UNPINNED`, wheels built from it get the version suffix `+unpinned`, and `scripts/check-version.sh` and `scripts/check_wheel.py` fail.

CI (`.github/workflows/ci.yml`) runs `bash scripts/check-version.sh`, ruff, builds the sdist and the six platform wheels, checks each one and runs the test suite against each installed wheel on its platform (`KNISHIO_KCORE_EXPECT_INSTALLED=1`).

## Commits and changelog

- Commit subjects follow [Conventional Commits](https://www.conventionalcommits.org/): `type(scope): subject`, for example `fix(mlkem): reject a short ciphertext`.
- Any change a consumer can see (API, behaviour, packaging, platforms, toolchain floors) gets an entry under `## [Unreleased]` in `CHANGELOG.md`.
- Every change must keep the test suite green on every wheel.

## Licensing and the Contributor Licence Agreement

This project is dual-licensed: under GPL-3.0-or-later (see `LICENSE`), or under a commercial licence from WishKnish Corp. (see `NOTICE`).

To keep that possible, every contributor signs the WishKnish Contributor Licence Agreement before we merge a pull request. If you contribute as part of your job, your employer signs too. Open an issue or a draft pull request and we will send you the agreement. You keep the copyright in your contribution; the agreement gives WishKnish a licence to it.
