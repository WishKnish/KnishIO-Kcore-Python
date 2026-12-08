# Changelog

All notable changes to this project are documented in this file. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project follows
[Semantic Versioning](https://semver.org/). The package version equals the version of the
Knish.IO Crypto Core (kcore) it bundles.

## [Unreleased]

## [0.5.0] — 2026-12-08

### Added

- First release: a cffi (ABI mode) binding of kcore 0.5.0 with platform wheels for
  `manylinux_2_17_x86_64`, `manylinux_2_17_aarch64`, `musllinux_1_2_x86_64`,
  `musllinux_1_2_aarch64`, `macosx_11_0_universal2` and `win_amd64`.
- `random`, `shake256`, `mlkem1024` and `mlkem768` (`generate`, `seal`, `open`), `mldsa87`
  (`generate`, hedged `sign`, `verify`), `aes256gcm` (`seal`, `open`), the seeded and
  deterministic calls under `advanced`, and `fips_mode`, `last_indicator`, `module_info`,
  `abi_version`, `library_path`, `KCORE_VERSION`.
- Errors `KcoreError` with `code`: `BadArgument` (also a `ValueError`), `Rejected`, `Unavailable`.
- `KNISHIO_KCORE_LIB` loads another kcore 0.5 shared library instead of the bundled one.
