#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""Put one kcore release package's shared library and licence files in knishio_kcore/_kcore/
(stdlib only).

usage: python scripts/fetch_kcore.py (--target <t> | --host) [--from-dir <dir>]
                                     [--dest knishio_kcore/_kcore] [--pins scripts/kcore-pins.json]

Default: download knishio-crypto-core-<version>-<target>.tar.gz from the KnishIO-Crypto-Core
Release named in the pin file; it must match its sha256 pin (``targets.<target>.sha256``).

--from-dir <dir>: read that tarball from a local directory instead (before the release is
published). The sha256 pin is skipped and a file named UNPINNED is written next to the library;
scripts/check-version.sh and scripts/check_wheel.py fail while it exists, and setup.py labels a
wheel built from it ``+unpinned`` (a local version, which PyPI refuses).

Either way, every extracted file (the library, LICENSE, NOTICE and the third-party licence files)
must match the package's own SHAKE256SUMS line. Afterwards <dest> holds exactly those files plus
TARGET, which setup.py reads. Prints "FETCH_KCORE ok <target> <dest>/<name>" (with " UNPINNED"
for --from-dir), or "FETCH_KCORE FAIL <reason>" and exits non-zero.
"""
import argparse
import hashlib
import json
import platform
import sys
import tarfile
import urllib.request
from pathlib import Path
from typing import NoReturn

ROOT = Path(__file__).resolve().parent.parent


def fail(reason: str, code: int = 1) -> NoReturn:
    print(f'FETCH_KCORE FAIL {reason}')
    sys.exit(code)


def host_target() -> str:
    machine = platform.machine().lower()
    if sys.platform.startswith('linux'):
        arch = {'x86_64': 'x64', 'amd64': 'x64', 'aarch64': 'arm64', 'arm64': 'arm64'}.get(machine)
        if arch is not None:
            libc = 'gnu' if platform.libc_ver()[0] == 'glibc' else 'musl'
            return f'linux-{arch}-{libc}'
    elif sys.platform == 'darwin':
        return 'darwin-universal'
    elif sys.platform == 'win32' and machine == 'amd64':
        return 'windows-x64'
    fail(f'no kcore target for {sys.platform}/{platform.machine()}', 2)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, 'rb') as fh:
        for block in iter(lambda: fh.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def download(url: str, cache: Path) -> None:
    cache.parent.mkdir(parents=True, exist_ok=True)
    partial = cache.with_suffix('.part')
    try:
        with urllib.request.urlopen(url) as resp, open(partial, 'wb') as out:
            while block := resp.read(1 << 20):
                out.write(block)
    except OSError as e:
        partial.unlink(missing_ok=True)
        fail(f'download {url}: {e}')
    partial.replace(cache)


def main():
    ap = argparse.ArgumentParser()
    group = ap.add_mutually_exclusive_group(required=True)
    group.add_argument('--target')
    group.add_argument('--host', action='store_true')
    ap.add_argument('--from-dir', help='local directory holding the release tarball (no sha256 pin)')
    ap.add_argument('--dest', default=str(ROOT / 'knishio_kcore' / '_kcore'))
    ap.add_argument('--pins', default=str(ROOT / 'scripts' / 'kcore-pins.json'))
    opts = ap.parse_args()

    pins = json.loads(Path(opts.pins).read_text('utf-8'))
    target = host_target() if opts.host else opts.target
    layout = pins['layout'].get(target)
    if layout is None:
        fail(f'unknown target {target}', 2)
    version = pins['version']
    package = f'knishio-crypto-core-{version}-{target}'

    if opts.from_dir:
        tarball = Path(opts.from_dir) / f'{package}.tar.gz'
        if not tarball.is_file():
            fail(f'{tarball} not found')
    else:
        pin = pins['targets'].get(target)
        if pin is None:
            fail(f'no sha256 pin for {target} in {Path(opts.pins).name}; until kcore {version} is published '
                 'use --from-dir <dir>')
        tarball = ROOT / 'build' / 'kcore-cache' / f'{package}.tar.gz'
        if not tarball.is_file():
            download(pins['url'].format(version=version, target=target), tarball)
        if sha256_file(tarball) != pin['sha256']:
            fail(f'sha256 {tarball.name}')

    wanted = {layout['member']: layout['name']}
    wanted.update((name, name) for name in pins['licenses'])
    with tarfile.open(tarball, 'r:gz') as tar:
        def member(rel: str) -> bytes:
            try:
                fh = tar.extractfile(f'{package}/{rel}')
            except KeyError:
                fh = None
            if fh is None:
                fail(f'{rel} missing from {tarball.name}')
            return fh.read()

        sums = member('SHAKE256SUMS').decode('utf-8')
        files = {rel: member(rel) for rel in wanted}
    listed = {path: digest for digest, path in (line.split('  ', 1) for line in sums.splitlines() if line)}
    for rel, data in files.items():
        if listed.get(rel) != hashlib.shake_256(data).hexdigest(32):
            fail(f'shake256 {rel}')

    dest = Path(opts.dest)
    dest.mkdir(parents=True, exist_ok=True)
    for old in dest.iterdir():
        if old.is_file():
            old.unlink()
    for rel, data in files.items():
        (dest / wanted[rel]).write_bytes(data)
    (dest / 'TARGET').write_text(target + '\n', 'utf-8')
    if opts.from_dir:
        (dest / 'UNPINNED').write_text(f'{tarball}\n', 'utf-8')
    print(f"FETCH_KCORE ok {target} {dest / layout['name']}{' UNPINNED' if opts.from_dir else ''}")


if __name__ == '__main__':
    main()
