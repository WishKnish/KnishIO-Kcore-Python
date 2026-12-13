#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""Check a built knishio-kcore wheel for one target (stdlib only).

usage: python scripts/check_wheel.py <wheel> <target> [--allow-unpinned]

The filename alone does not make a wheel platform-specific, so this reads its WHEEL metadata and
file list: the platform tag and Root-Is-Purelib: false; exactly the package's Python files plus
knishio_kcore/_kcore/ holding the target's library and LICENSE, NOTICE and the third-party licence
files (each byte-identical to the fetched copy in knishio_kcore/_kcore/); LICENSE and NOTICE in the
dist-info; no .data/ entries. A wheel built from a --from-dir fetch (version ``+unpinned``) fails
unless --allow-unpinned is given (local test builds only). Prints the file list, then
"CHECK_WHEEL ok <wheel>" or "CHECK_WHEEL FAIL <reasons>" (exit 1).
"""
import argparse
import json
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('wheel')
    ap.add_argument('target')
    ap.add_argument('--allow-unpinned', action='store_true')
    opts = ap.parse_args()

    pins = json.loads((ROOT / 'scripts' / 'kcore-pins.json').read_text('utf-8'))
    layout = pins['layout'][opts.target]
    wheel = Path(opts.wheel)
    zf = zipfile.ZipFile(wheel)
    names = sorted(zf.namelist())
    for info in sorted(zf.infolist(), key=lambda i: i.filename):
        print(f'  {info.file_size:>10}  {info.filename}')

    errors = []
    plat = layout['wheel_tag']
    version = pins['version']
    if '+unpinned' in wheel.name and not opts.allow_unpinned:
        errors.append('unpinned kcore (fetched with --from-dir)')
    wheel_version = version + ('+unpinned' if '+unpinned' in wheel.name else '')
    if wheel.name != f'knishio_kcore-{wheel_version}-py3-none-{plat}.whl':
        errors.append(f'filename {wheel.name}')
    dist_info = f'knishio_kcore-{wheel_version}.dist-info'
    meta = zf.read(f'{dist_info}/WHEEL').decode().splitlines()
    if 'Root-Is-Purelib: false' not in meta:
        errors.append('Root-Is-Purelib')
    if sorted(line[len('Tag: '):] for line in meta if line.startswith('Tag: ')) != sorted(
            f'py3-none-{t}' for t in plat.split('.')):
        errors.append('Tag lines')

    sources = sorted(f'knishio_kcore/{p.name}' for p in (ROOT / 'knishio_kcore').iterdir()
                     if p.suffix == '.py' or p.name == 'py.typed')
    bundled = sorted(f'knishio_kcore/_kcore/{n}' for n in [layout['name'], *pins['licenses']])
    package = sorted(n for n in names if not n.startswith(dist_info + '/'))
    if package != sorted(sources + bundled):
        errors.append(f'package files {sorted(set(package) ^ set(sources + bundled))}')
    for name in bundled:
        local = ROOT / 'knishio_kcore' / '_kcore' / Path(name).name
        if name in names and (not local.is_file() or zf.read(name) != local.read_bytes()):
            errors.append(f'{name} differs from the fetched copy')
    for name in ('LICENSE', 'NOTICE'):
        if f'{dist_info}/licenses/{name}' not in names:
            errors.append(f'dist-info/licenses/{name} missing')
    if any('.data/' in n for n in names):
        errors.append('.data/ entries')

    if errors:
        print(f"CHECK_WHEEL FAIL {wheel.name}: {', '.join(errors)}")
        sys.exit(1)
    print(f'CHECK_WHEEL ok {wheel.name}')


if __name__ == '__main__':
    main()
