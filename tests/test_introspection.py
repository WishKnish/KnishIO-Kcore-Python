# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""T6: versions and introspection, and the loader's Unavailable cases (each in a fresh
interpreter, since a load result lasts for the process)."""
import os
from pathlib import Path

import _cffi_backend
import pytest
from conftest import run_python

import knishio_kcore
from knishio_kcore import mlkem1024


def test_versions():
    assert knishio_kcore.KCORE_VERSION == '0.5.0'
    assert knishio_kcore.__version__ == '0.5.0'
    assert knishio_kcore.abi_version() == 1


@pytest.mark.skipif(os.environ.get('KNISHIO_KCORE_TEST_FIPS') == '1',
                    reason='covered by test_fips.py in FIPS mode')
def test_default_build_indicators():
    assert knishio_kcore.fips_mode() == 0
    mlkem1024.generate()
    assert knishio_kcore.last_indicator() == -1
    assert 'mlkem-native' in knishio_kcore.module_info()


def test_library_path():
    path = Path(knishio_kcore.library_path())
    assert path.is_file()
    if 'KNISHIO_KCORE_LIB' not in os.environ:
        assert path.parent == Path(knishio_kcore.__file__).resolve().parent / '_kcore'


@pytest.mark.skipif(os.environ.get('KNISHIO_KCORE_EXPECT_INSTALLED') != '1',
                    reason='set KNISHIO_KCORE_EXPECT_INSTALLED=1 when testing an installed wheel')
def test_installed_wheel_is_what_runs():
    assert 'site-packages' in knishio_kcore.__file__, knishio_kcore.__file__
    assert 'site-packages' in knishio_kcore.library_path()


PROBE = '''
import knishio_kcore as k
for call in (lambda: k.mlkem1024.generate(), lambda: k.random(32), k.fips_mode, k.library_path):
    try:
        call()
    except k.Unavailable as e:
        assert e.code == 'Unavailable' and isinstance(e, k.KcoreError)
        print('Unavailable:', e)
    else:
        print('LOADED')
'''


@pytest.mark.parametrize('lib', ['missing', 'not-a-library', 'without-kcore-functions'])
def test_unavailable(tmp_path, lib):
    path = {
        'missing': tmp_path / 'no-such-libkcore',
        'not-a-library': tmp_path / 'junk.so',
        'without-kcore-functions': Path(_cffi_backend.__file__),
    }[lib]
    if lib == 'not-a-library':
        path.write_bytes(b'not a shared library')
    r = run_python(['-c', PROBE], tmp_path, {'KNISHIO_KCORE_LIB': str(path)})
    assert r.returncode == 0, r.stderr
    lines = r.stdout.splitlines()
    assert len(lines) == 4 and all(line.startswith('Unavailable: ') for line in lines), r.stdout
    if lib == 'without-kcore-functions':
        assert 'lacks 28 of the 28 kcore 0.5 functions' in lines[0]
