# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""FIPS build verification: run with KNISHIO_KCORE_TEST_FIPS=1 and
KNISHIO_KCORE_LIB=/path/to/libkcore-fips.so.1."""
import os

import pytest

import knishio_kcore
from knishio_kcore import aes256gcm, mldsa87, mlkem768, mlkem1024


@pytest.mark.skipif(os.environ.get('KNISHIO_KCORE_TEST_FIPS') != '1',
                    reason='set KNISHIO_KCORE_TEST_FIPS=1 with KNISHIO_KCORE_LIB=libkcore-fips.so.1')
def test_fips_provider_mode_and_approved_indicators():
    assert knishio_kcore.abi_version() == 1
    assert knishio_kcore.fips_mode() == 1
    assert 'OpenSSL FIPS Provider' in knishio_kcore.module_info()

    key = knishio_kcore.random(32)
    assert knishio_kcore.last_indicator() == 1
    knishio_kcore.shake256(b'fips-check', 32)
    assert knishio_kcore.last_indicator() == 1

    aes_box = aes256gcm.seal(key, b'secret-at-rest', aad=b'aad')
    assert knishio_kcore.last_indicator() == 1
    assert aes256gcm.open(key, aes_box, aad=b'aad') == b'secret-at-rest'
    assert knishio_kcore.last_indicator() == 1

    for mod in (mlkem1024, mlkem768):
        kp = mod.generate()
        assert knishio_kcore.last_indicator() == 1
        box = mod.seal(kp.public_key, b'pq-payload', aad=b'ctx')
        assert knishio_kcore.last_indicator() == 1
        assert mod.open(kp.secret_key, box, aad=b'ctx') == b'pq-payload'
        assert knishio_kcore.last_indicator() == 1

    dsa = mldsa87.generate()
    assert knishio_kcore.last_indicator() == 1
    sig = mldsa87.sign(dsa.secret_key, b'record', context=b'doc-v1')
    assert knishio_kcore.last_indicator() == 1
    assert mldsa87.verify(dsa.public_key, b'record', sig, context=b'doc-v1') is True
    assert knishio_kcore.last_indicator() == 1
