# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""T5: calls that draw randomness inside kcore give a different output each time."""
import pytest

from knishio_kcore import aes256gcm, mldsa87, mlkem768, mlkem1024, random


@pytest.mark.parametrize('kem', [mlkem1024, mlkem768], ids=['mlkem1024', 'mlkem768'])
def test_two_seals_differ(kem):
    kp = kem.generate()
    a, b = kem.seal(kp.public_key, b'same'), kem.seal(kp.public_key, b'same')
    assert a != b
    assert a[:kem.OVERHEAD - 28] != b[:kem.OVERHEAD - 28]  # KEM ciphertexts differ
    assert kem.generate() != kp


def test_two_aes_seals_differ():
    key = bytes(32)
    a, b = aes256gcm.seal(key, b'same'), aes256gcm.seal(key, b'same')
    assert a[:12] != b[:12]  # IVs differ


def test_two_hedged_signatures_differ():
    kp = mldsa87.generate()
    assert mldsa87.sign(kp.secret_key, b'same') != mldsa87.sign(kp.secret_key, b'same')
    assert mldsa87.generate() != kp


def test_two_random_outputs_differ():
    assert random(32) != random(32)
