# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""T4: wrong types, lengths and ranges raise BadArgument (a ValueError) before kcore is called;
verify treats a wrong-length key or signature as a bad signature."""
import pytest

from knishio_kcore import (BadArgument, KcoreError, advanced, aes256gcm, mldsa87, mlkem768, mlkem1024, random,
                           shake256)

KEMS = [pytest.param(mlkem1024, id='mlkem1024'), pytest.param(mlkem768, id='mlkem768')]


def bad(fn, *args):
    with pytest.raises(BadArgument) as e:
        fn(*args)
    assert e.value.code == 'BadArgument'
    assert isinstance(e.value, ValueError) and isinstance(e.value, KcoreError)
    return e.value


@pytest.mark.parametrize('kem', KEMS)
def test_mlkem_key_lengths(kem):
    kp = kem.generate()
    bad(kem.seal, kp.public_key[:-1], b'm')
    bad(kem.seal, kp.public_key + b'\x00', b'm')
    bad(kem.seal, kp.secret_key, b'm')
    sealed = kem.seal(kp.public_key, b'm')
    bad(kem.open, kp.secret_key[:-1], sealed)
    bad(kem.open, kp.public_key, sealed)


@pytest.mark.parametrize('kem', KEMS)
def test_mlkem_sealed_shorter_than_overhead(kem):
    kp = kem.generate()
    bad(kem.open, kp.secret_key, bytes(kem.OVERHEAD - 1))
    bad(kem.open, kp.secret_key, b'')


def test_aes_lengths():
    bad(aes256gcm.seal, bytes(31), b'm')
    bad(aes256gcm.seal, bytes(33), b'm')
    bad(aes256gcm.open, bytes(32), bytes(27))
    bad(aes256gcm.open, bytes(16), bytes(40))


def test_context_of_256_bytes():
    kp = mldsa87.generate()
    sig = mldsa87.sign(kp.secret_key, b'm')
    bad(mldsa87.sign, kp.secret_key, b'm', bytes(256))
    bad(mldsa87.verify, kp.public_key, b'm', sig, bytes(256))
    bad(advanced.mldsa87_sign, kp.secret_key, b'm', bytes(32), bytes(256))


def test_mldsa87_lengths():
    kp = mldsa87.generate()
    bad(mldsa87.sign, kp.secret_key[:-1], b'm')
    bad(mldsa87.sign, kp.public_key, b'm')
    bad(advanced.mldsa87_keypair, bytes(31))
    bad(advanced.mldsa87_sign, kp.secret_key, b'm', bytes(31))


def test_verify_wrong_lengths_are_false_not_errors():
    kp = mldsa87.generate()
    sig = mldsa87.sign(kp.secret_key, b'm')
    assert mldsa87.verify(kp.public_key[:-1], b'm', sig) is False
    assert mldsa87.verify(kp.public_key, b'm', sig[:-1]) is False
    assert mldsa87.verify(kp.public_key, b'm', sig + b'\x00') is False
    assert mldsa87.verify(b'', b'm', b'') is False


def test_random_range():
    bad(random, 0)
    bad(random, 1048577)
    bad(random, -1)
    bad(random, True)
    bad(random, 32.0)
    assert len(random(1)) == 1
    assert len(random(1048576)) == 1048576


def test_shake256_range():
    bad(shake256, b'x', 0)
    bad(shake256, b'x', 1048577)
    assert len(shake256(b'x', 1048576)) == 1048576


@pytest.mark.parametrize('value', ['text', 42, None, [1, 2], memoryview(bytes(64))[::2]],
                         ids=['str', 'int', 'None', 'list', 'strided'])
def test_non_bytes_arguments(value):
    kp = mlkem1024.generate()
    bad(mlkem1024.seal, kp.public_key, value)
    bad(mlkem1024.seal, kp.public_key, b'm', value)
    bad(shake256, value, 32)
    bad(mldsa87.verify, value, b'm', b's')


def test_advanced_arguments():
    bad(advanced.mlkem_keypair, 512, bytes(64))
    bad(advanced.mlkem_keypair, '1024', bytes(64))
    bad(advanced.mlkem_keypair, 1024.0, bytes(64))
    bad(advanced.mlkem_keypair, 1024, bytes(63))
    kp = advanced.mlkem_keypair(768, bytes(64))
    bad(advanced.mlkem_encaps, 1024, kp.public_key, bytes(32))
    bad(advanced.mlkem_encaps, 768, kp.public_key, bytes(31))
    enc = advanced.mlkem_encaps(768, kp.public_key, bytes(32))
    bad(advanced.mlkem_decaps, 768, enc.cipher_text[:-1], kp.secret_key)
    bad(advanced.mlkem_decaps, 768, enc.cipher_text, kp.secret_key[:-1])
    bad(advanced.wots_address, 'ab' * 1023)
    bad(advanced.wots_address, b'ab' * 1024)
    bad(advanced.wots_address_v2, 'ab' * 2048)
    bad(advanced.chains_hex, 'a' * 128, [])
    bad(advanced.chains_hex, 'a' * 128, [1, 2])
    bad(advanced.chains_hex, 'a' * 128, [True])
    bad(advanced.chains_hex, 'a' * 128, '1')
