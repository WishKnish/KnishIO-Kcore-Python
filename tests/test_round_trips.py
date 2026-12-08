# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""T2: round trips, sealed lengths, empty and 1 MiB inputs, bytes-like argument types."""
import pytest

from knishio_kcore import KeyPair, aes256gcm, mldsa87, mlkem768, mlkem1024

KEMS = [pytest.param(mlkem1024, 1568, 3168, 1596, id='mlkem1024'),
        pytest.param(mlkem768, 1184, 2400, 1116, id='mlkem768')]
MIB = bytes(range(256)) * 4096


@pytest.mark.parametrize('kem,pk_len,sk_len,overhead', KEMS)
def test_generate_sizes(kem, pk_len, sk_len, overhead):
    kp = kem.generate()
    assert isinstance(kp, KeyPair)
    assert (len(kp.public_key), len(kp.secret_key)) == (pk_len, sk_len)
    assert (kem.PUBLIC_KEY_BYTES, kem.SECRET_KEY_BYTES, kem.OVERHEAD) == (pk_len, sk_len, overhead)


@pytest.mark.parametrize('kem,pk_len,sk_len,overhead', KEMS)
@pytest.mark.parametrize('plaintext', [b'', b'x', b'hello sealed world', MIB], ids=['empty', '1', '18', '1MiB'])
@pytest.mark.parametrize('aad', [b'', b'kcore-matrix'], ids=['no-aad', 'aad'])
def test_seal_open(kem, pk_len, sk_len, overhead, plaintext, aad):
    kp = kem.generate()
    sealed = kem.seal(kp.public_key, plaintext, aad)
    assert type(sealed) is bytes
    assert len(sealed) == len(plaintext) + overhead
    assert kem.open(kp.secret_key, sealed, aad) == plaintext


@pytest.mark.parametrize('kem,pk_len,sk_len,overhead', KEMS)
def test_seal_default_aad_is_empty(kem, pk_len, sk_len, overhead):
    kp = kem.generate()
    assert kem.open(kp.secret_key, kem.seal(kp.public_key, b'm', b'')) == b'm'
    assert kem.open(kp.secret_key, kem.seal(kp.public_key, b'm'), b'') == b'm'


@pytest.mark.parametrize('kem,pk_len,sk_len,overhead', KEMS)
def test_bytes_like_arguments(kem, pk_len, sk_len, overhead):
    kp = kem.generate()
    sealed = kem.seal(bytearray(kp.public_key), memoryview(b'payload'), bytearray(b'a'))
    assert kem.open(memoryview(kp.secret_key), bytearray(sealed), memoryview(b'a')) == b'payload'


@pytest.mark.parametrize('plaintext', [b'', b'abc', MIB], ids=['empty', '3', '1MiB'])
@pytest.mark.parametrize('aad', [b'', b'header'], ids=['no-aad', 'aad'])
def test_aes256gcm(plaintext, aad):
    key = bytes(range(32))
    sealed = aes256gcm.seal(key, plaintext, aad)
    assert len(sealed) == len(plaintext) + aes256gcm.OVERHEAD == len(plaintext) + 28
    assert aes256gcm.open(key, sealed, aad) == plaintext


@pytest.mark.parametrize('message', [b'', b'm', MIB], ids=['empty', '1', '1MiB'])
@pytest.mark.parametrize('context', [b'', b'ctx', bytes(255)], ids=['no-ctx', 'ctx', 'ctx255'])
def test_mldsa87_sign_verify(message, context):
    kp = mldsa87.generate()
    assert (len(kp.public_key), len(kp.secret_key)) == (2592, 4896)
    sig = mldsa87.sign(kp.secret_key, message, context)
    assert len(sig) == mldsa87.SIGNATURE_BYTES == 4627
    assert mldsa87.verify(kp.public_key, message, sig, context) is True
