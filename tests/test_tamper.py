# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""T3: any changed bit of a sealed message, a changed aad or another key is Rejected; a changed
message or context makes verify return False."""
import pytest

from knishio_kcore import BadArgument, Rejected, aes256gcm, mldsa87, mlkem768, mlkem1024

KEMS = [pytest.param(mlkem1024, 1568, id='mlkem1024'), pytest.param(mlkem768, 1088, id='mlkem768')]


def flip(data: bytes, index: int) -> bytes:
    out = bytearray(data)
    out[index] ^= 0x01
    return bytes(out)


@pytest.mark.parametrize('kem,ct_len', KEMS)
@pytest.mark.parametrize('part', ['kem-ciphertext', 'iv', 'body', 'tag'])
def test_flipped_bit(kem, ct_len, part):
    kp = kem.generate()
    sealed = kem.seal(kp.public_key, b'sixteen byte msg', b'aad')
    index = {'kem-ciphertext': 0, 'iv': ct_len, 'body': ct_len + 12, 'tag': len(sealed) - 1}[part]
    assert kem.open(kp.secret_key, sealed, b'aad') == b'sixteen byte msg'
    with pytest.raises(Rejected) as e:
        kem.open(kp.secret_key, flip(sealed, index), b'aad')
    assert e.value.code == 'Rejected'


@pytest.mark.parametrize('kem,ct_len', KEMS)
def test_changed_aad_truncation_and_wrong_key(kem, ct_len):
    kp = kem.generate()
    sealed = kem.seal(kp.public_key, b'payload', b'aad')
    for args in ((kp.secret_key, sealed, b'aaD'), (kp.secret_key, sealed, b''), (kp.secret_key, sealed[:-1], b'aad'),
                 (kem.generate().secret_key, sealed, b'aad')):
        with pytest.raises(Rejected):
            kem.open(*args)


@pytest.mark.parametrize('kem,ct_len', KEMS)
def test_every_truncation_fails(kem, ct_len):
    kp = kem.generate()
    sealed = kem.seal(kp.public_key, b'abc', b'')
    for n in range(len(sealed)):
        with pytest.raises((Rejected, BadArgument)) as e:
            kem.open(kp.secret_key, sealed[:n])
        assert isinstance(e.value, Rejected if n >= kem.OVERHEAD else BadArgument), n


@pytest.mark.parametrize('part', ['iv', 'body', 'tag'])
def test_aes_flipped_bit(part):
    key = bytes(32)
    sealed = aes256gcm.seal(key, b'body bytes', b'aad')
    index = {'iv': 0, 'body': 12, 'tag': len(sealed) - 1}[part]
    with pytest.raises(Rejected):
        aes256gcm.open(key, flip(sealed, index), b'aad')


def test_aes_changed_aad_and_wrong_key():
    key = bytes(32)
    sealed = aes256gcm.seal(key, b'body bytes', b'aad')
    with pytest.raises(Rejected):
        aes256gcm.open(key, sealed, b'aab')
    with pytest.raises(Rejected):
        aes256gcm.open(bytes(31) + b'\x01', sealed, b'aad')


def test_mldsa87_changed_message_context_signature_key():
    kp = mldsa87.generate()
    sig = mldsa87.sign(kp.secret_key, b'message', b'ctx')
    assert mldsa87.verify(kp.public_key, b'message', sig, b'ctx') is True
    assert mldsa87.verify(kp.public_key, b'messagE', sig, b'ctx') is False
    assert mldsa87.verify(kp.public_key, b'message', sig, b'') is False
    assert mldsa87.verify(kp.public_key, b'message', sig) is False
    assert mldsa87.verify(kp.public_key, b'message', flip(sig, 100), b'ctx') is False
    assert mldsa87.verify(mldsa87.generate().public_key, b'message', sig, b'ctx') is False
