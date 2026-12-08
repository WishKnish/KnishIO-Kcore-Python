# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""T1: known answers from crypto-core-vectors.json, produced by an implementation independent of
kcore (scripts/gen-crypto-core-vectors.mjs in the KnishIOClientSDK monorepo)."""
import pytest
from conftest import VECTORS, cases, h

from knishio_kcore import Rejected, advanced, aes256gcm, mldsa87, mlkem768, mlkem1024, shake256

KEM = {1024: mlkem1024, 768: mlkem768}


def test_every_section_is_present_and_used():
    assert {k: len(v) for k, v in VECTORS.items()} == {
        'shake256': 8, 'mlkemKeypair': 8, 'mlkemOpen': 20, 'aesOpen': 12, 'mldsaKeypair': 4, 'mldsaVerify': 14}


@pytest.mark.parametrize('v', cases('shake256'))
def test_shake256(v):
    assert shake256(h(v['in']), v['outLen']) == h(v['out'])


@pytest.mark.parametrize('v', cases('mlkemKeypair'))
def test_mlkem_keypair_from_seed(v):
    kp = advanced.mlkem_keypair(v['set'], h(v['seed']))
    assert kp.public_key == h(v['publicKey'])
    assert kp.secret_key == h(v['secretKey'])


@pytest.mark.parametrize('v', cases('mlkemOpen', valid=True))
def test_mlkem_open(v):
    assert KEM[v['set']].open(h(v['secretKey']), h(v['sealed']), h(v['aad'])) == h(v['plaintext'])


@pytest.mark.parametrize('v', cases('mlkemOpen', valid=False))
def test_mlkem_open_invalid(v):
    with pytest.raises(Rejected):
        KEM[v['set']].open(h(v['secretKey']), h(v['sealed']), h(v['aad']))


@pytest.mark.parametrize('v', cases('aesOpen', valid=True))
def test_aes_open(v):
    assert aes256gcm.open(h(v['key']), h(v['sealed']), h(v['aad'])) == h(v['plaintext'])


@pytest.mark.parametrize('v', cases('aesOpen', valid=False))
def test_aes_open_invalid(v):
    with pytest.raises(Rejected):
        aes256gcm.open(h(v['key']), h(v['sealed']), h(v['aad']))


@pytest.mark.parametrize('v', cases('mldsaKeypair'))
def test_mldsa87_keypair_from_seed(v):
    kp = advanced.mldsa87_keypair(h(v['seed']))
    assert kp.public_key == h(v['publicKey'])
    assert kp.secret_key == h(v['secretKey'])


@pytest.mark.parametrize('v', cases('mldsaVerify'))
def test_mldsa87_verify(v):
    assert mldsa87.verify(h(v['publicKey']), h(v['message']), h(v['signature']), h(v['context'])) is v['valid']


@pytest.mark.parametrize('v', cases('mldsaKeypair'))
def test_mldsa87_deterministic_signature_verifies(v):
    kp = advanced.mldsa87_keypair(h(v['seed']))
    sig = advanced.mldsa87_sign(kp.secret_key, b'kat', bytes(32), b'ctx')
    assert sig == advanced.mldsa87_sign(kp.secret_key, b'kat', bytes(32), b'ctx')
    assert mldsa87.verify(kp.public_key, b'kat', sig, b'ctx')


@pytest.mark.parametrize('v', cases('mlkemKeypair'))
def test_mlkem_encaps_decaps_agree(v):
    kp = advanced.mlkem_keypair(v['set'], h(v['seed']))
    enc = advanced.mlkem_encaps(v['set'], kp.public_key, bytes(range(32)))
    assert enc == advanced.mlkem_encaps(v['set'], kp.public_key, bytes(range(32)))
    assert advanced.mlkem_decaps(v['set'], enc.cipher_text, kp.secret_key) == enc.shared_secret
