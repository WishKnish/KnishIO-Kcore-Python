# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""Seeded and deterministic calls, for known-answer tests, interoperability and the Knish.IO
ledger SDKs.

Warning: these functions take the randomness (seed, coins, rnd) from the caller. A seed, coins or
rnd that is reused, guessable or not secret breaks the security of the key or the message. Use
:mod:`knishio_kcore.mlkem1024`, :mod:`~knishio_kcore.mlkem768` and :mod:`~knishio_kcore.mldsa87`
unless you need exactly this.
"""
from collections.abc import Sequence
from typing import Any, NamedTuple

from . import _lib, _mlkem
from ._lib import KeyPair
from .errors import BadArgument
from .mldsa87 import CONTEXT_MAX_BYTES, PUBLIC_KEY_BYTES, SECRET_KEY_BYTES, SIGNATURE_BYTES

MLKEM_SEED_BYTES = 64
MLKEM_COINS_BYTES = 32
MLKEM_SHARED_SECRET_BYTES = 32
MLDSA_SEED_BYTES = 32
MLDSA_RND_BYTES = 32

_SETS = {1024: _mlkem.MLKEM1024, 768: _mlkem.MLKEM768}


class Encapsulation(NamedTuple):
    cipher_text: bytes
    shared_secret: bytes


def _params(set: Any) -> _mlkem.Params:  # noqa: A002 (contract name)
    if isinstance(set, int) and not isinstance(set, bool) and set in _SETS:
        return _SETS[set]
    raise BadArgument(f'set must be 1024 or 768, got {set!r}')


def mlkem_keypair(set: int, seed: Any) -> KeyPair:  # noqa: A002
    """ML-KEM key pair from a 64-byte seed (d || z, FIPS 203 ML-KEM.KeyGen_internal)."""
    lib = _lib.load()
    p = _params(set)
    _lib.exact(seed, 'seed', MLKEM_SEED_BYTES)
    name = f'kcore_mlkem{p.set}_keypair'
    pk = _lib.out(lib, p.public_key)
    sk = _lib.out(lib, p.secret_key)
    try:
        _lib.check(getattr(lib.lib, name)(_lib.ptr(lib, seed, MLKEM_SEED_BYTES), pk, sk), name)
        return KeyPair(_lib.take(lib, pk, p.public_key), _lib.take(lib, sk, p.secret_key))
    finally:
        _lib.wipe(lib, sk, p.secret_key)


def mlkem_encaps(set: int, public_key: Any, coins: Any) -> Encapsulation:  # noqa: A002
    """ML-KEM encapsulation with caller-supplied 32-byte coins."""
    lib = _lib.load()
    p = _params(set)
    _lib.exact(public_key, 'public_key', p.public_key)
    _lib.exact(coins, 'coins', MLKEM_COINS_BYTES)
    name = f'kcore_mlkem{p.set}_encaps'
    ct = _lib.out(lib, p.cipher_text)
    ss = _lib.out(lib, MLKEM_SHARED_SECRET_BYTES)
    try:
        _lib.check(getattr(lib.lib, name)(_lib.ptr(lib, public_key, p.public_key),
                                          _lib.ptr(lib, coins, MLKEM_COINS_BYTES), ct, ss), name)
        return Encapsulation(_lib.take(lib, ct, p.cipher_text), _lib.take(lib, ss, MLKEM_SHARED_SECRET_BYTES))
    finally:
        _lib.wipe(lib, ss, MLKEM_SHARED_SECRET_BYTES)


def mlkem_decaps(set: int, cipher_text: Any, secret_key: Any) -> bytes:  # noqa: A002
    """The 32-byte shared secret of an ML-KEM ciphertext."""
    lib = _lib.load()
    p = _params(set)
    _lib.exact(cipher_text, 'cipher_text', p.cipher_text)
    _lib.exact(secret_key, 'secret_key', p.secret_key)
    name = f'kcore_mlkem{p.set}_decaps'
    ss = _lib.out(lib, MLKEM_SHARED_SECRET_BYTES)
    try:
        _lib.check(getattr(lib.lib, name)(_lib.ptr(lib, cipher_text, p.cipher_text),
                                          _lib.ptr(lib, secret_key, p.secret_key), ss), name)
        return _lib.take(lib, ss, MLKEM_SHARED_SECRET_BYTES)
    finally:
        _lib.wipe(lib, ss, MLKEM_SHARED_SECRET_BYTES)


def mldsa87_keypair(seed: Any) -> KeyPair:
    """ML-DSA-87 key pair from a 32-byte seed (xi)."""
    lib = _lib.load()
    _lib.exact(seed, 'seed', MLDSA_SEED_BYTES)
    pk = _lib.out(lib, PUBLIC_KEY_BYTES)
    sk = _lib.out(lib, SECRET_KEY_BYTES)
    try:
        _lib.check(lib.lib.kcore_mldsa87_keypair(_lib.ptr(lib, seed, MLDSA_SEED_BYTES), pk, sk),
                   'kcore_mldsa87_keypair')
        return KeyPair(_lib.take(lib, pk, PUBLIC_KEY_BYTES), _lib.take(lib, sk, SECRET_KEY_BYTES))
    finally:
        _lib.wipe(lib, sk, SECRET_KEY_BYTES)


def mldsa87_sign(secret_key: Any, message: Any, rnd: Any, context: Any = b'') -> bytes:
    """ML-DSA-87 signature with caller-supplied ``rnd``: 32 fresh random bytes (hedged) or 32 zero
    bytes (the FIPS 204 deterministic variant)."""
    lib = _lib.load()
    _lib.exact(secret_key, 'secret_key', SECRET_KEY_BYTES)
    m = _lib.nbytes(message, 'message')
    _lib.exact(rnd, 'rnd', MLDSA_RND_BYTES)
    c = _lib.at_most(context, 'context', CONTEXT_MAX_BYTES)
    sig = _lib.out(lib, SIGNATURE_BYTES)
    _lib.check(lib.lib.kcore_mldsa87_sign(_lib.ptr(lib, secret_key, SECRET_KEY_BYTES), _lib.ptr(lib, message, m), m,
                                          _lib.ptr(lib, context, c), c, _lib.ptr(lib, rnd, MLDSA_RND_BYTES), sig),
               'kcore_mldsa87_sign')
    return _lib.take(lib, sig, SIGNATURE_BYTES)


def chains_hex(chunks: str, counts: Sequence[int]) -> str:
    """Advances ``len(counts)`` (1..64) WOTS+ chains of 128 hex characters each: chunk i becomes
    hex(SHAKE256(chunk, 64 bytes)) applied ``counts[i]`` (0..64) times."""
    lib = _lib.load()
    if isinstance(counts, (str, bytes, bytearray)) or not isinstance(counts, Sequence):
        raise BadArgument('counts must be a sequence of ints')
    values = list(counts)
    if not all(isinstance(c, int) and not isinstance(c, bool) and -2**31 <= c < 2**31 for c in values):
        raise BadArgument('counts must be 32-bit ints')
    if not 1 <= len(values) <= 64:
        raise BadArgument('counts must hold 1..64 chains')
    text = _lib.ascii_text(chunks, 'chunks', 128 * len(values))
    buf = lib.ffi.new('char[]', text)
    _lib.check(lib.lib.kcore_chains_hex(buf, lib.ffi.new('int[]', values), len(values), 4), 'kcore_chains_hex')
    return lib.ffi.buffer(buf, len(text))[:].decode('ascii')


def _address(function: str, key: str, length: int) -> str:
    lib = _lib.load()
    text = _lib.ascii_text(key, 'key', length)
    address = lib.ffi.new('char[64]')
    _lib.check(getattr(lib.lib, function)(text, address), function)
    return lib.ffi.buffer(address, 64)[:].decode('ascii')


def wots_address(key: str) -> str:
    """WOTS+ address (64 hex characters) of a 2048-hex-character key."""
    return _address('kcore_wots_address', key, 2048)


def wots_address_v2(key: str) -> str:
    """WOTS+ address (64 hex characters) of an 8192-hex-character (64-chain) key."""
    return _address('kcore_wots_address_v2', key, 8192)
