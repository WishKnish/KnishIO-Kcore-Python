# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""ML-KEM key generation and sealed messages, shared by the mlkem1024 and mlkem768 modules."""
from typing import Any, NamedTuple

from . import _lib
from ._lib import AEAD_MAX, KeyPair


class Params(NamedTuple):
    set: int
    public_key: int
    secret_key: int
    cipher_text: int
    overhead: int  # KEM ciphertext + IV + tag


MLKEM1024 = Params(1024, 1568, 3168, 1568, 1568 + 12 + 16)
MLKEM768 = Params(768, 1184, 2400, 1088, 1088 + 12 + 16)


def generate(p: Params) -> KeyPair:
    lib = _lib.load()
    name = f'kcore_mlkem{p.set}_generate'
    pk = _lib.out(lib, p.public_key)
    sk = _lib.out(lib, p.secret_key)
    try:
        _lib.check(getattr(lib.lib, name)(pk, sk), name)
        return KeyPair(_lib.take(lib, pk, p.public_key), _lib.take(lib, sk, p.secret_key))
    finally:
        _lib.wipe(lib, sk, p.secret_key)


def seal(p: Params, public_key: Any, plaintext: Any, aad: Any) -> bytes:
    lib = _lib.load()
    _lib.exact(public_key, 'public_key', p.public_key)
    n = _lib.at_most(plaintext, 'plaintext', AEAD_MAX)
    a = _lib.at_most(aad, 'aad', AEAD_MAX)
    name = f'kcore_mlkem{p.set}_seal'
    size = n + p.overhead
    sealed = _lib.out(lib, size)
    _lib.check(getattr(lib.lib, name)(_lib.ptr(lib, public_key, p.public_key), _lib.ptr(lib, aad, a), a,
                                      _lib.ptr(lib, plaintext, n), n, sealed), name)
    return _lib.take(lib, sealed, size)


def open_sealed(p: Params, secret_key: Any, sealed: Any, aad: Any) -> bytes:
    lib = _lib.load()
    _lib.exact(secret_key, 'secret_key', p.secret_key)
    n = _lib.sealed_length(sealed, p.overhead)
    a = _lib.at_most(aad, 'aad', AEAD_MAX)
    name = f'kcore_mlkem{p.set}_open'
    size = n - p.overhead
    pt = _lib.out(lib, size)
    try:
        _lib.check(getattr(lib.lib, name)(_lib.ptr(lib, secret_key, p.secret_key), _lib.ptr(lib, aad, a), a,
                                          _lib.ptr(lib, sealed, n), n, pt), name)
        return _lib.take(lib, pt, size)
    finally:
        _lib.wipe(lib, pt, size)
