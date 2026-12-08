# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""ML-DSA-87 (FIPS 204, pure variant) key pairs, hedged signatures and verification.

kcore's ML-DSA-87 calls use up to about 110 KiB of stack; call them on a thread with at least
256 KiB of stack (see ``threading.stack_size``).
"""
from typing import Any

from . import _lib
from ._lib import KeyPair

PUBLIC_KEY_BYTES = 2592
SECRET_KEY_BYTES = 4896
SIGNATURE_BYTES = 4627
CONTEXT_MAX_BYTES = 255


def _context(context: Any) -> int:
    return _lib.at_most(context, 'context', CONTEXT_MAX_BYTES)


def generate() -> KeyPair:
    """A key pair from kcore's own randomness."""
    lib = _lib.load()
    pk = _lib.out(lib, PUBLIC_KEY_BYTES)
    sk = _lib.out(lib, SECRET_KEY_BYTES)
    try:
        _lib.check(lib.lib.kcore_mldsa87_generate(pk, sk), 'kcore_mldsa87_generate')
        return KeyPair(_lib.take(lib, pk, PUBLIC_KEY_BYTES), _lib.take(lib, sk, SECRET_KEY_BYTES))
    finally:
        _lib.wipe(lib, sk, SECRET_KEY_BYTES)


def sign(secret_key: Any, message: Any, context: Any = b'') -> bytes:
    """A hedged signature (fresh randomness inside kcore) of ``message`` under ``context``
    (at most 255 bytes)."""
    lib = _lib.load()
    _lib.exact(secret_key, 'secret_key', SECRET_KEY_BYTES)
    m = _lib.nbytes(message, 'message')
    c = _context(context)
    sig = _lib.out(lib, SIGNATURE_BYTES)
    _lib.check(lib.lib.kcore_mldsa87_sign_hedged(_lib.ptr(lib, secret_key, SECRET_KEY_BYTES), _lib.ptr(lib, message, m),
                                                 m, _lib.ptr(lib, context, c), c, sig), 'kcore_mldsa87_sign_hedged')
    return _lib.take(lib, sig, SIGNATURE_BYTES)


def verify(public_key: Any, message: Any, signature: Any, context: Any = b'') -> bool:
    """True when ``signature`` is valid for ``message`` and ``context`` under ``public_key``.
    A bad signature, or a key or signature of the wrong length, gives False; only a context over
    255 bytes (or a non-bytes argument) raises :class:`~knishio_kcore.BadArgument`."""
    lib = _lib.load()
    pk = _lib.nbytes(public_key, 'public_key')
    m = _lib.nbytes(message, 'message')
    s = _lib.nbytes(signature, 'signature')
    c = _context(context)
    if pk != PUBLIC_KEY_BYTES or s != SIGNATURE_BYTES:
        return False
    return lib.lib.kcore_mldsa87_verify(_lib.ptr(lib, public_key, pk), _lib.ptr(lib, message, m), m,
                                        _lib.ptr(lib, context, c), c, _lib.ptr(lib, signature, s)) == 0
