# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""AES-256-GCM with a random 96-bit IV generated inside kcore.

A sealed message is IV || ciphertext || tag, ``len(plaintext) + OVERHEAD`` bytes. Because the IV
is random, NIST SP 800-38D section 8.3 limits one key to 2^32 ``seal`` calls. kcore keeps no
count: the caller must, and must move to a new key before the limit.
"""
from typing import Any

from . import _lib
from ._lib import AEAD_MAX

KEY_BYTES = 32
OVERHEAD = 12 + 16  # IV + tag


def seal(key: Any, plaintext: Any, aad: Any = b'') -> bytes:
    """Encrypts ``plaintext`` (at most 1 GiB) under a 32-byte ``key``; ``aad`` (at most 1 GiB) is
    authenticated, not encrypted. At most 2^32 calls per key (SP 800-38D)."""
    lib = _lib.load()
    _lib.exact(key, 'key', KEY_BYTES)
    n = _lib.at_most(plaintext, 'plaintext', AEAD_MAX)
    a = _lib.at_most(aad, 'aad', AEAD_MAX)
    size = n + OVERHEAD
    sealed = _lib.out(lib, size)
    _lib.check(lib.lib.kcore_aes256gcm_seal(_lib.ptr(lib, key, KEY_BYTES), _lib.ptr(lib, aad, a), a,
                                            _lib.ptr(lib, plaintext, n), n, sealed), 'kcore_aes256gcm_seal')
    return _lib.take(lib, sealed, size)


def open(key: Any, sealed: Any, aad: Any = b'') -> bytes:  # noqa: A001 (contract name)
    """Decrypts IV || ciphertext || tag; :class:`~knishio_kcore.Rejected` when the key, the aad or
    any byte does not match."""
    lib = _lib.load()
    _lib.exact(key, 'key', KEY_BYTES)
    n = _lib.sealed_length(sealed, OVERHEAD)
    a = _lib.at_most(aad, 'aad', AEAD_MAX)
    size = n - OVERHEAD
    pt = _lib.out(lib, size)
    try:
        _lib.check(lib.lib.kcore_aes256gcm_open(_lib.ptr(lib, key, KEY_BYTES), _lib.ptr(lib, aad, a), a,
                                                _lib.ptr(lib, sealed, n), n, pt), 'kcore_aes256gcm_open')
        return _lib.take(lib, pt, size)
    finally:
        _lib.wipe(lib, pt, size)
