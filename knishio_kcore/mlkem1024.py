# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""ML-KEM-1024 (FIPS 203) key pairs and sealed messages: the default parameter set.

A sealed message is KEM ciphertext || IV || AES-256-GCM ciphertext || tag, ``len(plaintext) +
OVERHEAD`` bytes; ``aad`` is authenticated, not encrypted, and must be the same to open.
"""
from typing import Any

from . import _mlkem
from ._lib import KeyPair

_P = _mlkem.MLKEM1024
PUBLIC_KEY_BYTES = _P.public_key
SECRET_KEY_BYTES = _P.secret_key
OVERHEAD = _P.overhead  # 1596


def generate() -> KeyPair:
    """A key pair from kcore's own randomness."""
    return _mlkem.generate(_P)


def seal(public_key: Any, plaintext: Any, aad: Any = b'') -> bytes:
    """Seals ``plaintext`` (at most 1 GiB) to ``public_key``."""
    return _mlkem.seal(_P, public_key, plaintext, aad)


def open(secret_key: Any, sealed: Any, aad: Any = b'') -> bytes:  # noqa: A001 (contract name)
    """Opens a sealed message; :class:`~knishio_kcore.Rejected` when the key, the aad or any byte
    does not match, :class:`~knishio_kcore.BadArgument` when ``sealed`` is shorter than OVERHEAD."""
    return _mlkem.open_sealed(_P, secret_key, sealed, aad)
