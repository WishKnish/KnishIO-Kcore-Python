# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""Knish.IO Crypto Core for Python: a thin cffi binding of kcore, the Knish.IO crypto library.

It implements FIPS 203 (ML-KEM-1024 and ML-KEM-768), FIPS 204 (ML-DSA-87), SHAKE-256 and
AES-256-GCM through the kcore shared library bundled in the platform wheel. The binding only
marshals arguments: all cryptography and all randomness come from kcore.

    from knishio_kcore import mlkem1024, mldsa87
    keys = mlkem1024.generate()
    sealed = mlkem1024.seal(keys.public_key, b'hello')
    assert mlkem1024.open(keys.secret_key, sealed) == b'hello'
"""
from typing import Any

from . import _lib, advanced, aes256gcm, mldsa87, mlkem768, mlkem1024
from ._lib import KeyPair
from .errors import BadArgument, KcoreError, Rejected, Unavailable

__version__ = '0.5.0'
# The kcore version this package bundles (always equal to __version__).
KCORE_VERSION = '0.5.0'

__all__ = [
    'KCORE_VERSION', 'BadArgument', 'KcoreError', 'KeyPair', 'Rejected', 'Unavailable', '__version__',
    'abi_version', 'advanced', 'aes256gcm', 'fips_mode', 'last_indicator', 'library_path', 'mldsa87',
    'mlkem1024', 'mlkem768', 'module_info', 'random', 'shake256',
]


def random(n: int) -> bytes:
    """``n`` (1..1048576) bytes from the operating system's generator, read by kcore."""
    lib = _lib.load()
    _lib.integer(n, 'n', 1, _lib.RANDOM_MAX)
    buf = _lib.out(lib, n)
    try:
        _lib.check(lib.lib.kcore_random(buf, n), 'kcore_random')
        return _lib.take(lib, buf, n)
    finally:
        _lib.wipe(lib, buf, n)


def shake256(data: Any, out_len: int) -> bytes:
    """SHAKE-256 of ``data``, ``out_len`` (1..1048576) bytes."""
    lib = _lib.load()
    n = _lib.nbytes(data, 'data')
    _lib.integer(out_len, 'out_len', 1, _lib.SHAKE256_OUT_MAX)
    buf = _lib.out(lib, out_len)
    _lib.check(lib.lib.kcore_shake256(_lib.ptr(lib, data, n), n, buf, out_len), 'kcore_shake256')
    return _lib.take(lib, buf, out_len)


def abi_version() -> int:
    """The loaded library's ABI version (always 1: another value raises Unavailable at load)."""
    return _lib.load().lib.kcore_abi_version()


def fips_mode() -> int:
    """0 in the default build (kcore's own ML-KEM and ML-DSA code, which this package bundles);
    1 for the FIPS build loaded through ``KNISHIO_KCORE_LIB``."""
    return _lib.load().lib.kcore_fips_mode()


def last_indicator() -> int:
    """The approved-service indicator kcore reports for this thread's last kcore call: 1
    approved, 0 not approved, -1 when no module operation reported one (always in the default
    build)."""
    return _lib.load().lib.kcore_last_indicator()


def module_info() -> str:
    """Name, version and build of the library that performs the cryptography."""
    lib = _lib.load()
    buf = lib.ffi.new('char[]', _lib.MODULE_INFO_MAX)
    _lib.check(lib.lib.kcore_module_info(buf, _lib.MODULE_INFO_MAX), 'kcore_module_info')
    return lib.ffi.string(buf).decode('utf-8')


def library_path() -> str:
    """Path of the loaded kcore shared library."""
    return _lib.load().path
