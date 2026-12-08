# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""Loads kcore through cffi in ABI mode, plus the argument and buffer helpers every module uses.

A platform wheel bundles ``knishio_kcore/_kcore/<libkcore.so | libkcore.dylib | kcore.dll>``;
``KNISHIO_KCORE_LIB`` names another kcore shared library to load instead. The library is loaded on
the first call, not at import. Any failure to load it (no file, a file the dynamic loader refuses,
an ABI version other than 1, one of the 28 functions missing) raises :class:`Unavailable` on that
call and on every later one. There is no fallback implementation and no switch to turn kcore off.

Arguments are checked here before any C call (wrong type, length or range: :class:`BadArgument`);
a -1 from kcore after that is :class:`Rejected`. Input bytes are handed to kcore without a copy;
output buffers that held secrets (secret keys, shared secrets, opened plaintexts) are wiped after
their bytes are copied out.
"""
import ctypes
import os
import re
import sys
import threading
from pathlib import Path
from typing import Any, NamedTuple

from .errors import BadArgument, Rejected, Unavailable

ABI_VERSION = 1
AEAD_MAX = 1073741824  # KCORE_AEAD_MAX: plaintext, ciphertext and aad limit, each (1 GiB)
RANDOM_MAX = 1048576  # KCORE_RANDOM_MAX
SHAKE256_OUT_MAX = 1048576
MODULE_INFO_MAX = 256  # KCORE_MODULE_INFO_MAX

# kcore.h 0.5.0, every exported function.
_CDEF = """
int kcore_abi_version(void);
int kcore_shake256(const uint8_t *in, size_t inlen, uint8_t *out, size_t outlen);
int kcore_chains_hex(char *chunks, const int *counts, size_t n, int ways);
int kcore_wots_address(const char *key_hex2048, char *address_hex64);
int kcore_wots_address_v2(const char *key_hex8192, char *address_hex64);
int kcore_mlkem1024_keypair(const uint8_t *seed, uint8_t *pk, uint8_t *sk);
int kcore_mlkem1024_encaps(const uint8_t *pk, const uint8_t *coins, uint8_t *ct, uint8_t *ss);
int kcore_mlkem1024_decaps(const uint8_t *ct, const uint8_t *sk, uint8_t *ss);
int kcore_mlkem768_keypair(const uint8_t *seed, uint8_t *pk, uint8_t *sk);
int kcore_mlkem768_encaps(const uint8_t *pk, const uint8_t *coins, uint8_t *ct, uint8_t *ss);
int kcore_mlkem768_decaps(const uint8_t *ct, const uint8_t *sk, uint8_t *ss);
int kcore_mldsa87_keypair(const uint8_t *seed, uint8_t *pk, uint8_t *sk);
int kcore_mldsa87_sign(const uint8_t *sk, const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen,
                       const uint8_t *rnd, uint8_t *sig);
int kcore_mldsa87_verify(const uint8_t *pk, const uint8_t *msg, size_t msglen, const uint8_t *ctx, size_t ctxlen,
                         const uint8_t *sig);
int kcore_fips_mode(void);
int kcore_last_indicator(void);
int kcore_module_info(char *out, size_t cap);
int kcore_random(uint8_t *out, size_t len);
int kcore_aes256gcm_seal(const uint8_t *key, const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen,
                         uint8_t *out);
int kcore_aes256gcm_open(const uint8_t *key, const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t inlen,
                         uint8_t *pt);
int kcore_mlkem1024_generate(uint8_t *pk, uint8_t *sk);
int kcore_mlkem768_generate(uint8_t *pk, uint8_t *sk);
int kcore_mldsa87_generate(uint8_t *pk, uint8_t *sk);
int kcore_mlkem1024_seal(const uint8_t *pk, const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen,
                         uint8_t *out);
int kcore_mlkem1024_open(const uint8_t *sk, const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t inlen,
                         uint8_t *pt);
int kcore_mlkem768_seal(const uint8_t *pk, const uint8_t *aad, size_t aadlen, const uint8_t *pt, size_t ptlen,
                        uint8_t *out);
int kcore_mlkem768_open(const uint8_t *sk, const uint8_t *aad, size_t aadlen, const uint8_t *in, size_t inlen,
                        uint8_t *pt);
int kcore_mldsa87_sign_hedged(const uint8_t *sk, const uint8_t *msg, size_t msglen, const uint8_t *ctx,
                              size_t ctxlen, uint8_t *sig);
"""

FUNCTIONS = tuple(re.findall(r'\b(kcore_\w+)\(', _CDEF))

_NAMES = {'linux': 'libkcore.so', 'darwin': 'libkcore.dylib', 'win32': 'kcore.dll'}


class KeyPair(NamedTuple):
    public_key: bytes
    secret_key: bytes


class Library(NamedTuple):
    ffi: Any
    lib: Any
    path: str
    # cffi allocator that skips zero-filling: every output buffer is fully written by kcore.
    alloc: Any


_loaded: Library | None = None
_failure: str | None = None
# Serializes the first load; afterwards load() reads _loaded without the lock.
_lock = threading.Lock()


def _default_path() -> Path | None:
    key = 'linux' if sys.platform.startswith('linux') else sys.platform
    name = _NAMES.get(key)
    return None if name is None else Path(__file__).resolve().parent / '_kcore' / name


def _resolves(lib: Any, name: str) -> bool:
    try:
        getattr(lib, name)
    except AttributeError:
        return False
    return True


def _open() -> Library:
    override = os.environ.get('KNISHIO_KCORE_LIB')
    path = Path(override) if override else _default_path()
    if path is None:
        raise Unavailable(f'no kcore library is bundled for {sys.platform}; set KNISHIO_KCORE_LIB')
    if not path.is_file():
        raise Unavailable(f'kcore library not found: {path}')
    try:
        import cffi
    except ImportError:
        raise Unavailable('cffi is not installed') from None
    ffi = cffi.FFI()
    ffi.cdef(_CDEF)
    try:
        lib: Any = ffi.dlopen(str(path))
    except OSError as e:
        raise Unavailable(f'cannot load {path}: {e}') from None
    missing = [name for name in FUNCTIONS if not _resolves(lib, name)]
    if missing:
        raise Unavailable(f'{path} lacks {len(missing)} of the {len(FUNCTIONS)} kcore 0.5 functions: '
                          + ', '.join(missing))
    abi = lib.kcore_abi_version()
    if abi != ABI_VERSION:
        raise Unavailable(f'{path} has kcore ABI version {abi}, expected {ABI_VERSION}')
    return Library(ffi, lib, str(path), ffi.new_allocator(should_clear_after_alloc=False))


def load() -> Library:
    """The loaded library; raises :class:`Unavailable` when it cannot be loaded."""
    global _loaded, _failure
    loaded = _loaded
    if loaded is not None:
        return loaded
    with _lock:
        if _loaded is None and _failure is None:
            try:
                _loaded = _open()
            except Unavailable as e:
                _failure = str(e)
        loaded = _loaded
    if loaded is None:
        raise Unavailable(_failure)
    return loaded


# --- argument checks (before any C call) ---------------------------------------------------------

def nbytes(value: Any, name: str) -> int:
    """Length of a bytes-like argument (bytes, bytearray or a contiguous memoryview)."""
    if isinstance(value, (bytes, bytearray)):
        return len(value)
    if isinstance(value, memoryview):
        if not value.c_contiguous:
            raise BadArgument(f'{name} must be a contiguous buffer')
        return value.nbytes
    raise BadArgument(f'{name} must be bytes, bytearray or memoryview, not {type(value).__name__}')


def exact(value: Any, name: str, length: int) -> int:
    n = nbytes(value, name)
    if n != length:
        raise BadArgument(f'{name} must be {length} bytes, got {n}')
    return n


def at_most(value: Any, name: str, limit: int) -> int:
    n = nbytes(value, name)
    if n > limit:
        raise BadArgument(f'{name} must be at most {limit} bytes, got {n}')
    return n


def sealed_length(value: Any, overhead: int) -> int:
    n = nbytes(value, 'sealed')
    if n < overhead:
        raise BadArgument(f'sealed must be at least {overhead} bytes, got {n}')
    if n > AEAD_MAX + overhead:
        raise BadArgument(f'sealed must be at most {AEAD_MAX + overhead} bytes, got {n}')
    return n


def integer(value: Any, name: str, low: int, high: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool):
        raise BadArgument(f'{name} must be an int, not {type(value).__name__}')
    if not low <= value <= high:
        raise BadArgument(f'{name} must be in {low}..{high}, got {value}')
    return value


def ascii_text(value: Any, name: str, length: int | None = None) -> bytes:
    if not isinstance(value, str) or not value.isascii():
        raise BadArgument(f'{name} must be an ASCII str')
    if length is not None and len(value) != length:
        raise BadArgument(f'{name} must be {length} characters, got {len(value)}')
    return value.encode('ascii')


# --- buffers -------------------------------------------------------------------------------------

def ptr(lib: Library, value: Any, n: int) -> Any:
    """A pointer to the caller's bytes (no copy); NULL for an empty input."""
    return lib.ffi.NULL if n == 0 else lib.ffi.from_buffer('uint8_t[]', value)


def out(lib: Library, n: int) -> Any:
    """An output buffer of n bytes; never NULL, also for n == 0."""
    return lib.alloc('uint8_t[]', n if n > 0 else 1)


def take(lib: Library, buf: Any, n: int) -> bytes:
    return lib.ffi.buffer(buf, n)[:]


def wipe(lib: Library, buf: Any, n: int) -> None:
    if n > 0:
        ctypes.memset(int(lib.ffi.cast('uintptr_t', buf)), 0, n)


def check(rc: int, function: str) -> None:
    if rc != 0:
        raise Rejected(f'{function} refused the input')
