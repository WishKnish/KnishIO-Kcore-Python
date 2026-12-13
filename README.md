# Knish.IO Crypto Core for Python (`knishio-kcore`)

Post-quantum public-key encryption and signatures for Python: a thin binding of Knish.IO Crypto
Core (kcore), the C library behind the Knish.IO SDKs. It implements FIPS 203 (ML-KEM-1024 and
ML-KEM-768), FIPS 204 (ML-DSA-87), SHAKE-256 (FIPS 202) and AES-256-GCM.

The binding only marshals arguments. Every cryptographic operation and all randomness come from
the kcore shared library bundled in the wheel; there is no fallback implementation.

```bash
pip install knishio-kcore
```

## Quick start

```python
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
from knishio_kcore import mldsa87, mlkem1024

# Seal a message to a public key, open it with the secret key.
keys = mlkem1024.generate()
sealed = mlkem1024.seal(keys.public_key, b'hello, post-quantum world', aad=b'header')
assert mlkem1024.open(keys.secret_key, sealed, aad=b'header') == b'hello, post-quantum world'

# Sign a message, verify the signature.
signer = mldsa87.generate()
signature = mldsa87.sign(signer.secret_key, b'a message to sign')
assert mldsa87.verify(signer.public_key, b'a message to sign', signature)
assert not mldsa87.verify(signer.public_key, b'another message', signature)

print('ok')
```

## API

Binary arguments are `bytes`, `bytearray` or a contiguous `memoryview`; results are `bytes`.

| Call | Result |
|---|---|
| `random(n)` | `n` (1..1048576) bytes from the operating system's generator |
| `shake256(data, out_len)` | SHAKE-256, `out_len` (1..1048576) bytes |
| `mlkem1024.generate()` | `KeyPair(public_key, secret_key)` (1568 and 3168 bytes) |
| `mlkem1024.seal(public_key, plaintext, aad=b"")` | sealed message, `len(plaintext) + 1596` bytes |
| `mlkem1024.open(secret_key, sealed, aad=b"")` | plaintext |
| `mlkem768.generate()`, `.seal(...)`, `.open(...)` | the same with ML-KEM-768 (overhead 1116 bytes) |
| `mldsa87.generate()` | `KeyPair(public_key, secret_key)` (2592 and 4896 bytes) |
| `mldsa87.sign(secret_key, message, context=b"")` | hedged signature, 4627 bytes; context at most 255 bytes |
| `mldsa87.verify(public_key, message, signature, context=b"")` | `True` or `False` |
| `aes256gcm.seal(key, plaintext, aad=b"")` | IV, ciphertext and tag, `len(plaintext) + 28` bytes |
| `aes256gcm.open(key, sealed, aad=b"")` | plaintext |
| `fips_mode()` | 0 for the default build this package bundles |
| `last_indicator()` | -1 in the default build (it reports no approved-service indicator) |
| `module_info()` | the libraries that perform the cryptography |
| `abi_version()` | 1 |
| `library_path()` | path of the loaded kcore library |
| `KCORE_VERSION`, `__version__` | `0.5.0`: this package bundles kcore `0.5.0` |

A sealed message is the ML-KEM ciphertext, a 12-byte IV, the AES-256-GCM ciphertext and the
16-byte tag. The 32-byte ML-KEM shared secret is the AES key; `aad` is authenticated, not
encrypted, and must be the same to open. Plaintext, sealed input and `aad` are limited to 1 GiB
each.

`aes256gcm.seal` draws a random 96-bit IV for every call, so NIST SP 800-38D (section 8.3) limits
one key to 2^32 `seal` calls. kcore keeps no count: the caller must, and must move to a new key
before the limit.

### Seeded and deterministic calls

`knishio_kcore.advanced` takes the randomness from the caller, for known-answer tests,
interoperability and the Knish.IO ledger SDKs: `mlkem_keypair(set, seed)`,
`mlkem_encaps(set, public_key, coins)`, `mlkem_decaps(set, cipher_text, secret_key)`,
`mldsa87_keypair(seed)`, `mldsa87_sign(secret_key, message, rnd, context=b"")`,
`chains_hex(chunks, counts)`, `wots_address(key)` and `wots_address_v2(key)`. A seed, coins or
`rnd` that is reused, guessable or not secret breaks the key or the message: use the functions
above unless you need exactly these.

## Errors

Every failure raises a subclass of `knishio_kcore.KcoreError`, whose `code` names the kind;
nothing returns `None` for failure.

| Error | `code` | When |
|---|---|---|
| `BadArgument` (also a `ValueError`) | `"BadArgument"` | wrong type, length or range, found before kcore is called: a key of the wrong length, a sealed input shorter than the overhead, a context over 255 bytes, `random(0)` |
| `Rejected` | `"Rejected"` | kcore refused the input: a tampered or truncated sealed message, the wrong key or `aad` |
| `Unavailable` | `"Unavailable"` | the kcore library cannot be loaded; raised on the first call (not at import) and on every call after it |

`mldsa87.verify` returns `False` for a bad signature and for a key or signature of the wrong
length; it raises only for a context over 255 bytes or an argument that is not bytes-like.

## Platforms

Platform wheels bundle kcore 0.5.0 for `manylinux_2_17_x86_64`, `manylinux_2_17_aarch64`,
`musllinux_1_2_x86_64`, `musllinux_1_2_aarch64`, `macosx_11_0_universal2` and `win_amd64`, on
CPython 3.11 or later. The library is loaded through cffi's ABI mode, so a wheel does not depend
on the Python version. There is no pure-Python wheel and no fallback: other platforms are not
supported.

`KNISHIO_KCORE_LIB`: path of a kcore 0.5 shared library to load instead of the bundled one (for
example the FIPS build `libkcore-fips`, for which `fips_mode()` returns 1).

kcore's ML-DSA-87 calls use up to about 110 KiB of stack. Call them on a thread with at least
256 KiB of stack (see `threading.stack_size`).

## Licence

GPL-3.0-or-later; see `LICENSE` and `NOTICE`. The wheel also carries the licences of what the
bundled library contains (`LICENSE-mlkem-native`, `LICENSE-mldsa-native`,
`LICENSE-openssl.txt`) next to it in `knishio_kcore/_kcore/`. WishKnish Corp. is preparing a
commercial licence for use in proprietary products.
