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
