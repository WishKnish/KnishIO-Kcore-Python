#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""kcore-cli: the Python lane of the cross-binding matrix (scripts/crypto-core-matrix.sh in the
KnishIOClientSDK monorepo). Never part of a release package; same commands, output and exit codes
as kcore's tests/kcore_cli.c.

Every binary argument is the path of a file holding lowercase hex on one line; "-" means empty.
Prints one line on stdout. Exit 0 on success; 3 with "REJECTED" when kcore refuses; 2 with
"BADARG" for malformed input (unknown command, bad hex, wrong length, out-of-range number).

  version                               -> "<kcoreVersion> <fipsMode> <abiVersion>"
  random <n>                            -> hex
  shake256 <in> <outLen>                -> hex
  mlkem-generate <1024|768>             -> "<pk-hex> <sk-hex>"
  mlkem-seal <set> <pk> <pt> <aad>      -> hex
  mlkem-open <set> <sk> <sealed> <aad>  -> hex
  mldsa-generate                        -> "<pk-hex> <sk-hex>"
  mldsa-sign <sk> <msg> <ctx>           -> hex
  mldsa-verify <pk> <msg> <sig> <ctx>   -> "true" | "false"
  aes-seal <key> <pt> <aad>             -> hex
  aes-open <key> <sealed> <aad>         -> hex
  adv-mlkem-keypair <set> <seed>        -> "<pk-hex> <sk-hex>"
  adv-mlkem-decaps <set> <ct> <sk>      -> hex
  adv-mldsa-keypair <seed>              -> "<pk-hex> <sk-hex>"
  adv-mldsa-sign <sk> <msg> <rnd> <ctx> -> hex

It imports the installed knishio_kcore (or the one PYTHONPATH points at).
"""
import re
import sys
from typing import NoReturn

import knishio_kcore as kcore
from knishio_kcore import advanced, aes256gcm, mldsa87, mlkem768, mlkem1024

EXIT_BADARG = 2
EXIT_REJECTED = 3

KEMS = {'1024': mlkem1024, '768': mlkem768}
HEX = re.compile(r'[0-9a-f]*')
# strtoull: optional C-locale white space, an optional '+', decimal digits, nothing after.
NUMBER = re.compile(r'[ \t\n\v\f\r]*\+?[0-9]+')


class BadArg(Exception):
    pass


def finish(line: str, code: int = 0) -> NoReturn:
    sys.stdout.write(line + '\n')
    sys.stdout.flush()
    sys.exit(code)


def read_hex(path: str) -> bytes:
    if path == '-':
        return b''
    try:
        with open(path, 'rb') as fh:
            text = fh.read()
    except OSError:
        raise BadArg from None
    text = text.rstrip(b'\n\r ')
    try:
        s = text.decode('ascii')
    except UnicodeDecodeError:
        raise BadArg from None
    if len(s) % 2 != 0 or not HEX.fullmatch(s):
        raise BadArg
    return bytes.fromhex(s)


def number(s: str, low: int, high: int) -> int:
    if not NUMBER.fullmatch(s):
        raise BadArg
    v = int(s.strip(' \t\n\v\f\r').lstrip('+'))
    if not low <= v <= high:
        raise BadArg
    return v


def kem(s: str):
    if s not in KEMS:
        raise BadArg
    return KEMS[s]


def args(argv: list[str], n: int) -> list[str]:
    if len(argv) != n:
        raise BadArg
    return argv


def pair(kp) -> str:
    return f'{kp.public_key.hex()} {kp.secret_key.hex()}'


def run(argv: list[str]) -> str:
    if len(argv) < 2:
        raise BadArg
    cmd = argv[1]
    if cmd == 'version':
        args(argv, 2)
        return f'{kcore.KCORE_VERSION} {kcore.fips_mode()} {kcore.abi_version()}'
    if cmd == 'random':
        args(argv, 3)
        return kcore.random(number(argv[2], 1, 1048576)).hex()
    if cmd == 'shake256':
        args(argv, 4)
        data = read_hex(argv[2])
        return kcore.shake256(data, number(argv[3], 1, 1048576)).hex()
    if cmd == 'mlkem-generate':
        args(argv, 3)
        return pair(kem(argv[2]).generate())
    if cmd == 'mlkem-seal':
        args(argv, 6)
        k = kem(argv[2])
        pk, pt, aad = read_hex(argv[3]), read_hex(argv[4]), read_hex(argv[5])
        return k.seal(pk, pt, aad).hex()
    if cmd == 'mlkem-open':
        args(argv, 6)
        k = kem(argv[2])
        sk, sealed, aad = read_hex(argv[3]), read_hex(argv[4]), read_hex(argv[5])
        return k.open(sk, sealed, aad).hex()
    if cmd == 'mldsa-generate':
        args(argv, 2)
        return pair(mldsa87.generate())
    if cmd == 'mldsa-sign':
        args(argv, 5)
        sk, msg, ctx = read_hex(argv[2]), read_hex(argv[3]), read_hex(argv[4])
        return mldsa87.sign(sk, msg, ctx).hex()
    if cmd == 'mldsa-verify':
        args(argv, 6)
        pk, msg, sig, ctx = read_hex(argv[2]), read_hex(argv[3]), read_hex(argv[4]), read_hex(argv[5])
        return 'true' if mldsa87.verify(pk, msg, sig, ctx) else 'false'
    if cmd == 'aes-seal':
        args(argv, 5)
        key, pt, aad = read_hex(argv[2]), read_hex(argv[3]), read_hex(argv[4])
        return aes256gcm.seal(key, pt, aad).hex()
    if cmd == 'aes-open':
        args(argv, 5)
        key, sealed, aad = read_hex(argv[2]), read_hex(argv[3]), read_hex(argv[4])
        return aes256gcm.open(key, sealed, aad).hex()
    if cmd == 'adv-mlkem-keypair':
        args(argv, 4)
        kem(argv[2])
        return pair(advanced.mlkem_keypair(int(argv[2]), read_hex(argv[3])))
    if cmd == 'adv-mlkem-decaps':
        args(argv, 5)
        kem(argv[2])
        ct, sk = read_hex(argv[3]), read_hex(argv[4])
        return advanced.mlkem_decaps(int(argv[2]), ct, sk).hex()
    if cmd == 'adv-mldsa-keypair':
        args(argv, 3)
        return pair(advanced.mldsa87_keypair(read_hex(argv[2])))
    if cmd == 'adv-mldsa-sign':
        args(argv, 6)
        sk, msg, rnd, ctx = read_hex(argv[2]), read_hex(argv[3]), read_hex(argv[4]), read_hex(argv[5])
        return advanced.mldsa87_sign(sk, msg, rnd, ctx).hex()
    raise BadArg


def main() -> NoReturn:
    try:
        line = run(sys.argv)
    except (BadArg, kcore.BadArgument):
        finish('BADARG', EXIT_BADARG)
    except kcore.Rejected:
        finish('REJECTED', EXIT_REJECTED)
    finish(line)


if __name__ == '__main__':
    main()
