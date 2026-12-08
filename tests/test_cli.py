# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""bin/kcore-cli.py, the matrix helper: output lines and exit codes (0, 2 BADARG, 3 REJECTED)."""
import pytest
from conftest import ROOT, VECTORS, run_python

CLI = str(ROOT / 'bin' / 'kcore-cli.py')


class Cli:
    def __init__(self, tmp_path):
        self.tmp_path = tmp_path
        self.count = 0

    def hexfile(self, value: str) -> str:
        self.count += 1
        path = self.tmp_path / f'arg{self.count}.hex'
        path.write_text(value + '\n', 'ascii')
        return str(path)

    def __call__(self, *args: str) -> tuple[int, str]:
        r = run_python([CLI, *args], self.tmp_path)
        assert r.stderr == '', r.stderr
        return r.returncode, r.stdout


@pytest.fixture
def cli(tmp_path):
    return Cli(tmp_path)


def test_version(cli):
    assert cli('version') == (0, '0.5.0 0 1\n')


def test_known_answers(cli):
    f = cli.hexfile
    v = VECTORS['shake256'][1]
    assert cli('shake256', f(v['in']) if v['in'] else '-', str(v['outLen'])) == (0, v['out'] + '\n')
    for v in VECTORS['mlkemKeypair'][::4]:
        assert cli('adv-mlkem-keypair', str(v['set']), f(v['seed'])) == (0, f"{v['publicKey']} {v['secretKey']}\n")
    v = VECTORS['mldsaKeypair'][0]
    assert cli('adv-mldsa-keypair', f(v['seed'])) == (0, f"{v['publicKey']} {v['secretKey']}\n")
    for v in VECTORS['mlkemOpen']:
        if v['name'] in ('mlkem1024_open_1', 'mlkem768_open_5', 'mlkem768_open_invalid_tag'):
            want = (0, v['plaintext'] + '\n') if v['valid'] else (3, 'REJECTED\n')
            assert cli('mlkem-open', str(v['set']), f(v['secretKey']), f(v['sealed']), f(v['aad']) if v['aad'] else '-') \
                == want
    for v in VECTORS['mldsaVerify'][6:10]:
        assert cli('mldsa-verify', f(v['publicKey']), f(v['message']), f(v['signature']),
                   f(v['context']) if v['context'] else '-') == (0, ('true' if v['valid'] else 'false') + '\n')
    for v in VECTORS['aesOpen'][7:9]:
        want = (0, v['plaintext'] + '\n') if v['valid'] else (3, 'REJECTED\n')
        assert cli('aes-open', f(v['key']), f(v['sealed']), f(v['aad']) if v['aad'] else '-') == want


def test_round_trips(cli):
    f = cli.hexfile
    code, line = cli('mlkem-generate', '768')
    pk, sk = line.split()
    code, sealed = cli('mlkem-seal', '768', f(pk), f('00ff'), f('6b636f7265'))
    assert code == 0 and len(sealed.strip()) == 2 * (2 + 1116)
    assert cli('mlkem-open', '768', f(sk), f(sealed.strip()), f('6b636f7265')) == (0, '00ff\n')
    assert cli('mlkem-open', '768', f(sk), f(sealed.strip()), '-') == (3, 'REJECTED\n')
    code, line = cli('mldsa-generate')
    pk, sk = line.split()
    code, sig = cli('mldsa-sign', f(sk), f('abcd'), '-')
    assert cli('mldsa-verify', f(pk), f('abcd'), f(sig.strip()), '-') == (0, 'true\n')
    assert cli('mldsa-verify', f(pk), f('abce'), f(sig.strip()), '-') == (0, 'false\n')
    assert cli('mldsa-verify', f(pk[:-2]), f('abcd'), f(sig.strip()), '-') == (0, 'false\n')
    code, sealed = cli('aes-seal', f('11' * 32), '-', '-')
    assert code == 0 and len(sealed.strip()) == 56
    assert cli('aes-open', f('11' * 32), f(sealed.strip()), '-') == (0, '\n')
    code, out = cli('random', '+16')
    assert code == 0 and len(out.strip()) == 32


@pytest.mark.parametrize('args', [
    (), ('nope',), ('version', 'extra'), ('random', '0'), ('random', '1048577'), ('random', '-1'), ('random', '0x10'),
    ('random', ''), ('mlkem-generate', '512'), ('shake256', '-', '0'), ('aes-open', 'AA', '-', '-'),
])
def test_badarg(cli, args):
    assert cli(*args) == (2, 'BADARG\n')


def test_badarg_hex_and_lengths(cli):
    f = cli.hexfile
    for content in ('ABCD', 'abc', 'ab cd', 'zz'):
        assert cli('shake256', f(content), '4') == (2, 'BADARG\n')
    assert cli('shake256', str(ROOT / 'no-such-file'), '4') == (2, 'BADARG\n')
    assert cli('mlkem-seal', '1024', f('00' * 1567), '-', '-') == (2, 'BADARG\n')
    assert cli('mlkem-open', '1024', f('00' * 3168), f('00' * 1595), '-') == (2, 'BADARG\n')
    assert cli('mldsa-sign', f('00' * 4896), '-', f('00' * 256)) == (2, 'BADARG\n')
    assert cli('adv-mldsa-sign', f('00' * 4896), '-', f('00' * 31), '-') == (2, 'BADARG\n')
