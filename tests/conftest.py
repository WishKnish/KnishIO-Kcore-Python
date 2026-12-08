# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VECTORS = json.loads((ROOT / 'tests' / 'fixtures' / 'crypto-core-vectors.json').read_text('utf-8'))['vectors']


def cases(section: str, valid: bool | None = None):
    """pytest.param per vector of a section of crypto-core-vectors.json, id = its name."""
    return [pytest.param(v, id=v['name']) for v in VECTORS[section] if valid is None or v['valid'] is valid]


def h(s: str) -> bytes:
    return bytes.fromhex(s)


def run_python(args: list[str], cwd: Path, env: dict | None = None) -> subprocess.CompletedProcess:
    """Runs this interpreter outside the checkout, so it imports the same knishio_kcore the tests do
    (the installed one, or the one PYTHONPATH names)."""
    return subprocess.run([sys.executable, *args], cwd=cwd, env={**os.environ, **(env or {})},
                          capture_output=True, text=True, timeout=120)
