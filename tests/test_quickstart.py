# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""T7: the README's quick-start example runs and prints ok."""
from conftest import ROOT, run_python


def test_quickstart_prints_ok(tmp_path):
    r = run_python([str(ROOT / 'examples' / 'quickstart.py')], tmp_path)
    assert (r.returncode, r.stdout, r.stderr) == (0, 'ok\n', '')


def test_readme_quickstart_is_the_example():
    readme = (ROOT / 'README.md').read_text('utf-8')
    example = (ROOT / 'examples' / 'quickstart.py').read_text('utf-8')
    assert f'```python\n{example}```' in readme
