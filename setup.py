# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
import json
import os
import pathlib
import re
import shutil
import sys

from setuptools import setup
from setuptools.command.bdist_wheel import bdist_wheel
from setuptools.command.build_py import build_py
from setuptools.dist import Distribution

if sys.version_info < (3, 11, 0):
    raise RuntimeError('knishio-kcore requires Python 3.11.0+')

HERE = pathlib.Path(__file__).parent
txt = (HERE / 'knishio_kcore' / '__init__.py').read_text('utf-8')
try:
    version = re.findall(r"^__version__ = '([^']+)'\r?$", txt, re.M)[0]
except IndexError:
    raise RuntimeError('Unable to determine version.')

# Every wheel is a platform wheel: KNISHIO_KCORE_TARGET=<target> bundles the kcore shared library
# and licence files that `python scripts/fetch_kcore.py --target <target>` put in
# knishio_kcore/_kcore/, and tags the wheel py3-none-<platform>. There is no target-free wheel:
# without the variable the wheel build fails; the sdist is the only target-free artifact.
KCORE_TARGET = os.environ.get('KNISHIO_KCORE_TARGET', '')
KCORE_SOURCE = HERE / 'knishio_kcore' / '_kcore'
PINS = json.loads((HERE / 'scripts' / 'kcore-pins.json').read_text('utf-8'))
KCORE_LAYOUT = None
if KCORE_TARGET:
    KCORE_LAYOUT = PINS['layout'].get(KCORE_TARGET)
    if KCORE_LAYOUT is None:
        raise RuntimeError(f'unknown KNISHIO_KCORE_TARGET {KCORE_TARGET}')
    # A library fetched with --from-dir (no sha256 pin) gives a local version, which PyPI refuses.
    if (KCORE_SOURCE / 'UNPINNED').is_file():
        version += '+unpinned'


class BuildPyWithKcore(build_py):
    """Copies the fetched kcore library and its licence files into the wheel as
    ``knishio_kcore/_kcore/``, after checking they were fetched for KNISHIO_KCORE_TARGET."""

    def run(self):
        # Files left in build/ by an earlier target must never reach this wheel.
        bundled = pathlib.Path(self.build_lib) / 'knishio_kcore' / '_kcore'
        if bundled.exists():
            shutil.rmtree(bundled)
        if KCORE_LAYOUT is None:
            raise RuntimeError('set KNISHIO_KCORE_TARGET: every knishio-kcore wheel bundles kcore for one target')
        super().run()
        names = [KCORE_LAYOUT['name'], *PINS['licenses']]
        marker = KCORE_SOURCE / 'TARGET'
        if (not marker.is_file() or marker.read_text('utf-8').strip() != KCORE_TARGET
                or not all((KCORE_SOURCE / name).is_file() for name in names)):
            raise RuntimeError(f'run scripts/fetch_kcore.py --target {KCORE_TARGET} first')
        bundled.mkdir(parents=True)
        for name in names:
            shutil.copy2(KCORE_SOURCE / name, bundled / name)


class KcoreDistribution(Distribution):
    """has_ext_modules() makes setuptools build into platlib and bdist_wheel write
    Root-Is-Purelib: false: every wheel carries a native library."""

    def has_ext_modules(self):
        return True


class BdistWheelKcore(bdist_wheel):
    """Tags the wheel py3-none-<platform>: kcore is loaded through cffi's ABI mode, so the wheel is
    independent of the CPython version and ABI."""

    def get_tag(self):
        if KCORE_LAYOUT is None:
            raise RuntimeError('set KNISHIO_KCORE_TARGET: every knishio-kcore wheel bundles kcore for one target')
        return 'py3', 'none', KCORE_LAYOUT['wheel_tag']


setup(name='knishio-kcore',
      version=version,
      description='Knish.IO Crypto Core for Python: ML-KEM-1024/768, ML-DSA-87, SHAKE-256 and AES-256-GCM',
      long_description=(HERE / 'README.md').read_text('utf-8'),
      long_description_content_type='text/markdown',
      classifiers=[
          'Development Status :: 4 - Beta',
          'Intended Audience :: Developers',
          'Operating System :: MacOS :: MacOS X',
          'Operating System :: Microsoft :: Windows',
          'Operating System :: POSIX :: Linux',
          'Programming Language :: Python :: 3 :: Only',
          'Programming Language :: Python :: 3.11',
          'Programming Language :: Python :: 3.12',
          'Programming Language :: Python :: 3.13',
          'Topic :: Security :: Cryptography',
      ],
      keywords=['wishknish', 'knishio', 'post-quantum', 'ml-kem', 'ml-dsa', 'fips-203', 'fips-204', 'kcore'],
      python_requires='>=3.11',
      url='https://github.com/WishKnish/KnishIO-Kcore-Python',
      project_urls={
          'Homepage': 'https://knish.io',
          'Source': 'https://github.com/WishKnish/KnishIO-Kcore-Python',
          'Issues': 'https://github.com/WishKnish/KnishIO-Kcore-Python/issues',
      },
      author='Eugene Teplitsky',
      author_email='eugene@wishknish.com',
      license='GPL-3.0-or-later',
      license_files=['LICENSE', 'NOTICE'],
      packages=['knishio_kcore'],
      package_data={'knishio_kcore': ['py.typed']},
      zip_safe=False,
      install_requires=['cffi>=2.1.1'],
      distclass=KcoreDistribution,
      cmdclass={'build_py': BuildPyWithKcore, 'bdist_wheel': BdistWheelKcore},
      )
