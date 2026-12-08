# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
"""The three ways a knishio_kcore call fails. Nothing in this package returns None for failure."""


class KcoreError(Exception):
    """Base class of every error this package raises; ``code`` names the kind."""

    code: str = 'KcoreError'


class BadArgument(KcoreError, ValueError):
    """An argument has the wrong type, length or range; kcore was not called."""

    code = 'BadArgument'


class Rejected(KcoreError):
    """kcore refused the call (for example a tampered or wrongly keyed sealed message)."""

    code = 'Rejected'


class Unavailable(KcoreError):
    """The kcore library could not be loaded (missing, wrong ABI or missing functions)."""

    code = 'Unavailable'
