"""Offline test shim for the fuzzywuzzy package.

The CI environment has no network access to install the real dependency.
Only ``fuzz.partial_ratio`` is used by XSStrike (core/checker.py), so the
shim implements the same contract on top of the standard library: non
alphanumeric characters are stripped and the best fuzzy match of the shorter
string inside the longer one is returned as a 0-100 ratio.
"""

from . import fuzz

__all__ = ['fuzz']
