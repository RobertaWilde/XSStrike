import difflib
import re


def _normalize(value):
    return re.sub(r'(?u)\W+', '', str(value).lower())


def partial_ratio(short, full):
    short = _normalize(short)
    full = _normalize(full)
    if not short or not full:
        return 0
    if len(short) > len(full):
        short, full = full, short
    if short in full:
        return 100
    best = 0
    for index in range(0, len(full) - len(short) + 1):
        window = full[index:index + len(short)]
        ratio = difflib.SequenceMatcher(None, short, window).ratio()
        best = max(best, ratio)
    return int(round(best * 100))
