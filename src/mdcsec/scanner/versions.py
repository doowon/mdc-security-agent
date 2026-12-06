"""Version comparison good enough for vulnerability range matching.

* ``deb``: Debian ordering (epoch, upstream, revision; ``~`` sorts first).
* everything else: a lenient semver/PEP 440-like ordering on numeric and
  alphabetic segments, where pre-release tags sort before the release.
"""

from __future__ import annotations

import re
from functools import cmp_to_key

_SEG = re.compile(r"(\d+|[A-Za-z]+)")
_PRE = {"dev": -4, "a": -3, "alpha": -3, "b": -2, "beta": -2, "pre": -2, "rc": -1, "c": -1}


def _deb_order(ch: str) -> int:
    if ch == "~":
        return -1
    if ch.isdigit():
        return 0
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _deb_part_cmp(a: str, b: str) -> int:
    """dpkg's verrevcmp(): alternate non-digit (lexical, '~' first) and digit runs."""
    while a or b:
        ia = 0
        while ia < len(a) and not a[ia].isdigit():
            ia += 1
        ib = 0
        while ib < len(b) and not b[ib].isdigit():
            ib += 1
        sa, a = a[:ia], a[ia:]
        sb, b = b[:ib], b[ib:]
        for i in range(max(len(sa), len(sb))):
            ac = _deb_order(sa[i]) if i < len(sa) else 0
            bc = _deb_order(sb[i]) if i < len(sb) else 0
            if ac != bc:
                return -1 if ac < bc else 1
        ia = 0
        while ia < len(a) and a[ia].isdigit():
            ia += 1
        ib = 0
        while ib < len(b) and b[ib].isdigit():
            ib += 1
        na, a = int(a[:ia] or 0), a[ia:]
        nb, b = int(b[:ib] or 0), b[ib:]
        if na != nb:
            return -1 if na < nb else 1
    return 0


def _split_deb(v: str) -> tuple[int, str, str]:
    epoch = 0
    if ":" in v:
        e, _, v = v.partition(":")
        epoch = int(e) if e.isdigit() else 0
    if "-" in v:
        upstream, _, revision = v.rpartition("-")
    else:
        upstream, revision = v, "0"
    return epoch, upstream, revision


def compare_deb(a: str, b: str) -> int:
    ea, ua, ra = _split_deb(a)
    eb, ub, rb = _split_deb(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _deb_part_cmp(ua, ub) or _deb_part_cmp(ra, rb)


def _generic_key(v: str) -> list[tuple[int, int | str]]:
    v = v.strip().lower().lstrip("v")
    v = v.split("+", 1)[0]  # build metadata does not affect ordering
    key: list[tuple[int, int | str]] = []
    for seg in _SEG.findall(v):
        if seg.isdigit():
            key.append((1, int(seg)))
        elif seg in _PRE:
            key.append((0, _PRE[seg]))
        else:
            key.append((0, seg))
    return key


def compare_generic(a: str, b: str) -> int:
    ka, kb = _generic_key(a), _generic_key(b)
    for x, y in zip(ka, kb, strict=False):
        if x == y:
            continue
        if x[0] != y[0]:
            return 1 if x[0] > y[0] else -1  # number beats pre-release tag
        if type(x[1]) is type(y[1]):
            return 1 if x[1] > y[1] else -1  # type: ignore[operator]
        return 1 if isinstance(x[1], int) else -1
    if len(ka) == len(kb):
        return 0
    longer, sign = (ka, 1) if len(ka) > len(kb) else (kb, -1)
    rest = longer[min(len(ka), len(kb)):]
    if all(seg == (1, 0) for seg in rest):
        return 0  # "1.0" == "1.0.0"
    nxt = rest[0]
    # "1.0" vs "1.0rc1": the extra pre-release tag makes the longer one smaller
    if nxt[0] == 0 and isinstance(nxt[1], int) and nxt[1] < 0:
        return -sign
    return sign


def compare(a: str, b: str, ecosystem: str = "generic") -> int:
    return compare_deb(a, b) if ecosystem == "deb" else compare_generic(a, b)


def in_range(version: str, ecosystem: str = "generic", *, start_incl: str | None = None,
             start_excl: str | None = None, end_incl: str | None = None, end_excl: str | None = None,
             exact: str | None = None) -> bool:
    c = lambda other: compare(version, other, ecosystem)  # noqa: E731
    if exact is not None:
        return c(exact) == 0
    if start_incl and c(start_incl) < 0:
        return False
    if start_excl and c(start_excl) <= 0:
        return False
    if end_incl and c(end_incl) > 0:
        return False
    if end_excl and c(end_excl) >= 0:
        return False
    return any((start_incl, start_excl, end_incl, end_excl))


def sort_versions(versions: list[str], ecosystem: str = "generic") -> list[str]:
    return sorted(versions, key=cmp_to_key(lambda a, b: compare(a, b, ecosystem)))
