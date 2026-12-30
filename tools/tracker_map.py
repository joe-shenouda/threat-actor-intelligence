# -*- coding: utf-8 -*-
"""Shared mapping between tracker rows and database records.

A tracker row (one breach-tracker page) describes exactly ONE operation. A
record may cite a tracker row only if that row belongs to it. This module holds
the single source of truth for that mapping so the tracker refresh and the
citation-alignment pass cannot drift apart.
"""
import re

# tracker slug -> the database record that owns it.
# These are the cases where the tracker's own name differs from the record's
# name, or where the nearest match is a different record.
OVERRIDE = {
    'hunters': 'Hunters International',   # not ShinyHunters
    'clop': 'Cl0p',                       # the record exists under the 0 spelling
    'gunra ransomware': 'Gunra',          # duplicate slug of the same operation
    'lapsus$': 'LAPSUS$',
    'noname': 'NoName',
    'mosesstaff': 'Moses Staff',
    'revil': 'REvil',
    'eldorado': 'Eldorado',
    'threeam': '3AM',
    'blackbasta': 'Black Basta',
    'blacksuit': 'BlackSuit',
    'worldleaks': 'World Leaks',
    'brain cipher': 'Brain Cipher',
    'noescape': 'NoEscape',
    'blackbyte': 'BlackByte',
    'deadlock': 'DeadLock',
    'nightspire': 'NightSpire',
    'ransomhouse': 'RansomHouse',
    'vicesociety': 'Vice Society',
    'cactus': 'Cactus',
    'bianlian': 'BianLian',
    'alphv': 'ALPHV',
    'ransomhub': 'RansomHub',
    'ransomexx': 'Gold Dupont',
    'raznatovic': 'Ransomed.vc',
    '8base': '8BASE',
    # merged into Brain Spider in November 2026: Dispossessor is one of
    # CrowdStrike's community identifiers for Brain Spider
    'dispossessor': 'Brain Spider',
}

MONTH_RANK = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
              "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
              "January": 1, "February": 2, "March": 3, "April": 4, "May": 5,
              "June": 6, "July": 7, "August": 8, "September": 9, "October": 10,
              "November": 11, "December": 12}


def norm(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def seen_score(v):
    v = str(v or "")
    m = re.match(r"([A-Za-z]+)\.?\s+(20\d{2})", v)
    if m and m.group(1) in MONTH_RANK:
        return int(m.group(2)) * 12 + MONTH_RANK[m.group(1)]
    m = re.search(r"(20\d{2})", v)
    return int(m.group(1)) * 12 if m else 0


def build_index(actors):
    """label -> record name, for every name and alias in the dataset."""
    index = {}
    for a in actors:
        index.setdefault(norm(a["name"]), a["name"])
        for al in (a.get("aliases") or []):
            index.setdefault(norm(al), a["name"])
    return index


def resolve(slug, row_name, index, actors=None):
    """Which record owns this tracker row? Never returns two answers."""
    if slug in OVERRIDE:
        return OVERRIDE[slug]
    n = norm(row_name)
    if n in index:
        return index[n]
    # a record may carry the tracker's name as one of its aliases
    if actors:
        for a in actors:
            if n in [norm(x) for x in ([a["name"]] + (a.get("aliases") or []))]:
                return a["name"]
    import difflib
    best, score = None, 0.0
    for k, v in index.items():
        if not k:
            continue
        r = difflib.SequenceMatcher(None, k, n).ratio()
        if r > score:
            best, score = v, r
    return best if score >= 0.86 else None
