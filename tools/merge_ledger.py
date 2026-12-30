# -*- coding: utf-8 -*-
"""Shared merge ledger.

Every step that absorbs one record into another writes what it merged here, so
the figure quoted in the caption comes from the pipeline's own counters instead
of a hand-kept number.

The ledger is keyed by the surviving record, so recording the same merge twice
is harmless: the entry is already there.

Usage:  from merge_ledger import record, count
"""
import io, json, os

LEDGER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "merge_ledger.json")


def _load():
    try:
        return json.load(open(LEDGER, encoding="utf-8"))
    except Exception:
        return {}


def record(primary, absorbed):
    """Record that `absorbed` was merged into `primary`."""
    if not absorbed or absorbed == primary:
        return
    data = _load()
    entry = data.setdefault(primary, [])
    if absorbed not in entry:
        entry.append(absorbed)
    with io.open(LEDGER, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1, sort_keys=True)


def count():
    """How many records have been absorbed in total."""
    data = _load()
    return sum(len(v) for v in data.values())


def entries():
    return _load()
