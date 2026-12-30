# -*- coding: utf-8 -*-
"""Rewrite the figures quoted on the page from the dataset - every run.

The page quotes counts (actors, sources, headline figures). If those numbers
live in a block that is only inserted once, they go stale the moment the
dataset changes and no gate notices, because the file is perfectly stable.
This script therefore rewrites the block from the data on every run, anchored
on stable markers rather than on the previous text.

Run from the project root:  python tools/refresh_page_figures.py
"""
import io, json, os, re, sys

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)

P = "index.html"
html = io.open(P, encoding="utf-8").read()
actors = json.load(open("intel-data.json", encoding="utf-8"))

N = len(actors)
INC = sum(a["incidents"] for a in actors)
TYPES = len({a["type"] for a in actors})
ORIGINS = len({a["origin"] for a in actors})
PIVOT = ("attack.mitre.org/search/", "malpedia.caad.fkie.fraunhofer.de/search")


def primary_sources(a):
    src = a.get("sources") or []
    return [s for s in src if not any(p in s for p in PIVOT)]


WITH_SRC = sum(1 for a in actors if primary_sources(a))


def fmt(n):
    return format(n, ",")


METHOD = (
    '<li>Incident counts are tracked / observed figures, not exhaustive victim totals. '
    'For ransomware and extortion operations they are taken from a single public '
    'breach tracker and re-checked each month; for other actor classes they are '
    'analyst tallies.</li>'
    '<li>Every profile links the reporting it was built from. ' + fmt(WITH_SRC) +
    ' of ' + fmt(N) + ' actors currently carry cited sources.</li>'
)
FSTART = '<li>Incident counts are tracked / observed figures'
FEND = 'actors currently carry cited sources.</li>'

i = html.find(FSTART)
j = html.find(FEND, i)
if i < 0 or j < 0:
    sys.exit("FATAL: footer methodology markers missing")
html = html[:i] + METHOD + html[j + len(FEND):]

# The hero paragraph is rewritten by tools/update_nov2026_content.py,
# which owns that block. This script owns the footer figures.

tmp = P + '.tmp'
io.open(tmp, 'w', encoding='utf-8', newline='').write(html)
os.replace(tmp, P)

print("PAGE FIGURES REFRESHED")
print("=" * 64)
print("actors %s | types %d | origins %d | incidents %s" % (fmt(N), TYPES, ORIGINS, fmt(INC)))
print("actors with a primary citation: %s of %s" % (fmt(WITH_SRC), fmt(N)))
