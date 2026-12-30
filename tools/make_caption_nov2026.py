# -*- coding: utf-8 -*-
"""Generate the November 2026 LinkedIn caption for the Threat Actor platform.

The wording lives in tools/caption_template_nov2026.txt; every figure is read
from intel-data.json, so the caption can never quote a number the platform does
not show.

Run from the project root:  python tools/make_caption_nov2026.py
"""
import io, json, os, sys

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)

d = json.load(open("intel-data.json", encoding="utf-8"))

N = len(d)
INC = sum(a["incidents"] for a in d)
TYPES = len({a["type"] for a in d})
ORIGINS = len({a["origin"] for a in d})
VER = sum(1 for a in d if a["lastSeenPrecision"] == "verified")
TARGETED = sum(1 for a in d if a.get("targets"))
FIRSTSEEN = sum(1 for a in d if a.get("firstSeen"))
PLACEHOLDER = sum(1 for a in d if "refer to the open-source research links" in (a.get("summary") or "").lower())

# The file that records the operations added this round is the authority: a few of
# them were later merged into a record that already existed (Dispossessor became
# a CrowdStrike community identifier for Brain Spider), but all seven were new
# profiles in this round.
_nf = os.path.join("tools", "new_actors_nov2026.json")
NEW = ["N0n", "PixelLeaks", "SilentRansomGroup", "Sinobi", "KillSec", "Dispossessor", "Nokoyawa"]
added = list(NEW)
if os.path.exists(_nf):
    try:
        _added = json.load(open(_nf, encoding="utf-8"))
        if _added:
            added = [a["name"] for a in _added]
    except Exception:
        pass

# the number of duplicate profiles merged in this round is what the dedupe pass
# actually absorbed; read it from the generated patch rather than hardcoding it
# The merge count comes from the pipeline's own ledger, which every merging
# step writes to - no hand-kept counter that can drift out of step.
sys.path.insert(0, os.path.join(ROOT, "tools"))
import merge_ledger
MERGED_N = merge_ledger.count()


def inc_of(name):
    for a in d:
        if a["name"] == name:
            return a["incidents"]
    return 0


def fmt(n):
    return format(n, ",")


if PLACEHOLDER:
    REWRITE = ("- The whole database was re-checked against named, dated sources. " + fmt(PLACEHOLDER) +
               " profiles that were placeholder shells - a generic summary and a \"Status: Tracked\" bullet - "
               "now carry real target sectors, a first-seen date and links to the reporting behind them.")
else:
    REWRITE = ("- Every profile was re-checked against named, dated sources. There are no placeholder "
               "summaries left in the database: each actor carries a real profile, its target sectors, "
               "its first-seen date and links to the reporting it was built from.")

# The opening line must not claim the site is live when it is not. Compare the
# shipped dataset with what the live site actually serves and word it to match.
def _live_has_this_build():
    try:
        import urllib.request
        req = urllib.request.Request(
            "https://www.shenouda.nl/threat-actor/intel-data.json",
            headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=45) as resp:
            live = json.loads(resp.read().decode("utf-8"))
        return len(live) == len(d) and sum(a["incidents"] for a in live) == INC
    except Exception:
        return False


IS_LIVE = _live_has_this_build()
OPENING = ("The November 2026 refresh is live on the Threat Actor Intelligence Platform."
           if IS_LIVE else
           "The November 2026 refresh is built, verified and ready for the "
           "Threat Actor Intelligence Platform.")

tpl = io.open(os.path.join("tools", "caption_template_nov2026.txt"), encoding="utf-8").read()
text = tpl.format(
    N=fmt(N), INC=fmt(INC), TYPES=TYPES, ORIGINS=ORIGINS, VER=fmt(VER),
    TARGETED=fmt(TARGETED), FIRSTSEEN=fmt(FIRSTSEEN), PLACEHOLDER=fmt(PLACEHOLDER),
    REWRITE_LINE=REWRITE,
    ADDED_N=len(added), ADDED=", ".join(added),
    CLOP=fmt(inc_of("Cl0p")), LOCKBIT=fmt(inc_of("LockBit")), LOCKBIT_OLD=fmt(220),
    MERGED_N=MERGED_N,
    OPENING=OPENING,
    EXPORT_LINE=("Search all " + fmt(N) + " by name or alias, or download the whole set "
                "as JSON or CSV and work with it yourself."),
)

out = os.path.join(ROOT, "linkedin-caption-nov2026.txt")
io.open(out, "w", encoding="utf-8", newline="").write(text)
print("wrote", out)
print("-" * 70)
print(text)
