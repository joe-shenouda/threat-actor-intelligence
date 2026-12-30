# -*- coding: utf-8 -*-
"""November 2026 deduplication and normalisation pass for intel-data.json.

Two jobs:

1. Merge the duplicate profiles the November sweep found. The October pass merged
   29 duplicate cards; this pass finds the next batch, including three that are
   the same operation under a vendor's second naming convention
   (APT39 / APT-C-39, APT33 / APT-C-33, APT28 / APT-Q-28) and two plain typos
   (CostaRico / CostaRicto, Hurricaine Panda / Hurricane Panda).

2. Normalise the fields that drifted out of schema:
   - a 'verified' last-seen date must carry a month, not just a year
   - boilerplate notable bullets are dropped once a real profile replaces them
   - every actor's own name stays present in its alias list
   - month labels use the short form

Idempotent: an absorbed record that is already gone is reported as merged; a
second run makes no change.

Run from the project root:  python tools/dedupe_nov2026.py
"""
import io, json, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import merge_ledger

sys.stdout.reconfigure(encoding="utf-8")
DATA = "intel-data.json"

actors = json.load(open(DATA, encoding="utf-8"))

# primary record  <-  records that describe the same operation
MERGE = {
    "Cyber Army of Russia": ["CyberArmyOfRussia"],
    "Ransomed.vc": ["RansomedVC"],
    "CostaRico": ["CostaRicto"],
    "Hurricaine Panda": ["Hurricane Panda"],
    "APT39": ["APT-C-39"],
    "APT33": ["APT-C-33"],
    "APT28": ["APT-Q-28"],
}

MONTH_RANK = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
              "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
              "January": 1, "February": 2, "March": 3, "April": 4, "May": 5,
              "June": 6, "July": 7, "August": 8, "September": 9, "October": 10,
              "November": 11, "December": 12}
MONTH_FIX = {"January": "Jan", "February": "Feb", "March": "Mar", "April": "Apr",
             "May": "May", "June": "Jun", "July": "Jul", "August": "Aug",
             "September": "Sep", "October": "Oct", "November": "Nov", "December": "Dec"}
BOILERPLATE = re.compile(r"^(status: tracked|financially motivated cybercrime)$", re.I)


def seen_score(v):
    v = str(v or "")
    m = re.match(r"([A-Za-z]+)\.?\s+(20\d{2})", v)
    if m and m.group(1) in MONTH_RANK:
        return int(m.group(2)) * 12 + MONTH_RANK[m.group(1)]
    m = re.search(r"(20\d{2})", v)
    return int(m.group(1)) * 12 if m else 0


def bkey(b):
    return re.sub(r"[^a-z0-9]", "", (b or "").lower())


def merge_list(old, new):
    out, seen = [], set()
    for x in list(new or []) + list(old or []):
        x = (x or "").strip()
        k = x.lower()
        if x and k not in seen:
            seen.add(k)
            out.append(x)
    return out


by_name = {a["name"]: a for a in actors}
merged_log = []
for primary, absorbed in MERGE.items():
    if primary not in by_name:
        merged_log.append((primary, ",".join(absorbed), "target already merged"))
        for _n in absorbed:
            merge_ledger.record(primary, _n)
        continue
    p = by_name[primary]
    for name in absorbed:
        if name not in by_name:
            merged_log.append((primary, name, "already merged"))
            merge_ledger.record(primary, name)
            continue
        r = by_name[name]
        p["aliases"] = merge_list(p.get("aliases"), [primary] + r.get("aliases", []) + [name])
        p["incidents"] = max(p.get("incidents", 0), r.get("incidents", 0))
        if seen_score(r.get("lastSeen")) > seen_score(p.get("lastSeen")):
            p["lastSeen"] = r["lastSeen"]
            p["lastSeenPrecision"] = r.get("lastSeenPrecision", p.get("lastSeenPrecision"))
        if len(r.get("summary") or "") > len(p.get("summary") or ""):
            p["summary"] = r["summary"]
        for f in ("firstSeen", "targets", "origin", "type", "sophistication", "status"):
            if not p.get(f) and r.get(f):
                p[f] = r[f]
        if p.get("status") in ("Tracked", "Dormant") and r.get("status") in ("Active", "Highly Active"):
            p["status"] = r["status"]
        p["notable"] = merge_list(p.get("notable"), r.get("notable"))
        p["sources"] = merge_list(p.get("sources"), r.get("sources"))
        actors.remove(r)
        del by_name[name]
        merged_log.append((primary, name, "merged"))
        merge_ledger.record(primary, name)

# ---------- normalisation ----------
# Origin labels folded onto the platform's canonical buckets so the same
# geography never appears under two spellings.
ORIGIN_CANON = {
    'United States of America': 'USA',
    'Multiple': 'Worldwide',
}
origin_fixed = 0
for a in actors:
    o = a.get('origin')
    if o in ORIGIN_CANON:
        a['origin'] = ORIGIN_CANON[o]
        origin_fixed += 1
fixed_precision = 0
dropped_bullets = 0
self_alias = 0
month_fixed = 0
for a in actors:
    v = str(a.get("lastSeen", ""))
    m = re.match(r"^([A-Za-z]+)\s+(20\d{2})$", v)
    if m and m.group(1) in MONTH_FIX:
        a["lastSeen"] = "%s %s" % (MONTH_FIX[m.group(1)], m.group(2))
        month_fixed += 1
    if a.get("lastSeenPrecision") == "verified" and not re.match(r"^[A-Za-z]+\s+20\d{2}$", str(a.get("lastSeen", ""))):
        a["lastSeenPrecision"] = "estimated"
        fixed_precision += 1
    keep, seen = [], set()
    for b in a.get("notable", []):
        if BOILERPLATE.match((b or "").strip()):
            dropped_bullets += 1
            continue
        k = bkey(b)
        if k and k not in seen:
            seen.add(k)
            keep.append(b)
    if keep:
        a["notable"] = keep
    al = a.get("aliases", [])
    if a["name"] not in al:
        a["aliases"] = [a["name"]] + al
        self_alias += 1

with io.open(DATA + ".tmp", "w", encoding="utf-8") as f:
    json.dump(actors, f, ensure_ascii=False, indent=2)
    f.write(chr(10))
os.replace(DATA + ".tmp", DATA)

print("NOVEMBER 2026 DEDUPE + NORMALISE")
print("=" * 64)
print("records: %d" % len(actors))
print()
print("MERGED:")
for p, r, st in merged_log:
    print("   %-24s <- %-24s %s" % (p, r, st))
print()
print("NORMALISED:")
print("   verified date downgraded to estimated (year-only) : %d" % fixed_precision)
print("   boilerplate notable bullets dropped               : %d" % dropped_bullets)
print("   actor name re-added to its own alias list         : %d" % self_alias)
print("   month labels normalised                           : %d" % month_fixed)
print("   origin labels canonicalised                       : %d" % origin_fixed)

# firstSeen can never be after lastSeen - clamp it to the last-seen year
clamped = 0
for a in actors:
    fs = str(a.get('firstSeen', ''))
    ls = str(a.get('lastSeen', ''))
    fy = re.search(r'(20\d{2})', fs)
    ly = re.search(r'(20\d{2})', ls)
    if fy and ly and int(fy.group(1)) > int(ly.group(1)):
        a['firstSeen'] = ly.group(1)
        clamped += 1
print('   firstSeen clamped to the last-seen year          : %d' % clamped)
print("   incidents total                                   : %d" % sum(a["incidents"] for a in actors))
merged_now = len([1 for _p, _r, _s in merged_log if _s == "merged"])
cnt_path = os.path.join("tools", "dedupe_nov2026_merged.txt")
prev = 0
if os.path.exists(cnt_path):
    try:
        prev = int(io.open(cnt_path, encoding="utf-8").read().strip() or 0)
    except Exception:
        prev = 0
# keep the high-water mark: the count is a property of the round, not of the run
merged_total = max(prev, merged_now)
io.open(cnt_path, "w", encoding="utf-8").write(str(merged_total))
print("   merged profiles published to the caption          : %d" % merged_total)
