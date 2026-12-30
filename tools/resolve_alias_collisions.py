# -*- coding: utf-8 -*-
"""Resolve alias collisions across the threat-actor dataset.

The November research pass surfaced a large number of profiles that are the
SAME operation under two vendor labels, and a second class where one profile
claimed another profile's name or a well-known alias outright.

Two rules, in order:

  1. MERGE - a curated map of profiles that are one operation, merged into the
     richer record (union of aliases, notable bullets and sources, highest
     incident count, most recent last-seen date, longest summary).
  2. OWNERSHIP - for any alias still claimed by more than one record, the owner
     is the record whose NAME is that alias; failing that, the record with the
     richest profile. The alias is removed from every other claimant.

Idempotent: a second run finds no collisions and changes nothing.

Run from the project root:  python tools/resolve_alias_collisions.py
"""
import io, json, os, re, sys, collections

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import merge_ledger

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
DATA = "intel-data.json"

# primary record  <-  records that are the same operation
MERGE = {
    "APT29": ["Nobelium"],
    "Salt Typhoon": ["FamousSparrow"],
    "DEV-0228": ["Tortoiseshell"],
    "APT35": ["Lucky Cat", "Cutting Kitten"],
    "APT39": ["Equation Group", "Cadelle"],
    "ALPHV": ["Gold Blazer"],
    "Lazarus Group": ["Dangerous Password"],
    "TA551": ["UNC2374"],
    "Gold Village": ["Tunnel Spider", "DEV-0216"],
    "Mustang Panda": ["LuminousMoth", "PKPLUG", "RedDelta"],
    "HomeLand Justice": ["MalKamak"],
    "Flying Kitten": ["Rocket Kitten"],
    "APT30": ["Lotus Blossom"],
    "Gold Aztec": ["Cobalt Aztec"],
    "Lockean": ["TA577"],
    "Fishing Elephant": ["Outrider Tiger"],
    "RedJuliett": ["Flax Typhoon"],
    "Conti": ["UNC2053"],
    "3AM": ["3AM Group"],
    "Chimera": ["Temper Panda"],
    "FIN7": ["Gold Waterfall"],
    "APT21": ["Hammer Panda"],
    "APT31": ["Hurricaine Panda"],
    "UAC-0100": ["Xaknet"],
    "Chaos": ["Royal Spider"],
    "APT37": ["TA427"],
}

MONTH_RANK = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
              "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
              "January": 1, "February": 2, "March": 3, "April": 4, "May": 5,
              "June": 6, "July": 7, "August": 8, "September": 9, "October": 10,
              "November": 11, "December": 12}


def seen_score(v):
    v = str(v or "")
    m = re.match(r"([A-Za-z]+)\.?\s+(20\d{2})", v)
    if m and m.group(1) in MONTH_RANK:
        return int(m.group(2)) * 12 + MONTH_RANK[m.group(1)]
    m = re.search(r"(20\d{2})", v)
    return int(m.group(1)) * 12 if m else 0


def merge_list(old, new):
    out, seen = [], set()
    for x in list(new or []) + list(old or []):
        x = (x or "").strip()
        k = x.lower()
        if x and k not in seen:
            seen.add(k)
            out.append(x)
    return out


def richness(a):
    return (len(a.get("sources") or []), len(a.get("summary") or ""), a.get("incidents", 0))


actors = json.load(open(DATA, encoding="utf-8"))
by_name = {a["name"]: a for a in actors}

# ---------- 1. merges ----------
merged = []
for primary, absorbed in MERGE.items():
    if primary not in by_name:
        for _n in absorbed:
            merge_ledger.record(primary, _n)
        continue
    p = by_name[primary]
    for name in absorbed:
        if name not in by_name:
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
        merged.append((primary, name))
        merge_ledger.record(primary, name)

# ---------- 2. alias ownership ----------
claims = collections.defaultdict(list)
for a in actors:
    for al in [a["name"]] + a.get("aliases", []):
        k = (al or "").strip().lower()
        if k:
            claims[k].append(a)

dropped = []
for k, claimants in sorted(claims.items()):
    # a record is appended once per alias it holds, so the same record can appear
    # more than once (its own name is usually also in its alias list)
    claimants = list({id(c): c for c in claimants}.values())
    names = {c["name"] for c in claimants}
    if len(names) < 2:
        continue
    named = [c for c in claimants if c["name"].strip().lower() == k]
    if named:
        owner = named[0]
    else:
        owner = max(claimants, key=richness)
    for c in claimants:
        if c["name"] == owner["name"]:
            continue
        before = len(c.get("aliases", []))
        c["aliases"] = [x for x in c.get("aliases", []) if (x or "").strip().lower() != k]
        if len(c["aliases"]) != before:
            dropped.append((k, owner["name"], c["name"]))

# every record's own name stays discoverable
for a in actors:
    if a["name"] not in a.get("aliases", []):
        a["aliases"] = [a["name"]] + a.get("aliases", [])

with io.open(DATA + ".tmp", "w", encoding="utf-8") as f:
    json.dump(actors, f, ensure_ascii=False, indent=2)
    f.write(chr(10))
os.replace(DATA + ".tmp", DATA)

print("NOVEMBER 2026 ALIAS COLLISION RESOLVER")
print("=" * 64)
# the merge count lives in the shared ledger; there is no hand-kept counter
merged_total = merge_ledger.count()

print("records: %d" % len(actors))
print()
print("MERGED (%d this run, %d for the round):" % (len(merged), merged_total))
for p, r in merged:
    print("   %-24s <- %s" % (p, r))
print()
print("ALIASES REASSIGNED (%d):" % len(dropped))
for k, owner, other in dropped[:40]:
    print("   %-22s kept on %-22s (dropped from %s)" % (k, owner, other))
if len(dropped) > 40:
    print("   ... and %d more" % (len(dropped) - 40))