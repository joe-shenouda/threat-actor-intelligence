# -*- coding: utf-8 -*-
"""October 2026 refresh for the Threat Actor Intelligence Platform.

Applies, in order:
  1. record-level refresh patches  (tools/refresh_oct2026.json)
  2. new actor profiles           (tools/new_actors_oct2026.json)
  3. taxonomy + field hygiene passes
Writes intel-data.json and prints an auditable changelog.
"""
import json, re, collections, io, sys

sys.stdout.reconfigure(encoding="utf-8")
DATA = "intel-data.json"

actors = json.load(open(DATA, encoding="utf-8"))
patches = json.load(open("tools/refresh_oct2026.json", encoding="utf-8"))
new_actors = json.load(open("tools/new_actors_oct2026.json", encoding="utf-8"))

by_name = {a["name"]: a for a in actors}
changelog = []

# ---------- 1. refresh patches ----------
applied, missing = [], []
for name, patch in patches.items():
    if name.startswith("_"):
        continue
    if name not in by_name:
        missing.append(name)
        continue
    rec = by_name[name]
    before = {k: rec.get(k) for k in patch if k != "reason"}
    rec.update({k: v for k, v in patch.items() if k != "reason"})
    applied.append((name, before, patch.get("reason", "")))

if missing:
    sys.exit("FATAL: patch targets not found in dataset: %s" % missing)

# ---------- 2. new actors ----------
existing_names = {a["name"].lower() for a in actors}
existing_alias = set()
for a in actors:
    existing_alias.add(a["name"].lower())
    for al in a.get("aliases", []):
        existing_alias.add(al.lower())

added, skipped = [], []
for n in new_actors:
    keys = {n["name"].lower()} | {al.lower() for al in n.get("aliases", [])}
    if keys & existing_alias:
        skipped.append(n["name"])
        continue
    actors.append(n)
    existing_alias |= keys
    added.append(n["name"])

# ---------- 3a. taxonomy normalisation ----------
# Collapse clear singular/plural and synonym duplicates in the `type` field.
TYPE_MAP = {
    "Hacktivist": "Hacktivists",      # singular -> plural (2 records)
    "Nation-State": "APT",           # synonym of the dominant term (1 record)
    "State Actor": "APT",            # synonym of the dominant term (1 record)
    "Cybercrime": "Organized Crime",  # narrower synonym of the dominant term (3 records)
}
retyped = collections.Counter()
for a in actors:
    if a["type"] in TYPE_MAP:
        retyped["%s -> %s" % (a["type"], TYPE_MAP[a["type"]])] += 1
        a["type"] = TYPE_MAP[a["type"]]

# ---------- 3b. origin cleanup ----------
ORIGIN_MAP = {"Other": "Unknown"}
reorigin = 0
for a in actors:
    if a["origin"] in ORIGIN_MAP:
        a["origin"] = ORIGIN_MAP[a["origin"]]
        reorigin += 1

# ---------- 3c. de-duplicate `notable` bullets ----------
def norm(s):
    return re.sub(r"[^a-z0-9 ]", "", s.lower()).strip()

deduped = 0
for a in actors:
    seen, keep = set(), []
    for n in a.get("notable", []):
        k = norm(n)
        if k and k in seen:
            continue
        seen.add(k)
        keep.append(n)
    if len(keep) != len(a.get("notable", [])):
        deduped += len(a["notable"]) - len(keep)
        a["notable"] = keep

# ---------- 3d. month-format consistency ----------
MONTH_FIX = {"June": "Jun", "July": "Jul", "August": "Aug", "September": "Sep"}
month_fixed = 0
for a in actors:
    v = a.get("lastSeen", "")
    m = re.match(r"^([A-Za-z]+)\s+(20\d\d)$", str(v))
    if m and m.group(1) in MONTH_FIX:
        a["lastSeen"] = "%s %s" % (MONTH_FIX[m.group(1)], m.group(2))
        month_fixed += 1

# ---------- 3e. drop empty / placeholder fields ----------
emptied = 0
for a in actors:
    for f in ("targets", "firstSeen"):
        if f in a and (a[f] is None or str(a[f]).strip() == ""):
            del a[f]
            emptied += 1

# ---------- write ----------
with io.open(DATA, "w", encoding="utf-8") as f:
    json.dump(actors, f, ensure_ascii=False, indent=2)
    f.write("\n")

# ---------- changelog ----------
print("=" * 72)
print("OCTOBER 2026 INTEL REFRESH - CHANGELOG")
print("=" * 72)
print("Records: %d -> %d  (+%d)" % (len(actors) - len(added), len(actors), len(added)))
print()
print("-- REFRESHED %d EXISTING RECORDS --" % len(applied))
for name, before, reason in applied:
    changed = [k for k in before if before[k] != by_name[name].get(k)]
    print("  * %-22s [%s]" % (name, ", ".join(changed)))
    print("      %s" % reason)
print()
print("-- ADDED %d NEW PROFILES --" % len(added))
for n in added:
    a = next(x for x in actors if x["name"] == n)
    print("  + %-30s %-18s %-8s %s" % (n, a["type"], a["origin"], a["lastSeen"]))
if skipped:
    print("  ! skipped (already present): %s" % ", ".join(skipped))
print()
print("-- HYGIENE --")
for k, v in sorted(retyped.items()):
    print("  type  %-32s %d record(s)" % (k, v))
print("  origin 'Other' -> 'Unknown'                  %d record(s)" % reorigin)
print("  near-duplicate notable bullets removed       %d bullet(s)" % deduped)
print("  month labels normalised                      %d field(s)" % month_fixed)
print("  empty placeholder fields dropped             %d field(s)" % emptied)
print()
t = collections.Counter(a["type"] for a in actors)
print("Type taxonomy: %d -> %d distinct values" % (16, len(t)))
for k, v in t.most_common():
    print("   %-24s %d" % (k, v))
