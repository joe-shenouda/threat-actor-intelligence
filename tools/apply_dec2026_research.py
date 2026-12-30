# -*- coding: utf-8 -*-
"""Apply the December 2026 research patch to intel-data.json.

Adds the new operations in tools/new_actors_dec2026.json (if not already
present) and merges tools/updates_existing_dec2026.json into the existing
records. Idempotent: a second run leaves the dataset byte-identical.

Run from the project root:  python tools/apply_dec2026_research.py
"""
import io, json, os, sys

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
DATA = "intel-data.json"
NEW = os.path.join("tools", "new_actors_dec2026.json")
UPD = os.path.join("tools", "updates_existing_dec2026.json")

actors = json.load(open(DATA, encoding="utf-8"))
by_name = {a["name"]: a for a in actors}
ids = {a["id"] for a in actors}

new_actors = json.load(open(NEW, encoding="utf-8"))
updates = json.load(open(UPD, encoding="utf-8"))

added, skipped = [], []
for rec in new_actors:
    if rec["name"] in by_name:
        skipped.append(rec["name"])
        continue
    if rec["id"] in ids:
        sys.exit("FATAL: new actor id collision: %s" % rec["id"])
    if rec["name"] not in rec.get("aliases", []):
        rec["aliases"] = [rec["name"]] + list(rec.get("aliases", []))
    actors.append(rec)
    by_name[rec["name"]] = rec
    ids.add(rec["id"])
    added.append(rec["name"])

missing, patched = [], 0
for name, p in updates.items():
    rec = by_name.get(name)
    if rec is None:
        missing.append(name)
        continue
    before = json.dumps(rec, sort_keys=True, ensure_ascii=False)
    for k in ("summary", "status", "lastSeen", "lastSeenPrecision", "incidents",
              "targets", "firstSeen", "sophistication", "origin"):
        if k in p:
            rec[k] = p[k]
    if "setNotable" in p:
        rec["notable"] = list(p["setNotable"])
    if "addNotable" in p:
        for b in p["addNotable"]:
            if b not in rec.get("notable", []):
                rec.setdefault("notable", []).append(b)
    if "addAliases" in p:
        low = {x.lower() for x in rec.get("aliases", [])}
        for al in p["addAliases"]:
            if al.lower() not in low:
                rec.setdefault("aliases", []).append(al)
                low.add(al.lower())
    if "addSources" in p:
        for u in p["addSources"]:
            if u not in rec.get("sources", []):
                rec.setdefault("sources", []).append(u)
    if json.dumps(rec, sort_keys=True, ensure_ascii=False) != before:
        patched += 1

if missing:
    sys.exit("FATAL: update target(s) not found: %s" % ", ".join(missing))

with io.open(DATA + ".tmp", "w", encoding="utf-8") as f:
    json.dump(actors, f, ensure_ascii=False, indent=2)
    f.write("\n")
os.replace(DATA + ".tmp", DATA)

print("DECEMBER 2026 RESEARCH PATCH")
print("=" * 64)
print("new actors added    : %d  (%s)" % (len(added), ", ".join(added[:8]) + ("..." if len(added) > 8 else "")))
print("new actors already  : %d" % len(skipped))
print("existing patched    : %d of %d" % (patched, len(updates)))
print("records now         : %d" % len(actors))
