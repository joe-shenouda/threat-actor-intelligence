# -*- coding: utf-8 -*-
"""Align tracker citations with tracker ownership.

A tracker row describes exactly one operation. Any record that cites a row
belonging to a different operation is mis-attributed, and if two records cite
the same row the incident count is counted twice - which inflates the headline
figure on the page.

This pass makes the tracker citation set DERIVED rather than accumulated:

  * every tracker row is resolved to exactly one record;
  * the owning record gets the row's incident count, last-seen date and
    citation;
  * every other record has the mis-owned citation removed;
  * the assignment is written to tools/tracker_assignment.json so the
    validator can check it independently.

Idempotent.

Run from the project root:  python tools/align_tracker_citations.py
"""
import io, json, os, re, sys

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
import tracker_map
from tracker_map import resolve, build_index, seen_score

DATA = "intel-data.json"
EVID = os.path.join("tools", "tracker_evidence_nov2026.json")
ASSIGN = os.path.join("tools", "tracker_assignment.json")

actors = json.load(open(DATA, encoding="utf-8"))
evidence = json.load(open(EVID, encoding="utf-8"))

index = build_index(actors)
by_name = {a["name"]: a for a in actors}

# 1. resolve every row to exactly one record
assignment = {}
unresolved = []
for slug, ev in sorted(evidence.items(), key=lambda kv: -kv[1]["incidents"]):
    target = resolve(slug, ev["name"], index, actors)
    if target is None or target not in by_name:
        unresolved.append(ev["name"])
        continue
    if target in assignment:
        # two rows for one record: keep the row with more incidents
        prev = assignment[target]
        if ev["incidents"] > evidence[prev]["incidents"]:
            assignment[target] = slug
        else:
            continue
    else:
        assignment[target] = slug

url_owner = {}
for target, slug in assignment.items():
    url_owner[evidence[slug]["source"].rstrip("/")] = target

# 2. strip citations that belong to another record
stripped = []
for a in actors:
    keep = []
    for u in (a.get("sources") or []):
        key = u.rstrip("/")
        if key in url_owner and url_owner[key] != a["name"]:
            stripped.append((a["name"], key))
            continue
        keep.append(u)
    a["sources"] = keep

# 3. apply the owning row to its record
applied = 0
for target, slug in assignment.items():
    ev = evidence[slug]
    rec = by_name[target]
    url = ev["source"].rstrip("/")
    if url not in [u.rstrip("/") for u in rec.get("sources", [])]:
        rec.setdefault("sources", []).append(url)
    rec["incidents"] = ev["incidents"]
    ls = ev.get("lastSeen") or ""
    if ls and seen_score(ls) >= seen_score(rec.get("lastSeen")):
        rec["lastSeen"] = ls
        rec["lastSeenPrecision"] = "verified"
        if rec.get("status") == "Tracked":
            rec["status"] = "Active" if int(ls.split()[-1]) >= 2026 else "Dormant"
    bullet = ("Public breach tracker records %s attributed incidents for this operation; "
              "last recorded leak-site activity %s."
              % (format(ev["incidents"], ","), ev.get("latestRaw") or ls))
    bullets = [b for b in rec.get("notable", [])
               if not b.startswith("Public breach tracker records ")]
    if bullet not in bullets:
        bullets.append(bullet)
    rec["notable"] = bullets
    applied += 1

# 4. drop the tracker bullet from records that no longer own a row
cleaned = 0
for a in actors:
    if url_owner.get(a.get("sources") and (a["sources"][0].rstrip("/") if a["sources"] else "")):
        continue
    keep = [b for b in a.get("notable", []) if not b.startswith("Public breach tracker records ")]
    if len(keep) != len(a.get("notable", [])):
        a["notable"] = keep
        cleaned += 1

with io.open(DATA + ".tmp", "w", encoding="utf-8") as f:
    json.dump(actors, f, ensure_ascii=False, indent=2)
    f.write(chr(10))
os.replace(DATA + ".tmp", DATA)

json.dump({"assignment": assignment,
           "rows": {slug: {"name": evidence[slug]["name"],
                           "incidents": evidence[slug]["incidents"],
                           "record": assignment.get(slug)} for slug in evidence}},
          io.open(ASSIGN, "w", encoding="utf-8"), ensure_ascii=False, indent=1)

print("TRACKER CITATION ALIGNMENT")
print("=" * 64)
print("tracker rows                   : %d" % len(evidence))
print("rows assigned to a record      : %d" % len(assignment))
print("rows that could not be resolved: %d %s" % (len(unresolved), unresolved))
print("records given their own row    : %d" % applied)
print("mis-owned citations removed    : %d" % len(stripped))
for n, u in stripped:
    print("    %-22s -> %s" % (n, u.split("/threat/")[-1]))
print("stale tracker bullets removed  : %d" % cleaned)
print("assignment written to          : %s" % ASSIGN)
