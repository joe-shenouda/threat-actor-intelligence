# -*- coding: utf-8 -*-
"""December 2026 ransomware tracker refresh for intel-data.json.

Rebuilds the incident counts and last-seen dates of every ransomware/extortion
operation covered by the GalaxyWarden public breach tracker from the
December sweep in tools/tracker_evidence_dec2026.json.

Rules (same as the November pass):
  * incidents   <- tracker figure
  * lastSeen    <- tracker date, only ever moved FORWARD, precision verified
  * status      <- a generic 'Tracked' is promoted; explicit statuses are kept
  * the single tracker bullet is replaced in place, never duplicated
  * the tracker citation is added to sources once

Two rows are deliberately NOT mapped:
  * leakeddata  - the same operation as silentransomgroup (its LeakedData DLS)
  * babuk2      - an impersonation blog, not a distinct ransomware operation
and the meow/hive rows are left alone because their stored profiles use a
different, more recent source for activity dates.

Idempotent. Run from the project root: python tools/dec2026_tracker_refresh.py
"""
import io, json, os, re, sys

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
sys.path.insert(0, os.path.join(ROOT, "tools"))
from tracker_map import resolve, build_index, seen_score  # noqa: E402

DATA = "intel-data.json"
EVID = os.path.join("tools", "tracker_evidence_dec2026.json")
NOV_EVID = os.path.join("tools", "tracker_evidence_nov2026.json")
SUMMARY = os.path.join("tools", "dec2026_summary.json")

SKIP = {"leakeddata", "babuk2", "meow", "hive"}
MANUAL = {"monti": "Monti Gang"}
BULLET_PREFIX = "Public breach tracker records "

actors = json.load(open(DATA, encoding="utf-8"))
evidence = json.load(open(EVID, encoding="utf-8"))
nov_evidence = json.load(open(NOV_EVID, encoding="utf-8"))
by_name = {a["name"]: a for a in actors}
index = build_index(actors)

resolved, unresolved, claimed = {}, [], {}
for slug, ev in sorted(evidence.items()):
    if slug in SKIP:
        continue
    target = MANUAL.get(slug) or resolve(slug, ev["name"], index, actors)
    if target not in by_name:
        unresolved.append((slug, ev["name"], target))
        continue
    if target in claimed:
        # two tracker rows for one operation (e.g. gunra / gunraransomware):
        # keep the row with the higher count, exactly as the November pass did
        old_slug, old_ev = resolved[target]
        if int(ev["incidents"]) <= int(old_ev["incidents"]):
            continue
        print("note: %s supersedes %s for %s" % (slug, old_slug, target))
        del resolved[target]
    claimed[target] = slug
    resolved[target] = (slug, ev)

if unresolved:
    sys.exit("FATAL: unresolved tracker rows: %s" % unresolved)

changed = 0
changed_existing, unchanged = [], []
for target, (slug, ev) in resolved.items():
    rec = by_name[target]
    before = json.dumps(rec, sort_keys=True, ensure_ascii=False)
    rec["incidents"] = int(ev["incidents"])
    new_sc = seen_score(ev.get("lastSeen"))
    old_sc = seen_score(rec.get("lastSeen"))
    if new_sc and new_sc >= old_sc:
        rec["lastSeen"] = ev["lastSeen"]
        rec["lastSeenPrecision"] = "verified"
        if rec.get("status") == "Tracked":
            rec["status"] = "Active" if int(str(ev["lastSeen"]).split()[-1]) >= 2026 else "Dormant"
    bullet = BULLET_PREFIX + format(int(ev["incidents"]), ",") + \
             " attributed incidents for this operation; last recorded leak-site activity " + \
             (ev.get("latestRaw") or ev.get("lastSeen")) + "."
    notable = list(rec.get("notable") or [])
    hits = [i for i, b in enumerate(notable) if str(b).startswith(BULLET_PREFIX)]
    if hits:
        notable[hits[0]] = bullet
        for i in reversed(hits[1:]):
            del notable[i]
    else:
        notable.append(bullet)
    rec["notable"] = notable
    srcs = list(rec.get("sources") or [])
    if ev["source"] not in srcs:
        srcs.append(ev["source"])
    rec["sources"] = srcs
    if json.dumps(rec, sort_keys=True, ensure_ascii=False) != before:
        changed += 1
        if target in nov_evidence or target in ("Bavacai", "Monti Gang", "Riddle Spider"):
            changed_existing.append(target)
        else:
            unchanged.append(target)

with io.open(DATA + ".tmp", "w", encoding="utf-8") as f:
    json.dump(actors, f, ensure_ascii=False, indent=2)
    f.write("\n")
os.replace(DATA + ".tmp", DATA)

# existing = records that already existed before December (present in the
# pre-December backup) - used by the page copy.
try:
    pre = json.load(open("intel-data.backup-dec2026.json", encoding="utf-8"))
    pre_by = {a["name"]: a for a in pre}
except Exception:
    pre_by = {}
pre_names = set(pre_by)
existing_tracked = sorted(t for t in resolved if t in pre_names)
new_tracked = sorted(t for t in resolved if pre_names and t not in pre_names)
nov_changed = sorted(t for t in existing_tracked
                     if pre_by[t]["incidents"] != by_name[t]["incidents"]
                     or pre_by[t]["lastSeen"] != by_name[t]["lastSeen"])
summary = {
    "tracker_rows_mapped": len(resolved),
    "existing_tracked": len(existing_tracked),
    "new_tracked": len(new_tracked),
    "existing_rebased": len(nov_changed),
    "existing_rebased_names": nov_changed,
    "changed_records": changed,
    "total_incidents": sum(a["incidents"] for a in actors),
    "records": len(actors),
    "verified": sum(1 for a in actors if a["lastSeenPrecision"] == "verified"),
}
json.dump(summary, io.open(SUMMARY, "w", encoding="utf-8"), ensure_ascii=False, indent=1)

print("DECEMBER 2026 TRACKER REFRESH")
print("=" * 64)
print("evidence rows        : %d" % len(evidence))
print("mapped to records    : %d (skipped: %s)" % (len(resolved), ", ".join(sorted(SKIP))))
print("records changed      : %d" % changed)
print("existing re-based    : %d" % len(nov_changed))
print("  " + ", ".join(nov_changed))
print("new tracked actors   : %d" % len(new_tracked))
print("total incidents now  : %d" % summary["total_incidents"])
print("verified last-seen   : %d" % summary["verified"])
