# -*- coding: utf-8 -*-
"""Schema + integrity validation for intel-data.json."""
import json, re, collections, sys
sys.stdout.reconfigure(encoding="utf-8")

actors = json.load(open("intel-data.json", encoding="utf-8"))
errors, warns = [], []

REQUIRED = ["id", "name", "aliases", "origin", "type", "sophistication",
            "incidents", "status", "summary", "notable", "lastSeen", "lastSeenPrecision"]
VALID_SOPH = {"High", "Mid", "Low", "Unknown"}
VALID_PREC = {"verified", "estimated"}
VALID_STATUS = {"Highly Active", "Active", "Disrupted", "Dormant", "Defunct", "Tracked"}

# --- structural ---
ids = [a["id"] for a in actors]
names = [a["name"] for a in actors]
for f in REQUIRED:
    missing = [a.get("name", "?") for a in actors if f not in a]
    if missing:
        errors.append("missing field '%s' on: %s" % (f, missing[:5]))

dupes = [k for k, v in collections.Counter(ids).items() if v > 1]
if dupes:
    errors.append("duplicate ids: %s" % dupes)
dupn = [k for k, v in collections.Counter(names).items() if v > 1]
if dupn:
    errors.append("duplicate names: %s" % dupn)

# --- value domains ---
for a in actors:
    n = a.get("name", "?")
    if a.get("sophistication") not in VALID_SOPH:
        errors.append("%s: bad sophistication %r" % (n, a.get("sophistication")))
    if a.get("lastSeenPrecision") not in VALID_PREC:
        errors.append("%s: bad lastSeenPrecision %r" % (n, a.get("lastSeenPrecision")))
    if a.get("status") not in VALID_STATUS:
        errors.append("%s: bad status %r" % (n, a.get("status")))
    if not isinstance(a.get("incidents"), int) or a["incidents"] < 0:
        errors.append("%s: bad incidents %r" % (n, a.get("incidents")))
    if not isinstance(a.get("aliases"), list) or not a.get("aliases"):
        errors.append("%s: aliases must be a non-empty list" % n)
    elif n not in a["aliases"]:
        warns.append("%s: name not present in its own alias list" % n)
    if not isinstance(a.get("notable"), list) or not a.get("notable"):
        errors.append("%s: notable must be a non-empty list" % n)
    for k in ("summary",):
        if not isinstance(a.get(k), str) or len(a[k].strip()) < 40:
            errors.append("%s: %s too short/empty" % (n, k))

# --- lastSeen parseable by the site's MONTH_RANK logic ---
MONTH_RANK = {"Jan":1,"January":1,"Feb":2,"February":2,"Mar":3,"March":3,"Apr":4,"April":4,
              "May":5,"Jun":6,"June":6,"Jul":7,"July":7,"Aug":8,"August":8,"Sep":9,"September":9,
              "Oct":10,"October":10,"Nov":11,"November":11,"Dec":12,"December":12}
for a in actors:
    v = str(a.get("lastSeen", ""))
    m = re.match(r"([A-Za-z]+)\.?\s+(20\d{2})", v)
    if m:
        if m.group(1) not in MONTH_RANK:
            errors.append("%s: unrecognised month token %r in lastSeen" % (a["name"], v))
    elif not re.search(r"(20\d{2})", v):
        errors.append("%s: unparseable lastSeen %r" % (a["name"], v))

# --- alias collisions across records ---
owner = {}
for a in actors:
    for al in [a["name"]] + a.get("aliases", []):
        k = al.strip().lower()
        if k in owner and owner[k] != a["name"]:
            errors.append("alias %r shared by %r and %r" % (al, owner[k], a["name"]))
        owner[k] = a["name"]

# --- duplicate bullets ---
for a in actors:
    nn = [re.sub(r"[^a-z0-9]", "", x.lower()) for x in a["notable"]]
    if len(nn) != len(set(nn)):
        errors.append("%s: duplicate notable bullets" % a["name"])

print("VALIDATION — %d records" % len(actors))
print("=" * 60)
if errors:
    print("ERRORS (%d):" % len(errors))
    for e in errors[:40]:
        print("   x", e)
else:
    print("  [OK] no schema errors")
if warns:
    print("\nWARNINGS (%d):" % len(warns))
    for w in warns[:20]:
        print("   !", w)
print()
print("incidents total :", sum(a["incidents"] for a in actors))
print("types           :", len(set(a["type"] for a in actors)))
print("origins         :", len(set(a["origin"] for a in actors)))
print("Oct 2026 stamps :", sum(1 for a in actors if a["lastSeen"] == "Oct 2026"))
print("verified dates  :", sum(1 for a in actors if a["lastSeenPrecision"] == "verified"))
sys.exit(1 if errors else 0)


