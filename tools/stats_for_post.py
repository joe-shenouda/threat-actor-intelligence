import json, collections, sys
sys.stdout.reconfigure(encoding="utf-8")
d = json.load(open("intel-data.json", encoding="utf-8"))
print("ACTORS      ", len(d))
print("INCIDENTS   ", sum(a["incidents"] for a in d))
print("ACTIVE      ", sum(1 for a in d if a["status"] in ("Active","Highly Active")))
print("HIGH SOPH   ", sum(1 for a in d if a["sophistication"]=="High"))
print("VERIFIED    ", sum(1 for a in d if a["lastSeenPrecision"]=="verified"))
print("OCT 2026    ", sum(1 for a in d if a["lastSeen"]=="Oct 2026"))
print("TYPES       ", len({a["type"] for a in d}))
print("ORIGINS     ", len({a["origin"] for a in d}))
print()
inc = collections.Counter()
cnt = collections.Counter()
for a in d:
    inc[a["origin"]] += a["incidents"]; cnt[a["origin"]] += 1
print("TOP NAMED ORIGINS (by incidents):")
for o, v in inc.most_common():
    if o == "Unknown": continue
    print("   %-14s %5d inc  %3d actors" % (o, v, cnt[o]))
    if cnt[o] and sum(1 for _ in inc) and list(inc).index(o) > 6: break
