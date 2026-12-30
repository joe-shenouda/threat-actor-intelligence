import json, collections, sys
sys.stdout.reconfigure(encoding="utf-8")
d = json.load(open("intel-data.json", encoding="utf-8"))
inc, cnt = collections.Counter(), collections.Counter()
for a in d:
    inc[a["origin"]] += a["incidents"]; cnt[a["origin"]] += 1
named = [(o, v, cnt[o]) for o, v in inc.most_common() if o != "Unknown"][:6]
print("TOP NAMED ORIGINS:")
for o, v, c in named:
    print("   %-16s %5d incidents  %3d actors" % (o, v, c))
print()
t = collections.Counter(a["type"] for a in d)
print("TYPE MIX (top 6):")
for k, v in t.most_common(6):
    print("   %-24s %3d" % (k, v))
print()
print("Unknown origin:", cnt["Unknown"], "actors /", inc["Unknown"], "incidents")
