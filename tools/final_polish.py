# -*- coding: utf-8 -*-
"""Final polish: stale hero badge + DragonForce origin."""
import json, io, sys
sys.stdout.reconfigure(encoding="utf-8")

# 1. stale hardcoded badge (still read "11 profiles merged" from the July 2026 refresh)
p = "index.html"
h = io.open(p, encoding="utf-8").read()
old = '<div class="hb-badge" id="mergedBadge">11 profiles merged</div>'
new = '<div class="hb-badge" id="mergedBadge">29 duplicate profiles merged</div>'
if old in h:
    h = h.replace(old, new, 1)
    io.open(p, "w", encoding="utf-8", newline="").write(h)
    print("hero badge updated -> '29 duplicate profiles merged'")
else:
    print("hero badge: already current or not found")

# 2. DragonForce was origin 'Unknown' while being a top-5 Russia-linked brand
d = json.load(open("intel-data.json", encoding="utf-8"))
for a in d:
    if a["name"] == "DragonForce" and a["origin"] == "Unknown":
        a["origin"] = "Russia"
        print("DragonForce origin -> Russia")
        n = a["notable"]
        a["notable"] = ["Russia-nexus ransomware-as-a-service; widely assessed as operating from Russian/CIS infrastructure"] + n
        print("  added origin bullet to notable")
with io.open("intel-data.json", "w", encoding="utf-8") as f:
    json.dump(d, f, ensure_ascii=False, indent=2)
    f.write("\n")
