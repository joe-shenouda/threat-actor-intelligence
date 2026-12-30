# -*- coding: utf-8 -*-
"""Follow-up hygiene fixes flagged by tools/validate.py."""
import json, re, io, collections, sys
sys.stdout.reconfigure(encoding="utf-8")

actors = json.load(open("intel-data.json", encoding="utf-8"))
fixed_month = 0
fixed_alias = 0

MONTH_FIX = {"Sept": "Sep", "June": "Jun", "July": "Jul", "August": "Aug", "September": "Sep"}

for a in actors:
    v = str(a.get("lastSeen", ""))
    m = re.match(r"^([A-Za-z]+)\s+(20\d{2})$", v)
    if m and m.group(1) in MONTH_FIX:
        a["lastSeen"] = "%s %s" % (MONTH_FIX[m.group(1)], m.group(2))
        fixed_month += 1

    # the actor's own name should always be discoverable as an alias (search depends on it)
    al = a.get("aliases", [])
    if a["name"] not in al:
        a["aliases"] = [a["name"]] + al
        fixed_alias += 1

with io.open("intel-data.json", "w", encoding="utf-8") as f:
    json.dump(actors, f, ensure_ascii=False, indent=2)
    f.write("\n")

print("lastSeen month labels normalised :", fixed_month)
print("self-alias added                 :", fixed_alias)
print()
print("distinct month tokens now in use :",
      sorted({re.match(r'^([A-Za-z]+)', str(a['lastSeen'])).group(1)
              for a in actors if re.match(r'^[A-Za-z]+', str(a['lastSeen']))}))
