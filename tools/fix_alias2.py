# -*- coding: utf-8 -*-
"""Second-stage alias surgery: identifiers that surfaced as collisions once the
duplicate profiles were merged."""
import json, io, sys
sys.stdout.reconfigure(encoding="utf-8")
DATA = "intel-data.json"
actors = json.load(open(DATA, encoding="utf-8"))
by_name = {a["name"]: a for a in actors}

# record <- alias to drop (the umbrella/umbrella-adjacent identifier stays on the other actor)
FIX = {
    "APT37":      ["Hidden Cobra"],   # umbrella attribution, kept on Lazarus Group
    "Sandworm":   ["Iridium", "Electrum"],  # 'Iridium' is a separate Iran actor; 'Electrum' is a malware family
    "APT17":      ["Wicked Panda"],   # umbrella attribution for the Winnti/Barium cluster, kept on APT41
}

for name, drop in FIX.items():
    a = by_name[name]
    before = len(a["aliases"])
    a["aliases"] = [x for x in a["aliases"] if x.strip().lower() not in {d.lower() for d in drop}]
    print("%-12s %d -> %d aliases  (dropped: %s)" % (name, before, len(a["aliases"]), ", ".join(drop)))

with io.open(DATA, "w", encoding="utf-8") as f:
    json.dump(actors, f, ensure_ascii=False, indent=2)
    f.write("\n")
