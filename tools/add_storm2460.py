import json, io, sys
sys.stdout.reconfigure(encoding="utf-8")

# Storm-2460 is a distinct Microsoft cluster inside the broader UNC5221 umbrella.
# 'UNC5221' must not be listed as its alias because the umbrella name is already
# carried by the Hafnium record; the relationship is documented in `notable` instead.
new = json.load(open("tools/new_actors_oct2026.json", encoding="utf-8"))
for n in new:
    if n["name"] == "Storm-2460":
        n["aliases"] = ["Storm-2460", "Storm-2460 cluster"]
        n["notable"] = [
            "Exploited CVE-2024-38063, a zero-day in the Windows Common Log File System (CLFS)",
            "Deployed ransomware rather than the espionage implants typical of earlier UNC5221 activity",
            "Microsoft split the broad UNC5221 umbrella into discrete activity clusters, of which Storm-2460 is one",
            "Tracked separately from Storm-1818, another Microsoft-named Storm cluster using PlugX",
            "Attacked US and Latin American organisations alongside targeted industries",
            "Reflects the Chinese tooling ecosystem including PlugX-family loaders",
            "Cross-references the Hafnium record on this platform, which carries the wider UNC5221 / Silk Typhoon aliases"
        ]
json.dump(new, open("tools/new_actors_oct2026.json", "w", encoding="utf-8"), ensure_ascii=False, indent=2)

# Apply just the previously-skipped profile
actors = json.load(open("intel-data.json", encoding="utf-8"))
alias = set()
for a in actors:
    alias.add(a["name"].lower())
    for al in a.get("aliases", []):
        alias.add(al.lower())

for n in new:
    keys = {n["name"].lower()} | {al.lower() for al in n.get("aliases", [])}
    if keys & alias:
        print("skip (collision):", n["name"]); continue
    actors.append(n)
    alias |= keys
    print("added:", n["name"])

# stamp the new id index consistently
with io.open("intel-data.json", "w", encoding="utf-8") as f:
    json.dump(actors, f, ensure_ascii=False, indent=2)
    f.write("\n")
print("total records:", len(actors))
