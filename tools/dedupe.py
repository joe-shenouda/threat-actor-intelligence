# -*- coding: utf-8 -*-
"""October 2026 deduplication pass.

Two distinct defects existed in the dataset:
  A. The same actor split across several cards (e.g. Lazarus Group / APT38 / Covellite,
     Mustang Panda / APT23). Searching or filtering returned duplicates.
  B. A vendor identifier carried on two genuinely different actors (e.g. Grizzly Steppe
     on both APT29 and APT28, where it is an umbrella rather than an alias of each).

Fix: merge the (A) groups into a single richer record, and drop the single
misattributed alias in each (B) case without merging the actors.
"""
import json, re, io, sys, collections
sys.stdout.reconfigure(encoding="utf-8")

DATA = "intel-data.json"
actors = json.load(open(DATA, encoding="utf-8"))

# primary <- [absorbed records that describe the same actor]
MERGE_MAP = {
    "Lazarus Group":    ["APT38", "Covellite"],
    "APT37":            ["Kimsuky"],
    "Mustang Panda":    ["APT23"],
    "APT35":            ["Clever Kitten"],
    "Flax Typhoon":     ["Ethereal Panda"],
    "Sandworm":         ["BlackEnergy"],
    "Energetic Bear":   ["Dragonfly 2.0"],
    "APT5":             ["Kostovite"],
    "APT41":            ["Amoeba"],
    "APT17":            ["Winnti Group", "PassCV"],
    "Evil Corp":        ["Gold Winter"],
    "Honey Spider":     ["TA578"],
    "Gold Sahara":      ["Punk Spider"],
    "Gold Dupont":      ["RansomEXX"],
    "Domestic Kitten":  ["Bouncing Golf"],
    "The Tracer Kitsune": ["Earth Kitsune"],
    "Embargo":          ["Embargo Ransomware"],
    "Conti":            ["FIN12", "DEV-0237", "Gold Ulrick"],
    "TA570":            ["DEV-0450"],
    "Greenbug":         ["Tracer Kitten"],
    "Black Basta":      ["UNC4393"],
    "Yahoo Boys":       ["Gold Skyline"],
    "Fallaga team":     ["Rebel Jackal"],
    "Molerats":         ["WIRTE"],
    "Equation Group":   ["Longhorn"],
}

# record <- aliases that are misattributed here (they belong to a different actor)
ALIAS_SURGERY = {
    "Salt Typhoon": ["GhostEmperor"],   # distinct 2018-19 Kaspersky cluster, not an alias
    "TA551":       ["UNC2374", "UNC2414"],  # Mandiant cluster ids, not Proofpoint TA551 aliases
    "Nazar":       ["Iron Tiger"],     # Iron Tiger is APT27 / LuckyMouse
    "Ghostr":      ["Deep Panda"],     # Deep Panda is APT19 / Codoso
    "Anonymous":   ["TG-2633"],        # TG-2633 is the CrowdStrike id for Double Dragon
    "FIN11":       ["ATK103"],         # ATK- series is a China-nexus tracker (APT15)
    "APT20":       ["G0116"],          # G0116 is APT34 / OilRig
    "APT42":       ["TA453"],          # TA453 sits on APT35
    "APT28":       ["Grizzly Steppe"],  # umbrella attribution, kept on APT29 only
}

MONTH_RANK = {"Jan":1,"Feb":2,"Mar":3,"Apr":4,"May":5,"Jun":6,"Jul":7,"Aug":8,"Sep":9,"Oct":10,"Nov":11,"Dec":12}

def seen_score(v):
    v = str(v or "")
    m = re.match(r"([A-Za-z]+)\.?\s+(20\d{2})$", v)
    if m and m.group(1) in MONTH_RANK:
        return int(m.group(2)) * 12 + MONTH_RANK[m.group(1)]
    m = re.search(r"(20\d{2})", v)
    return int(m.group(1)) * 12 if m else 0

def curated(s):
    """A real hand-written summary, not the auto-generated placeholder."""
    s = s or ""
    return len(s) > 160 and "Refer to the open-source research links" not in s

by_name = {a["name"]: a for a in actors}
merged_log, absorbed_total = [], 0

for primary, absorbed in MERGE_MAP.items():
    if primary not in by_name:
        sys.exit("FATAL: merge target missing: %s" % primary)
    p = by_name[primary]
    for name in absorbed:
        if name not in by_name:
            sys.exit("FATAL: merge source missing: %s" % name)
        r = by_name[name]
        # aliases: primary name first, then everything, order-preserving + de-duped
        seen, aliases = set(), []
        for al in [primary] + p["aliases"] + [name] + r["aliases"]:
            k = al.strip()
            if k and k.lower() not in {a.lower() for a in seen}:
                seen.add(al)
                aliases.append(k)
        p["aliases"] = aliases
        # numeric / recency fields take the strongest documented value
        p["incidents"] = max(p["incidents"], r["incidents"])
        if seen_score(r["lastSeen"]) > seen_score(p["lastSeen"]):
            p["lastSeen"], p["lastSeenPrecision"] = r["lastSeen"], r["lastSeenPrecision"]
        # summary / metadata: prefer the curated profile
        if curated(r["summary"]) and not curated(p["summary"]):
            p["summary"] = r["summary"]
            p["type"], p["sophistication"] = r["type"], r["sophistication"]
        if r["status"] in ("Active", "Highly Active") and p["status"] in ("Tracked", "Unknown"):
            p["status"] = r["status"]
        for f in ("firstSeen", "targets"):
            if f not in p and f in r:
                p[f] = r[f]
        # notable: union, de-duped
        nn = list(p["notable"])
        low = {re.sub(r"[^a-z0-9]", "", x.lower()) for x in nn}
        for n in r["notable"]:
            k = re.sub(r"[^a-z0-9]", "", n.lower())
            if k and k not in low:
                low.add(k); nn.append(n)
        p["notable"] = nn
        actors.remove(r)
        absorbed_total += 1
        merged_log.append((primary, name))

# ---- alias surgery ----
surgery_log = []
for name, drop in ALIAS_SURGERY.items():
    if name not in by_name:
        sys.exit("FATAL: alias-surgery target missing: %s" % name)
    a = by_name[name]
    before = len(a["aliases"])
    a["aliases"] = [x for x in a["aliases"] if x.strip().lower() not in {d.lower() for d in drop}]
    for d in drop:
        if before != len(a["aliases"]):
            surgery_log.append((name, d))

with io.open(DATA, "w", encoding="utf-8") as f:
    json.dump(actors, f, ensure_ascii=False, indent=2)
    f.write("\n")

print("DEDUPLICATION PASS")
print("=" * 64)
print("records: %d -> %d  (%d duplicate profiles absorbed)" % (len(actors) + absorbed_total, len(actors), absorbed_total))
print()
print("MERGED:")
for p, r in sorted(merged_log):
    print("   %-22s <- %s" % (p, r))
print()
print("ALIASES DROPPED (actors kept separate):")
for n, d in surgery_log:
    print("   %-22s -%s" % (n, d))
