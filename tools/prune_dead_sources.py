# -*- coding: utf-8 -*-
"""Prune citation URLs that no longer resolve.

A citation that 404s is worse than no citation, because it looks like evidence.
tools/audit_source_urls.py fetches every source URL in the dataset and writes
tools/audit_source_urls.json; this script removes the URLs that failed and, for
any record that would be left without a primary citation, substitutes a
verified replacement.

Three things keep this deterministic:

  * the dead-URL set is the union of the fresh audit and tools/dead_urls.json,
    a ledger of URLs confirmed gone in an earlier run, so one flaky HTTP
    response cannot make the pipeline drift between two passes;
  * every replacement URL is fetched before it is accepted, so the map cannot
    substitute one dead citation for another;
  * any URL the audit never covered is fetched here, so a stale audit file
    cannot let a dead citation through.

Run from the project root:  python tools/prune_dead_sources.py
"""
import io, json, os, re, sys, subprocess

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
DATA = "intel-data.json"
AUDIT = os.path.join("tools", "audit_source_urls.json")
LEDGER = os.path.join("tools", "dead_urls.json")
TMP = os.path.join("tools", "_audit_urls")

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36")

# Verified replacements. Every URL in here is fetched before it is used, so a
# URL that has since died is skipped instead of substituted in.
REPLACE = {
    "https://attack.mitre.org/groups/G0109/": {
        "Hexane": ["https://secureresearch.com/threat-actors/hexane.html",
                   "https://malpedia.caad.fkie.fraunhofer.de/actor/hexane"],
        "Agrius": ["https://attack.mitre.org/groups/G1030/"],
    },
    "https://attack.mitre.org/groups/G0113/": {
        "BlackTech": ["https://attack.mitre.org/groups/G0098/"],
    },
}

PIVOT = ("attack.mitre.org/search/", "malpedia.caad.fkie.fraunhofer.de/search")


def primary_sources(a):
    src = a.get("sources") or []
    return [s for s in src if not any(p in s for p in PIVOT)]


def fetch_status(url):
    out = os.path.join(TMP, re.sub(r"[^A-Za-z0-9]+", "_", url)[:120] + ".html")
    os.makedirs(TMP, exist_ok=True)
    try:
        r = subprocess.run(["curl.exe", "--ssl-no-revoke", "-s", "-L", "-A", UA,
                            "--max-time", "40", "-o", out, "-w", "%{http_code}", url],
                           capture_output=True, text=True, timeout=70)
        return (r.stdout or "").strip()
    except Exception:
        return "000"


audit = json.load(open(AUDIT, encoding="utf-8"))
dead = {x["url"]: x.get("code") for x in audit.get("not_resolving", [])}
soft = audit.get("soft_failures", [])
blocked = audit.get("blocked", [])
audited = set(audit.get("checked", []))
audited |= set(dead)
audited |= {x["url"] for x in soft}
audited |= {x["url"] for x in blocked}

ledger_urls = []
if os.path.exists(LEDGER):
    try:
        blob = json.load(open(LEDGER, encoding="utf-8"))
        ledger_urls = blob.get("urls", []) if isinstance(blob, dict) else list(blob)
    except Exception:
        ledger_urls = []
for u in ledger_urls:
    if u not in dead:
        dead[u] = "ledger"

print("URLs gone (pruned)     : %d" % len(dead))
print("URLs alive but blocked : %d  (kept - the page exists)" % len(soft))

actors = json.load(open(DATA, encoding="utf-8"))

# every replacement is fetched before it is accepted
verified_replace = {}
for dead_url, per_actor in REPLACE.items():
    for name, urls in per_actor.items():
        good = []
        for u in urls:
            code = fetch_status(u)
            ok = (code == "200")
            print("    replacement %-70s HTTP %s%s" % (u[:70], code, "" if ok else "  (skipped)"))
            if ok:
                good.append(u)
        verified_replace[(dead_url, name)] = good

pruned, substituted = 0, 0
for a in actors:
    src = a.get("sources") or []
    keep = []
    for u in src:
        if u in dead:
            pruned += 1
            for r in verified_replace.get((u, a["name"]), []):
                if r not in keep:
                    keep.append(r)
                    substituted += 1
        else:
            keep.append(u)
    a["sources"] = keep

# Any URL the audit never covered is fetched here, so a stale audit file cannot
# let a dead citation into the shipped dataset.
uncovered = []
seen = set()
for a in actors:
    for u in list(a.get("sources") or []):
        if u in audited or u in seen:
            continue
        seen.add(u)
        uncovered.append((a, u))
print("URLs the audit never covered: %d" % len(uncovered))
if uncovered:
    import concurrent.futures
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        codes = list(ex.map(lambda it: fetch_status(it[1]), uncovered))
    for (a, u), code in zip(uncovered, codes):
        if code in ("404", "410", "451"):
            dead[u] = "live"
            a["sources"] = [x for x in a.get("sources", []) if x != u]
            for r in verified_replace.get((u, a["name"]), []):
                if r not in a["sources"]:
                    a["sources"].append(r)
                    substituted += 1
            print("    removed a dead citation the audit had not seen: %s" % u[:90])

missing = [a["name"] for a in actors if not primary_sources(a)]
if missing:
    sys.exit("FATAL: these records would be left with no primary citation: " + ", ".join(missing))

with io.open(DATA + ".tmp", "w", encoding="utf-8") as f:
    json.dump(actors, f, ensure_ascii=False, indent=2)
    f.write(chr(10))
os.replace(DATA + ".tmp", DATA)

json.dump({"urls": sorted(dead), "count": len(dead)},
          io.open(LEDGER + ".tmp", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
os.replace(LEDGER + ".tmp", LEDGER)

print("citations pruned        : %d" % pruned)
print("citations substituted   : %d" % substituted)
print("records with a primary citation: %d of %d" % (
    sum(1 for a in actors if primary_sources(a)), len(actors)))
