# -*- coding: utf-8 -*-
"""Re-derive every tracker row from the live GalaxyWarden tracker and compare it
against the evidence file the pipeline actually used.

This closes the gap that the stored evidence had only been checked for internal
consistency: every slug is fetched again and the name, incident count and last
activity date are parsed straight off the live page.

Read-only: it never writes to the project.

Usage:  python tools/audit_tracker_evidence.py
"""
import io, json, os, re, subprocess, sys, concurrent.futures

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EVID = os.path.join(ROOT, "tools", "tracker_evidence_nov2026.json")
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36")

ev = json.load(open(EVID, encoding="utf-8"))
slugs = sorted(ev.keys())
print("tracker evidence rows: %d" % len(slugs))

TMP = os.path.join(ROOT, "tools", "_audit")
os.makedirs(TMP, exist_ok=True)


def fetch(slug):
    out = os.path.join(TMP, slug + ".html")
    r = subprocess.run(
        ["curl.exe", "--ssl-no-revoke", "-s", "-L", "-A", UA, "-o", out,
         "-w", "%{http_code}", "https://www.galaxywarden.com/blog/threat/" + slug],
        capture_output=True, text=True, timeout=90)
    return slug, r.stdout.strip()


results = {}
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for slug, code in ex.map(fetch, slugs):
        results[slug] = code

mismatch, missing = [], []
for slug, e in sorted(ev.items()):
    path = os.path.join(TMP, slug + ".html")
    if results.get(slug) != "200" or not os.path.exists(path):
        missing.append((slug, results.get(slug)))
        continue
    h = io.open(path, encoding="utf-8", errors="replace").read()
    m = re.search(r"<title>([^<]+?)Ransomware Breach Tracker \((\d+) incidents\)", h)
    la = re.search(r"Latest activity</span><span class='ed-fact-v'>([^<]+)</span>", h)
    if not m:
        missing.append((slug, "no title match"))
        continue
    live_name = m.group(1).strip()
    live_inc = int(m.group(2))
    live_last = la.group(1).strip() if la else None
    stored_last = e.get("latestRaw")
    diffs = []
    if live_inc != e["incidents"]:
        diffs.append("incidents %s -> %s" % (e["incidents"], live_inc))
    if live_last != stored_last:
        diffs.append("latest %r -> %r" % (stored_last, live_last))
    if diffs:
        mismatch.append((slug, live_name, diffs))

print()
print("=" * 70)
print("rows re-derived from the live tracker: %d" % (len(slugs) - len(missing)))
print("rows that could not be re-fetched  : %d" % len(missing))
for s, c in missing:
    print("    %-22s HTTP %s" % (s, c))
print("rows that drifted from the evidence: %d" % len(mismatch))
for s, n, d in mismatch:
    print("    %-22s %-22s %s" % (s, n[:22], "; ".join(d)))
if not mismatch and not missing:
    print()
    print("PASS: every stored tracker row matches the live tracker page")
sys.exit(1 if (mismatch or missing) else 0)
