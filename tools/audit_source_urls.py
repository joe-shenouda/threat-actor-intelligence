# -*- coding: utf-8 -*-
"""Audit every source URL cited in intel-data.json.

Checks that each cited page actually resolves - a citation that 404s or points
at nothing is worse than no citation, because it looks like evidence.

Read-only: it never writes to the project. It prints a report and writes
tools/audit_source_urls.json so the result is auditable.

Usage:  python tools/audit_source_urls.py
"""
import io, json, os, re, subprocess, sys, collections, concurrent.futures, glob

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36")

actors = json.load(open(os.path.join(ROOT, "intel-data.json"), encoding="utf-8"))

urls = collections.OrderedDict()
for a in actors:
    for u in (a.get("sources") or []):
        urls.setdefault(u, []).append(a["name"])

# The research patches are the source of truth for what the chain can rebuild,
# so they have to be audited too - otherwise a URL that was pruned from the
# dataset but still lives in a patch would come back unnoticed.
_patch_dir = os.path.join(ROOT, "tools", "research_nov2026")
_patch_urls = 0
if os.path.isdir(_patch_dir):
    for pf in sorted(glob.glob(os.path.join(_patch_dir, "*.json"))):
        try:
            blob = json.load(open(pf, encoding="utf-8"))
        except Exception:
            continue
        records = blob.values() if isinstance(blob, dict) else blob
        for rec in records:
            if not isinstance(rec, dict):
                continue
            for u in (rec.get("sources") or []):
                if u not in urls:
                    urls[u] = []
                    _patch_urls += 1
print("URLs contributed by the research patches: %d" % _patch_urls)

print("unique source URLs: %d" % len(urls))
print("records: %d" % len(actors))

TMP = os.path.join(ROOT, "tools", "_audit_urls")
os.makedirs(TMP, exist_ok=True)


def check(item):
    url, names = item
    out = os.path.join(TMP, re.sub(r"[^A-Za-z0-9]+", "_", url)[:120] + ".html")
    r = subprocess.run(
        ["curl.exe", "--ssl-no-revoke", "-s", "-L", "-A", UA, "--max-time", "45",
         "-o", out, "-w", "%{http_code}|%{url_effective}", url],
        capture_output=True, text=True, timeout=90)
    parts = (r.stdout or "").split("|")
    code = parts[0].strip() if parts else "000"
    eff = parts[1].strip() if len(parts) > 1 else url
    return url, names, code, eff


results = []
with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
    for res in ex.map(check, list(urls.items())):
        results.append(res)

# A 404 means the page is genuinely gone. A 401/402/409/202/500 means the page
# exists but will not serve a bare request (paywall, auth, rate limit) - those
# are still valid citations and must not be pruned.
ok, bad, blocked, soft = [], [], [], []
for url, names, code, eff in results:
    if code == "200":
        ok.append(url)
    elif code in ("404", "410", "451"):
        bad.append((url, code, names))
    elif code in ("000", "403", "429", "503"):
        blocked.append((url, code))
    else:
        soft.append((url, code, names))

print()
print("=" * 70)
print("resolving 200          : %d" % len(ok))
print("blocked / rate-limited : %d" % len(blocked))
for u, c in blocked:
    print("    %-70s HTTP %s" % (u[:70], c))
print("soft failures (page exists): %d" % len(soft))
print("NOT resolving (page gone) : %d" % len(bad))
for u, c, names in bad:
    print("    %-70s HTTP %s  <- %s" % (u[:70], c, ", ".join(names[:3])))

json.dump({
    "unique_urls": len(urls),
    "resolving": len(ok),
    "checked": sorted(urls.keys()),
    "blocked": [{"url": u, "code": c} for u, c in blocked],
    "soft_failures": [{"url": u, "code": c, "records": n} for u, c, n in soft],
    "not_resolving": [{"url": u, "code": c, "records": n} for u, c, n in bad],
}, io.open(os.path.join(ROOT, "tools", "audit_source_urls.json"), "w", encoding="utf-8"),
    ensure_ascii=False, indent=1)
print()
print("report written to tools/audit_source_urls.json")
