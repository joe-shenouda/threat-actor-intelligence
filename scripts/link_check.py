#!/usr/bin/env python3
"""Check owned page URLs and every cited threat-actor source URL.

Hard-dead responses (404/410/451) fail the run. Bot protection, rate limits,
timeouts and server errors are reported as blocked or unverified, never dead.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import json
import re
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/140.0.0.0 Safari/537.36"
DEAD = {404, 410, 451}
BLOCKED = {401, 402, 403, 406, 418, 429, 999}


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "text/html,application/json;q=0.9,*/*;q=0.8"})
    try:
        with urllib.request.urlopen(req, timeout=25, context=ssl.create_default_context()) as r:
            status = r.status; final = r.geturl()
            try: r.read(512)
            except Exception: pass
        return status, final, None
    except urllib.error.HTTPError as e:
        return e.code, (e.geturl() if hasattr(e, "geturl") else url), None
    except (urllib.error.URLError, socket.timeout, TimeoutError, ssl.SSLError, OSError) as e:
        return None, url, type(e).__name__ + ": " + str(e)[:160]
    except Exception as e:
        return None, url, type(e).__name__ + ": " + str(e)[:160]


def classify(status, err):
    if err or status is None: return "unverified"
    if 200 <= status < 300: return "ok"
    if status in DEAD: return "dead"
    if status in BLOCKED: return "blocked"
    return "unverified"


def check(item):
    kind, url = item
    status, final, err = fetch(url)
    if err or status in (429, 503):
        time.sleep(1.2)
        status, final, err = fetch(url)
    return {"kind": kind, "url": url, "status": status, "final": final, "error": err, "state": classify(status, err)}


def collect(kinds):
    items = []
    if "owned" in kinds:
        html = (ROOT / "index.html").read_text(encoding="utf-8")
        owned = set(re.findall(r"https://(?:www\.)?shenouda\.nl[^\s\"'<>)]*", html))
        owned |= {"https://www.shenouda.nl/threat-actor/", "https://www.shenouda.nl/threat-actor-intelligence/", "https://github.com/joe-shenouda/threat-actor-intelligence", "https://joe-shenouda.github.io/threat-actor-intelligence/"}
        items += [("owned", u.rstrip(".,;")) for u in sorted(owned) if u]
    if "sources" in kinds:
        data = json.loads((ROOT / "intel-data.json").read_text(encoding="utf-8"))
        urls = sorted({u for a in data for u in (a.get("sources") or []) if u})
        items += [("sources", u) for u in urls]
    return items


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--output", default="link-report.json")
    ap.add_argument("--kinds", default="owned,sources")
    ap.add_argument("--workers", type=int, default=12)
    args = ap.parse_args()
    kinds = {k.strip() for k in args.kinds.split(",") if k.strip()}
    items = collect(kinds)
    c0 = Counter(k for k, _ in items)
    print("checking %d URLs (owned=%d sources=%d)" % (len(items), c0.get("owned", 0), c0.get("sources", 0)))
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        futs = [ex.submit(check, it) for it in items]
        for i, fut in enumerate(concurrent.futures.as_completed(futs), 1):
            results.append(fut.result())
            if i % 250 == 0:
                print("  checked %d/%d" % (i, len(items)), flush=True)
    results.sort(key=lambda r: (r["kind"], r["url"]))
    summary = Counter((r["kind"], r["state"]) for r in results)
    report = {"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "counts": {"%s_%s" % k: v for k, v in sorted(summary.items())}, "results": results}
    Path(args.output).write_text(json.dumps(report, indent=1), encoding="utf-8")
    print("SUMMARY", dict(sorted(summary.items())))
    dead = [r for r in results if r["state"] == "dead" and r["kind"] in ("owned", "sources")]
    for r in dead: print("  DEAD [%s] %s HTTP %s" % (r["kind"], r["url"], r["status"]))
    print("dead=%d report=%s" % (len(dead), args.output))
    return 1 if dead else 0


if __name__ == "__main__":
    sys.exit(main())
