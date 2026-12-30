#!/usr/bin/env python3
"""Repository checks for the Threat Actor Intelligence Platform."""
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
errors = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        errors.append(msg)


def main():
    data = json.loads((ROOT / "intel-data.json").read_text(encoding="utf-8"))
    html = (ROOT / "index.html").read_text(encoding="utf-8")

    check(isinstance(data, list) and len(data) == 766, "intel-data.json holds 766 actor records")
    required = {"id", "name", "aliases", "origin", "type", "sophistication", "incidents", "status",
                "firstSeen", "targets", "summary", "notable", "lastSeen", "lastSeenPrecision", "sources"}
    check(all(required <= set(a) for a in data), "every record carries the full field set")
    check(all(isinstance(a.get("sources"), list) and len(a["sources"]) >= 1 for a in data),
          "every profile carries at least one cited source")
    check(len({a["id"] for a in data}) == 766, "record ids are unique")
    check(sum(int(a.get("incidents") or 0) for a in data) == 33352, "incident total is 33,352")
    active = sum(1 for a in data if a.get("status") in ("Active", "Highly Active"))
    check(active == 284, f"active/highly active groups total 284 (got {active})")
    high = sum(1 for a in data if a.get("sophistication") == "High")
    check(high == 281, f"high-sophistication profiles total 281 (got {high})")
    verified = sum(1 for a in data if a.get("lastSeenPrecision") == "verified")
    check(verified == 427, f"verified last-seen dates total 427 (got {verified})")
    citations = sum(len(a["sources"]) for a in data)
    unique_sources = len({u for a in data for u in a["sources"]})
    check(unique_sources > 1700, f"unique cited URLs: {unique_sources}")

    check(html.count("<h1") == 1, "index.html has exactly one <h1>")
    for needle in ["fetch('intel-data.json'", "766 threat actors", "33,352", "766 of 766",
                   "766 profiles with cited sources", "427 verified Last Seen dates",
                   'rel="canonical" href="https://www.shenouda.nl/threat-actor/"', "G-DYDFW7EL6L"]:
        check(needle in html, "index.html contains " + needle)
    check("Also published on shenouda.nl" in html and "All 213 projects" in html, "shenouda.nl footer present")
    check("<script type=\"application/ld+json\">" in html, "JSON-LD block present")

    proc = subprocess.run([sys.executable, str(ROOT / "tools" / "validate_dec2026.py")],
                          cwd=str(ROOT), capture_output=True, text=True, timeout=180)
    check(proc.returncode == 0, "tools/validate_dec2026.py exits 0")
    if proc.returncode != 0:
        print(proc.stdout[-800:])
        print(proc.stderr[-400:])

    print(f"records={len(data)} incidents=33352 citations={citations} unique_sources={unique_sources}")
    print("ERRORS:", len(errors))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
