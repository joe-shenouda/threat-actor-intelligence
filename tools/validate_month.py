# -*- coding: utf-8 -*-
"""Month-agnostic content quality gate for intel-data.json and index.html.

Usage: python tools/validate_month.py [--month 2026-12]

Reads tools/months/<month>/config.json and copy.json. The gate covers schema,
taxonomies, alias hygiene, duplicate detection, source presence, date sanity,
tracker-row ownership, dead citations, and page-copy consistency with the
dataset and the selected month."""
import argparse
import collections
import io
import json
import os
import re
import sys

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)

DATA = "intel-data.json"
REQUIRED = ["id", "name", "aliases", "origin", "type", "sophistication",
            "incidents", "status", "summary", "notable", "lastSeen", "lastSeenPrecision"]
REQUIRED_CONTENT = ["targets", "firstSeen", "sources"]
VALID_SOPH = {"High", "Mid", "Low", "Unknown"}
VALID_PREC = {"verified", "estimated"}
VALID_STATUS = {"Highly Active", "Active", "Disrupted", "Dormant", "Defunct", "Tracked"}
VALID_TYPE = {"APT", "Organized Crime", "Ransomware Gang", "Hacktivists", "Mercenary",
              "Access Broker", "Data Extortion", "Cyber Terrorists", "Business Email Compromise",
              "Script Kiddies", "Insider Threat", "Unknown", "Other"}
VALID_ORIGIN = {"Algeria", "Armenia", "Austria", "Belarus", "Brazil", "Canada", "China", "France", "Gaza", "Georgia", "India", "Indonesia", "Iran", "Iraq", "Israel", "Italy", "Kazakhstan", "Lebanon", "Libya", "Mexico", "Nigeria", "North Korea", "Pakistan", "Palestine", "Philippines", "Romania", "Russia", "Russia/CIS", "Saudi Arabia", "South Korea", "Spain", "Switzerland", "Syria", "Taiwan", "Tunisia", "Turkey", "USA", "Ukraine", "United Arab Emirates", "Unknown", "Uzbekistan", "Venezuela", "Vietnam", "Worldwide"}
PLACEHOLDER = "refer to the open-source research links"
BOILERPLATE = re.compile(r"^(status: tracked|financially motivated cybercrime)$", re.I)
MONTH_RANK = {"Jan": 1, "January": 1, "Feb": 2, "February": 2, "Mar": 3, "March": 3,
              "Apr": 4, "April": 4, "May": 5, "Jun": 6, "June": 6, "Jul": 7, "July": 7,
              "Aug": 8, "August": 8, "Sep": 9, "Sept": 9, "September": 9, "Oct": 10,
              "October": 10, "Nov": 11, "November": 11, "Dec": 12, "December": 12}
PIVOT = ("attack.mitre.org/search/", "malpedia.caad.fkie.fraunhofer.de/search")


def seen_score(v):
    v = str(v or "")
    m = re.match(r"([A-Za-z]+)\.?\s+(20\d{2})", v)
    if m and m.group(1) in MONTH_RANK:
        return int(m.group(2)) * 12 + MONTH_RANK[m.group(1)]
    m = re.search(r"(20\d{2})", v)
    return int(m.group(1)) * 12 if m else 0


def nkey(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def primary_sources(a):
    return [s for s in (a.get("sources") or []) if not any(p in s for p in PIVOT)]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--month", default=None)
    args = ap.parse_args()
    month = args.month or json.load(open(os.path.join("tools", "current_month.json"), encoding="utf-8"))["month"]
    cpath = os.path.join("tools", "months", month, "config.json")
    config = json.load(open(cpath, encoding="utf-8"))
    copy_path = config.get("copy") or os.path.join("tools", "months", month, "copy.json")
    page_copy = json.load(open(copy_path, encoding="utf-8"))
    m = re.match(r"(\d{4})-(\d{2})$", month)
    if not m:
        sys.exit("FATAL: month must be YYYY-MM: " + month)
    now_score = int(m.group(1)) * 12 + int(m.group(2))

    actors = json.load(open(DATA, encoding="utf-8"))
    errors, warns = [], []

    ids = [a["id"] for a in actors]
    for f in REQUIRED:
        missing = [a.get("name", "?") for a in actors if f not in a]
        if missing:
            errors.append("missing field '%s' on: %s" % (f, missing[:5]))
    for f in REQUIRED_CONTENT:
        missing = [a.get("name", "?") for a in actors if not a.get(f)]
        if missing:
            errors.append("missing content field '%s' on %d record(s): %s" % (f, len(missing), missing[:5]))
    dupes = [k for k, v in collections.Counter(ids).items() if v > 1]
    if dupes:
        errors.append("duplicate ids: %s" % dupes[:10])
    nmap = collections.defaultdict(list)
    for a in actors:
        nmap[nkey(a["name"])].append(a["name"])
    for k, v in nmap.items():
        if len(v) > 1:
            errors.append("duplicate name (case/punctuation insensitive): %s" % v)

    for a in actors:
        n = a.get("name", "?")
        if a.get("sophistication") not in VALID_SOPH:
            errors.append("%s: bad sophistication %r" % (n, a.get("sophistication")))
        if a.get("lastSeenPrecision") not in VALID_PREC:
            errors.append("%s: bad lastSeenPrecision %r" % (n, a.get("lastSeenPrecision")))
        if a.get("status") not in VALID_STATUS:
            errors.append("%s: bad status %r" % (n, a.get("status")))
        if a.get("type") not in VALID_TYPE:
            errors.append("%s: type outside taxonomy %r" % (n, a.get("type")))
        if a.get("origin") not in VALID_ORIGIN:
            errors.append("%s: origin outside taxonomy %r" % (n, a.get("origin")))
        if not isinstance(a.get("incidents"), int) or a["incidents"] < 1:
            errors.append("%s: bad incidents %r" % (n, a.get("incidents")))
        if not isinstance(a.get("aliases"), list) or not a.get("aliases"):
            errors.append("%s: aliases must be a non-empty list" % n)
        elif n not in a["aliases"]:
            warns.append("%s: name not present in its own alias list" % n)
        if not isinstance(a.get("notable"), list) or not a.get("notable"):
            errors.append("%s: notable must be a non-empty list" % n)
        else:
            for b in a["notable"]:
                if BOILERPLATE.match((b or "").strip()):
                    errors.append("%s: boilerplate notable bullet %r" % (n, b))
        if not isinstance(a.get("sources"), list) or not a.get("sources"):
            errors.append("%s: no cited sources" % n)
        else:
            for u in a["sources"]:
                if not str(u).startswith("http"):
                    errors.append("%s: bad source URL %r" % (n, u))
            if not primary_sources(a):
                errors.append("%s: no primary citation - only platform search pivots" % n)
        s = (a.get("summary") or "").strip()
        if not s:
            errors.append("%s: empty summary" % n)
        elif PLACEHOLDER in s.lower():
            errors.append("%s: placeholder summary still present" % n)
        elif len(s) < 80:
            errors.append("%s: summary too short (%d chars)" % (n, len(s)))
        v = str(a.get("lastSeen", ""))
        mm = re.match(r"([A-Za-z]+)\.?\s+(20\d{2})", v)
        if mm and mm.group(1) not in MONTH_RANK:
            errors.append("%s: unrecognised month token %r in lastSeen" % (n, v))
        elif not re.search(r"(20\d{2})", v):
            errors.append("%s: unparseable lastSeen %r" % (n, v))
        sc = seen_score(v)
        if sc > now_score:
            errors.append("%s: lastSeen in the future %r" % (n, v))
        if a.get("firstSeen") and sc:
            fs_raw = str(a["firstSeen"])
            yr = re.compile(r"^20\d{2}$")
            if yr.match(fs_raw) or yr.match(v):
                fy = int((re.search(r"(20\d{2})", fs_raw) or [0, 0])[1])
                ly = int((re.search(r"(20\d{2})", v) or [0, 0])[1])
                if fy > ly:
                    errors.append("%s: firstSeen %r is after lastSeen %r" % (n, a["firstSeen"], v))
            elif seen_score(fs_raw) > sc:
                errors.append("%s: firstSeen %r is after lastSeen %r" % (n, a["firstSeen"], v))
        if a.get("lastSeenPrecision") == "verified" and not mm:
            errors.append("%s: verified precision on a year-only date %r" % (n, v))

    owner = {}
    for a in actors:
        for al in [a["name"]] + a.get("aliases", []):
            k = (al or "").strip().lower()
            if k in owner and owner[k] != a["name"]:
                errors.append("alias %r shared by %r and %r" % (al, owner[k], a["name"]))
            owner[k] = a["name"]
    for a in actors:
        nn = [re.sub(r"[^a-z0-9]", "", (x or "").lower()) for x in a["notable"]]
        if len(nn) != len(set(nn)):
            errors.append("%s: duplicate notable bullets" % a["name"])

    unknown_origin = [a["name"] for a in actors if a["origin"] == "Unknown"]
    if len(unknown_origin) > len(actors) * 0.20:
        warns.append("%d records (%.0f%%) still have origin Unknown" % (len(unknown_origin), 100.0 * len(unknown_origin) / len(actors)))
    tracked = [a["name"] for a in actors if a.get("status") == "Tracked"]
    if len(tracked) > len(actors) * 0.20:
        warns.append("%d records (%.0f%%) still carry the generic status Tracked" % (len(tracked), 100.0 * len(tracked) / len(actors)))

    page = io.open("index.html", encoding="utf-8").read()

    # tracker evidence ownership (if configured)
    tev_path = config.get("tracker_evidence")
    if tev_path and os.path.exists(tev_path):
        tev = json.load(open(tev_path, encoding="utf-8"))
        row_by_url = {e["source"].rstrip("/"): (slug, e) for slug, e in tev.items()}
        cited = {}
        for a in actors:
            for u in (a.get("sources") or []):
                if u.rstrip("/") in row_by_url:
                    cited.setdefault(u.rstrip("/"), []).append(a)
        for key, owners in cited.items():
            slug, row = row_by_url[key]
            if len(owners) > 1:
                errors.append("tracker row %s is cited by %d records (%s)" % (key.split("/threat/")[-1], len(owners), ", ".join(o["name"] for o in owners)))
            for o in owners:
                if o["incidents"] != row["incidents"]:
                    errors.append("%s cites the %s tracker row but carries %s incidents, not %s" % (o["name"], row["name"], o["incidents"], row["incidents"]))

    # dead URLs from the audit report and the persistent ledger must not be cited
    gone = set()
    for rep_path in ["tools/audit_source_urls.json"]:
        if os.path.exists(rep_path):
            rep = json.load(open(rep_path, encoding="utf-8"))
            gone |= {x["url"] for x in rep.get("not_resolving", [])}
    led_path = config.get("prune_ledger") or "tools/dead_urls.json"
    if os.path.exists(led_path):
        blob = json.load(open(led_path, encoding="utf-8"))
        gone |= set(blob.get("urls", []) if isinstance(blob, dict) else blob)
    for a in actors:
        for u in (a.get("sources") or []):
            if u in gone:
                errors.append("%s: cites a dead URL (%s)" % (a["name"], u))

    # page copy checks
    msrc = re.search(r"(\d[\d,]*) of (\d[\d,]*) actors currently carry cited sources", page)
    if msrc:
        got = (int(msrc.group(1).replace(",", "")), int(msrc.group(2).replace(",", "")))
        want = (sum(1 for a in actors if primary_sources(a)), len(actors))
        if got != want:
            errors.append("index.html cites %s actors with sources but the dataset has %s" % (got, want))
    else:
        errors.append("index.html no longer states how many actors carry cited sources")
    mh = re.search(r"(\d[\d,]*) threat actors</strong> across (\d+) actor types and (\d+) origins, carrying (\d[\d,]*) tracked incidents", page)
    if mh:
        got = (int(mh.group(1).replace(",", "")), int(mh.group(2)), int(mh.group(3)), int(mh.group(4).replace(",", "")))
        want = (len(actors), len({a["type"] for a in actors}), len({a["origin"] for a in actors}), sum(a["incidents"] for a in actors))
        if got != want:
            errors.append("index.html hero quotes %s but the dataset says %s" % (got, want))
    else:
        errors.append("index.html hero banner no longer states the headline figures")
    month_title = page_copy.get("month_title", "")
    if not month_title or page.count(month_title) != 1:
        errors.append("index.html must carry the month title %r exactly once (found %d)" % (month_title, page.count(month_title)))
    cutoff = page_copy.get("cutoff_short", "")
    if cutoff and page.count("through " + cutoff) < 2:
        errors.append("index.html reporting cutoff was not moved to %s" % cutoff)
    if re.search(r"Intel updated [A-Z][a-z]+ 20\d\d", page):
        errors.append("index.html status pill carries an update date")

    print("VALIDATION (%s gate) - %d records" % (month, len(actors)))
    print("=" * 66)
    if errors:
        print("ERRORS (%d):" % len(errors))
        for e in errors[:60]:
            print("   x", e)
        if len(errors) > 60:
            print("   ... and %d more" % (len(errors) - 60))
    else:
        print("  [OK] no content or schema errors")
    if warns:
        print("WARNINGS (%d):" % len(warns))
        for w in warns[:20]:
            print("   !", w)
    print("records=%d incidents=%d with_sources=%d citations=%d unique_urls=%d" % (
        len(actors), sum(a["incidents"] for a in actors), sum(1 for a in actors if a.get("sources")),
        sum(len(a.get("sources") or []) for a in actors), len({u for a in actors for u in (a.get("sources") or [])})))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
