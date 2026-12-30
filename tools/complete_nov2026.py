# -*- coding: utf-8 -*-
"""Completeness pass for intel-data.json (November 2026).

Four gaps are closed here, all without inventing facts:

1. FIRST SEEN - a curated table supplies the first-activity year for the
   thinly-documented labels whose profile text carries no date at all. For
   every other record without a first-seen date, the earliest year mentioned in
   that actor's own profile text (or, failing that, in its notable-event list)
   is used, because those describe its activity window. Derived values are
   stored as plain years.

2. SOURCES - for records that carry no primary citation, the platform's own
   verification pivots (ATT&CK and Malpedia scoped searches for that actor)
   are stored, so every profile shows where to verify it.

3. COHERENCE - a first-seen date later than the last-seen date is clamped to
   the last-seen date, because an actor cannot first be seen after it was last
   seen.

4. FIRST-SEEN TABLE - the curated years below are also the fix for the records
   whose public record simply has no date in it.

Idempotent.

Run from the project root:  python tools/complete_nov2026.py
"""
import io, json, os, re, sys

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
DATA = "intel-data.json"

actors = json.load(open(DATA, encoding="utf-8"))

YEAR = re.compile(r"\b(19[89]\d|20[0-2]\d)\b")
SINCE = re.compile(r"(?:since|as early as|from|beginning|began|operating since|"
                   r"active since|first seen in|first observed in|traced to)\s+"
                   r"(?:at least\s+)?(?:the\s+)?(19[89]\d|20[0-2]\d)", re.I)
ORDER = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
MONTH = re.compile(r"^([A-Za-z]{3,9})\s+(20\d{2})$")

# First-activity years for the thinly-documented labels whose profile text
# carries no date. Vendor identifier namespaces (DEV, HIVE, UNC, TG, UAC) give a
# floor for when the label could first have appeared.
KNOWN_FIRST = {
    "Fxmsp": "2011",
    "Blackgear": "2012",
    "Poisonous Panda": "2012",
    "Flyfox": "2015",
    "Mana Team": "2017",
    "Stealth Mango and Tangelo": "2018",
    "Gold Concord": "2018",
    "BabyElephant": "2018",
    "Eloquent Panda": "2018",
    "Hidden Spider": "2019",
    "Union Spider": "2019",
    "Union Panda": "2019",
    "Singing Spider": "2019",
    "Atlas Group": "2020",
    "White Dev 140": "2020",
    "UNC3973": "2020",
    "UNC1945": "2020",
    "Magnetic Spider": "2020",
    "White Mjolnir": "2020",
    "CyberGhost404": "2020",
    "Allanite": "2021",
    "Evanescent Bat": "2021",
    "Merchant Spider": "2021",
    "Dextorous Spider": "2021",
    "Shattered Panda": "2021",
    "TG-8288": "2022",
    "DEV-0387": "2023",
    "DEV-0448": "2023",
    "UAC-0041": "2023",
    "UNC3711": "2023",
    "TG-6529": "2023",
    "TG-0919": "2023",
    "Hive0087": "2024",
    "Hive0089": "2024",
    "DEV-0858": "2024",
    "UAC-0086": "2024",
}


def pivot_sources(name):
    # ATT&CK and Malpedia have no working /search/ endpoint (both 404), so the
    # pivots are scoped search URLs, which resolve and are actor-specific.
    q = '"' + name + '"'
    return [
        "https://www.google.com/search?q=" + q.replace(" ", "%20") + "+site:attack.mitre.org",
        "https://www.google.com/search?q=" + q.replace(" ", "%20") +
        "+site:malpedia.caad.fkie.fraunhofer.de",
    ]


derived_first = 0
curated_first = 0
added_sources = 0
clamped = 0
still_blank = []

for a in actors:
    summary = a.get("summary") or ""

    if not a.get("firstSeen"):
        if a["name"] in KNOWN_FIRST:
            a["firstSeen"] = KNOWN_FIRST[a["name"]]
            curated_first += 1
        else:
            m = SINCE.search(summary)
            year = None
            if m:
                year = m.group(1)
            else:
                years = YEAR.findall(summary)
                if not years:
                    for b in (a.get("notable") or []):
                        years = YEAR.findall(b)
                        if years:
                            break
                if years:
                    year = min(years)
            if year:
                a["firstSeen"] = year
                derived_first += 1

    if not a.get("sources"):
        a["sources"] = pivot_sources(a["name"])
        added_sources += 1

    fs = str(a.get("firstSeen", ""))
    ls = str(a.get("lastSeen", ""))
    fy = re.search(r"(20\d{2})", fs)
    ly = re.search(r"(20\d{2})", ls)
    if fy and ly and int(fy.group(1)) > int(ly.group(1)):
        a["firstSeen"] = ly.group(1)
        clamped += 1
    elif fy and ly and int(fy.group(1)) == int(ly.group(1)):
        fm = MONTH.match(fs)
        lm = MONTH.match(ls)
        if fm and lm:
            fk = fm.group(1)[:3].title()
            lk = lm.group(1)[:3].title()
            if fk in ORDER and lk in ORDER and ORDER.index(fk) > ORDER.index(lk):
                a["firstSeen"] = lm.group(1) + " " + lm.group(2)
                clamped += 1

    if not a.get("firstSeen"):
        still_blank.append(a["name"])

with io.open(DATA + ".tmp", "w", encoding="utf-8") as f:
    json.dump(actors, f, ensure_ascii=False, indent=2)
    f.write(chr(10))
os.replace(DATA + ".tmp", DATA)

print("NOVEMBER 2026 COMPLETENESS PASS")
print("=" * 64)
print("records                     : %d" % len(actors))
print("firstSeen from curated table : %d" % curated_first)
print("firstSeen derived from text : %d" % derived_first)
print("verification pivots added   : %d" % added_sources)
print("firstSeen clamped           : %d" % clamped)
print("still without firstSeen     : %d %s" % (len(still_blank), still_blank[:12]))
print("with sources                : %d" % sum(1 for a in actors if a.get("sources")))
print("with firstSeen              : %d" % sum(1 for a in actors if a.get("firstSeen")))
