# -*- coding: utf-8 -*-
"""December 2026 quality gate for intel-data.json.

Supersedes the structural-only checks in tools/validate.py with a full content
gate: schema, value domains, alias hygiene, duplicate detection AND the content
requirements the November refresh set out to meet.

GATES (hard failures unless listed as a warning):
  * every record has the full required field set
  * no placeholder summary survives
  * every summary is a real profile (minimum length, no boilerplate)
  * every record carries target sectors and a first-seen date
  * every record carries at least one cited source
  * lastSeen is never in the future and never earlier than firstSeen
  * 'verified' precision is only used on a month-precision date
  * names are unique case- and punctuation-insensitively
  * no alias is claimed by two different records
  * type and origin stay inside the published taxonomies
  * no duplicate notable bullets

Run from the project root:  python tools/validate_nov2026.py
"""
import io, json, os, re, sys, collections
from html.parser import HTMLParser

sys.stdout.reconfigure(encoding="utf-8")
class _VisibleText(HTMLParser):
    """Collect text outside script and style elements without regex tag stripping."""
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts = []
        self.skip = 0

    def handle_starttag(self, tag, attrs):
        if tag.lower() in ("script", "style"):
            self.skip += 1

    def handle_endtag(self, tag):
        if tag.lower() in ("script", "style") and self.skip:
            self.skip -= 1

    def handle_data(self, data):
        if not self.skip:
            self.parts.append(data)


DATA = "intel-data.json"

actors = json.load(open(DATA, encoding="utf-8"))
errors, warns = [], []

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
NOW_SCORE = 2026 * 12 + 12          # December 2026


def seen_score(v):
    v = str(v or "")
    m = re.match(r"([A-Za-z]+)\.?\s+(20\d{2})", v)
    if m and m.group(1) in MONTH_RANK:
        return int(m.group(2)) * 12 + MONTH_RANK[m.group(1)]
    m = re.search(r"(20\d{2})", v)
    return int(m.group(1)) * 12 if m else 0


def nkey(s):
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


# ---------- structural ----------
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

# ---------- domains ----------
PIVOT = ("attack.mitre.org/search/", "malpedia.caad.fkie.fraunhofer.de/search")


def primary_sources(a):
    src = a.get("sources") or []
    return [s for s in src if not any(p in s for p in PIVOT)]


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
            errors.append('%s: no primary citation - only platform search pivots' % n)

    s = (a.get("summary") or "").strip()
    if not s:
        errors.append("%s: empty summary" % n)
    elif PLACEHOLDER in s.lower():
        errors.append("%s: placeholder summary still present" % n)
    elif len(s) < 80:
        errors.append("%s: summary too short (%d chars)" % (n, len(s)))

    v = str(a.get("lastSeen", ""))
    m = re.match(r"([A-Za-z]+)\.?\s+(20\d{2})", v)
    if m and m.group(1) not in MONTH_RANK:
        errors.append("%s: unrecognised month token %r in lastSeen" % (n, v))
    elif not re.search(r"(20\d{2})", v):
        errors.append("%s: unparseable lastSeen %r" % (n, v))
    sc = seen_score(v)
    if sc > NOW_SCORE:
        errors.append("%s: lastSeen in the future %r" % (n, v))
    # a year-only date means 'somewhere in that year', so compare at year
    # granularity whenever either side is year-only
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
    if a.get("lastSeenPrecision") == "verified" and not m:
        errors.append("%s: verified precision on a year-only date %r" % (n, v))

# ---------- alias collisions across records ----------
owner = {}
for a in actors:
    for al in [a["name"]] + a.get("aliases", []):
        k = (al or "").strip().lower()
        if k in owner and owner[k] != a["name"]:
            errors.append("alias %r shared by %r and %r" % (al, owner[k], a["name"]))
        owner[k] = a["name"]

# ---------- duplicate bullets ----------
for a in actors:
    nn = [re.sub(r"[^a-z0-9]", "", (x or "").lower()) for x in a["notable"]]
    if len(nn) != len(set(nn)):
        errors.append("%s: duplicate notable bullets" % a["name"])

# ---------- population warnings ----------
unknown_origin = [a["name"] for a in actors if a["origin"] == "Unknown"]
if len(unknown_origin) > len(actors) * 0.20:
    warns.append("%d records (%.0f%%) still have origin Unknown"
                % (len(unknown_origin), 100.0 * len(unknown_origin) / len(actors)))
_year_only = [a["name"] for a in actors
              if re.match(r"^20\d{2}$", str(a.get("lastSeen", "")))]
if _year_only:
    warns.append("%d records carry a year-only last-seen date (the public record supports the "
                 "year but no month); all of them are marked estimated" % len(_year_only))
tracked = [a["name"] for a in actors if a.get("status") == "Tracked"]
if len(tracked) > len(actors) * 0.20:
    warns.append("%d records (%.0f%%) still carry the generic status Tracked"
                % (len(tracked), 100.0 * len(tracked) / len(actors)))

# ---------- the page must not quote a figure the dataset does not support ----------
try:
    page = io.open(os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'index.html'),
                   encoding='utf-8').read()
except Exception:
    page = ''
# ---------- a tracker row describes ONE operation ----------
# A tracker citation that belongs to another actor is mis-attributed, and two
# records citing the same row count its incidents twice - which inflates the
# headline figure on the page.
try:
    _tev = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                       "tracker_evidence_dec2026.json"), encoding="utf-8"))
except Exception:
    _tev = {}
_row_by_url = {e["source"].rstrip("/"): (slug, e) for slug, e in _tev.items()}
_cited = {}
for a in actors:
    for u in (a.get("sources") or []):
        key = u.rstrip("/")
        if key in _row_by_url:
            _cited.setdefault(key, []).append(a)
for key, owners in _cited.items():
    if len(owners) > 1:
        errors.append("tracker row %s is cited by %d records (%s) - its incidents are counted twice"
                      % (key.split("/threat/")[-1], len(owners), ", ".join(o["name"] for o in owners)))
    slug, row = _row_by_url[key]
    for o in owners:
        if o["incidents"] != row["incidents"]:
            errors.append("%s cites the %s tracker row but carries %s incidents, not the row's %s"
                          % (o["name"], row["name"], o["incidents"], row["incidents"]))

# citations that the URL audit found to be genuinely gone must not come back
_gone = []
try:
    _rep = json.load(open(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                     "audit_source_urls.json"), encoding="utf-8"))
    _gone = [x["url"] for x in _rep.get("not_resolving", [])]
except Exception:
    _gone = []
if _gone:
    for a in actors:
        for u in (a.get("sources") or []):
            if u in _gone:
                errors.append("%s: cites a URL that no longer resolves (%s)" % (a["name"], u))

if page:
    m = re.search(r'(\d[\d,]*) of (\d[\d,]*) actors currently carry cited sources', page)
    if m:
        got = (int(m.group(1).replace(',', '')), int(m.group(2).replace(',', '')))
        want = (sum(1 for a in actors if primary_sources(a)), len(actors))
        if got != want:
            errors.append('index.html cites %s actors with sources but the dataset has %s' % (got, want))
    else:
        errors.append('index.html no longer states how many actors carry cited sources')
    m2 = re.search(r'(\d[\d,]*) threat actors</strong> across (\d+) actor types and (\d+) origins, '
                   r'carrying (\d[\d,]*) tracked incidents', page)
    if m2:
        got2 = (int(m2.group(1).replace(',', '')), int(m2.group(2)), int(m2.group(3)),
                 int(m2.group(4).replace(',', '')))
        want2 = (len(actors), len({a['type'] for a in actors}), len({a['origin'] for a in actors}),
                  sum(a['incidents'] for a in actors))
        if got2 != want2:
            errors.append('index.html hero quotes %s but the dataset says %s' % (got2, want2))
    else:
        errors.append('index.html hero banner no longer states the headline figures')
else:
    errors.append('index.html could not be read for the page-figure gate')

# ---------- one dated update notice ----------
if page:
    n_dec = len(re.findall(r"(?:November|December) 2026 Refresh", page))
    if n_dec != 1:
        errors.append("index.html carries %d dated 'Month 2026 Refresh' notices; exactly one is allowed" % n_dec)
    parser = _VisibleText()
    parser.feed(page)
    visible = " ".join(parser.parts)
    months = re.findall(r"\b(?:November|December)\b", visible)
    if len(months) != 1:
        errors.append("index.html visible copy mentions November/December %d times; the update month must appear once (hero heading only)" % len(months))
    if "December 2026 Refresh" not in page:
        errors.append("index.html hero does not carry the December 2026 Refresh heading")
    if "Intel updated November 2026" in page or "Intel updated December 2026" in page:
        errors.append("index.html status pill still carries an update date")
    if page.count("through Dec-2026") < 2:
        errors.append("index.html reporting cutoff was not moved to Dec-2026")

print("VALIDATION (December 2026 gate) - %d records" % len(actors))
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
    print()
    print("WARNINGS (%d):" % len(warns))
    for w in warns[:20]:
        print("   !", w)
print()
print("records          :", len(actors))
print("incidents total  :", sum(a["incidents"] for a in actors))
print("with sources     :", sum(1 for a in actors if a.get("sources")))
print("with targets     :", sum(1 for a in actors if a.get("targets")))
print("with firstSeen   :", sum(1 for a in actors if a.get("firstSeen")))
print("verified dates   :", sum(1 for a in actors if a["lastSeenPrecision"] == "verified"))
print("placeholders     :", sum(1 for a in actors if PLACEHOLDER in (a.get("summary") or "").lower()))
print("unknown origin   :", len(unknown_origin))
print("generic Tracked  :", len(tracked))
print("types / origins  : %d / %d" % (len({a["type"] for a in actors}), len({a["origin"] for a in actors})))
sys.exit(1 if errors else 0)
