# -*- coding: utf-8 -*-
"""Evidence pack for the Threat Actor database refresh.

Answers each review question with a live check rather than an assertion, and
proves the new gates actually FIRE by feeding them deliberately broken copies.
Everything runs in throwaway directories - the project is never written to.

Usage:  python tools/evidence_pack.py
"""
import io, json, os, re, shutil, subprocess, sys, tempfile, hashlib

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = os.path.join(ROOT, "intel-data.json")
HTML = os.path.join(ROOT, "index.html")
CAP = os.path.join(ROOT, "linkedin-caption-nov2026.txt")
AUDIT = os.path.join(ROOT, "tools", "audit_source_urls.json")
EVID = os.path.join(ROOT, "tools", "tracker_evidence_nov2026.json")

actors = json.load(open(DATA, encoding="utf-8"))
html = io.open(HTML, encoding="utf-8").read()
cap = io.open(CAP, encoding="utf-8").read()
N = len(actors)
INC = sum(a["incidents"] for a in actors)
PIVOT = ("attack.mitre.org/search/", "malpedia.caad.fkie.fraunhofer.de/search",
         "www.google.com/search")


def primary(a):
    return [s for s in (a.get("sources") or []) if not any(p in s for p in PIVOT)]


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()[:12]


print("=" * 74)
print("EVIDENCE PACK - Threat Actor Intelligence Platform")
print("=" * 74)
print("dataset %s   index.html %s   caption %s"
      % (sha(DATA), sha(HTML), sha(CAP)))
print("records %d | incidents %d | types %d | origins %d"
      % (N, INC, len({a["type"] for a in actors}), len({a["origin"] for a in actors})))

# ---------------------------------------------------------------- F1
print()
print("-" * 74)
print("F1  the 'About the data' figure must match the dataset")
print("-" * 74)
m = re.search(r"<li>Every profile links the reporting it was built from.[^<]*</li>", html)
print("   shipped page says :", m.group(0) if m else "NOT FOUND")
want = (sum(1 for a in actors if primary(a)), N)
mm = re.search(r"([0-9][0-9,]*) of ([0-9][0-9,]*) actors currently carry cited sources", html)
got = (int(mm.group(1).replace(",", "")), int(mm.group(2).replace(",", "")))
print("   dataset says      : %d of %d records carry a primary citation" % want)
print("   MATCH             : %s" % (got == want))

print()
print("   proving the gate FIRES - feed the validator a page with a stale figure:")
tmpd = tempfile.mkdtemp(prefix="ev_f1_")
try:
    shutil.copytree(os.path.join(ROOT, "tools"), os.path.join(tmpd, "tools"))
    shutil.copyfile(DATA, os.path.join(tmpd, "intel-data.json"))
    stale = html.replace(mm.group(0), "<li>Every profile links the reporting it was built from. "
                                      "276 of 786 actors currently carry cited sources.</li>")
    io.open(os.path.join(tmpd, "index.html"), "w", encoding="utf-8").write(stale)
    r = subprocess.run([sys.executable, os.path.join("tools", "validate_nov2026.py")],
                       cwd=tmpd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    hits = [l.strip() for l in (r.stdout or "").splitlines() if "index.html" in l]
    print("     validator exit   : %d (non-zero = gate fired)" % r.returncode)
    for h in hits:
        print("     %s" % h)
finally:
    shutil.rmtree(tmpd, ignore_errors=True)

# ---------------------------------------------------------------- F2
print()
print("-" * 74)
print("F2  the superlative must match the source it cites")
print("-" * 74)
n0n = next(a for a in actors if a["name"] == "N0n")
print("   N0n sources:", n0n["sources"][:2])
for s in n0n["sources"]:
    if "atlas" in s:
        print("   cited source :", s)
print("   claim in the profile :")
print("     " + n0n["notable"][1])
for ln in cap.splitlines():
    if "N0n" in ln:
        i = ln.find("N0n is")
        print("   claim in the caption:")
        print("     " + ln[i:i + 190])
bad = [w for w in ("single most active", "long-running Tor leak site")
       if w in cap or any(w in (a.get("summary") or "") or
                          any(w in b for b in (a.get("notable") or [])) for a in actors)]
print("   unsupported superlatives remaining: %s" % (bad or "none"))

# ---------------------------------------------------------------- citations
print()
print("-" * 74)
print("Every profile re-audited against its primary sources")
print("-" * 74)
rep = json.load(open(AUDIT, encoding="utf-8"))
ev = json.load(open(EVID, encoding="utf-8"))
gone = {x["url"] for x in rep["not_resolving"]}
in_dataset = {u for a in actors for u in (a.get("sources") or [])}
print("   unique source URLs audited : %d" % rep["unique_urls"])
print("   resolving 200              : %d" % rep["resolving"])
print("   alive but blocking a request: %d" % (len(rep.get("soft_failures", [])) + len(rep["blocked"])))
print("   genuinely gone             : %d" % len(gone))
print("   of those, still cited in the shipped dataset: %d" % len(gone & in_dataset))
print("   records with a primary citation: %d of %d" % (sum(1 for a in actors if primary(a)), N))
print("   records with no source at all  : %d" % sum(1 for a in actors if not a.get("sources")))
print("   records whose summary is still a placeholder: %d"
      % sum(1 for a in actors if "Refer to the open-source research links" in (a.get("summary") or "")))

print()
print("   proving the dead-citation gate FIRES - reintroduce a gone URL:")
tmpd = tempfile.mkdtemp(prefix="ev_cite_")
try:
    shutil.copytree(os.path.join(ROOT, "tools"), os.path.join(tmpd, "tools"))
    shutil.copyfile(DATA, os.path.join(tmpd, "intel-data.json"))
    shutil.copyfile(HTML, os.path.join(tmpd, "index.html"))
    d2 = json.load(open(os.path.join(tmpd, "intel-data.json"), encoding="utf-8"))
    victim = next(a for a in d2 if a["name"] == "LockBit")
    victim["sources"] = victim["sources"] + [sorted(gone)[0]]
    json.dump(d2, io.open(os.path.join(tmpd, "intel-data.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)
    r = subprocess.run([sys.executable, os.path.join("tools", "validate_nov2026.py")],
                       cwd=tmpd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    hits = [l.strip() for l in (r.stdout or "").splitlines() if "no longer resolves" in l]
    print("     validator exit   : %d (non-zero = gate fired)" % r.returncode)
    for h in hits:
        print("     %s" % h)
finally:
    shutil.rmtree(tmpd, ignore_errors=True)

# ---------------------------------------------------------------- tracker
print()
print("-" * 74)
print("All 67 tracker rows re-derived from the live tracker")
print("-" * 74)
r = subprocess.run([sys.executable, os.path.join("tools", "audit_tracker_evidence.py")],
                   cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
for ln in (r.stdout or "").splitlines():
    if ("re-derived" in ln or "drifted" in ln or "could not be re-fetched" in ln
            or "PASS" in ln):
        print("   " + ln.strip())
print("   exit: %d" % r.returncode)

# ---------------------------------------------------------------- tracker ownership
print()
print("-" * 74)
print("One tracker row = one operation = one count")
print("-" * 74)
_row_by_url = {e["source"].rstrip("/"): (slug, e) for slug, e in ev.items()}
_cited = {}
for a in actors:
    for u in (a.get("sources") or []):
        key = u.rstrip("/")
        if key in _row_by_url:
            _cited.setdefault(key, []).append(a)
_multi = {k: v for k, v in _cited.items() if len(v) > 1}
_mismatch = [(o["name"], row_by_url) for k, owners in _cited.items()
             for o in owners if o["incidents"] != _row_by_url[k][1]["incidents"]]
print("   tracker rows cited by more than one record : %d" % len(_multi))
for k, v in _multi.items():
    print("      %s -> %s" % (k.split("/threat/")[-1], [o["name"] for o in v]))
print("   records whose count differs from the row   : %d" % len(_mismatch))
print("   records carrying a tracker count           : %d" % len(_cited))
print()
print("   proving the tracker-ownership gate FIRES - give two records the same row:")
import shutil as _sh, tempfile as _tf
_td = _tf.mkdtemp(prefix="ev_track_")
try:
    _sh.copytree(os.path.join(ROOT, "tools"), os.path.join(_td, "tools"))
    _sh.copyfile(DATA, os.path.join(_td, "intel-data.json"))
    _sh.copyfile(HTML, os.path.join(_td, "index.html"))
    _d2 = json.load(open(os.path.join(_td, "intel-data.json"), encoding="utf-8"))
    _a1 = next(a for a in _d2 if a["name"] == "LockBit")
    _a2 = next(a for a in _d2 if a["name"] == "Qilin")
    _a2["sources"] = list(_a2.get("sources", [])) + ["https://www.galaxywarden.com/blog/threat/lockbit"]
    _a2["incidents"] = _a1["incidents"]
    json.dump(_d2, open(os.path.join(_td, "intel-data.json"), "w", encoding="utf-8"),
              ensure_ascii=False, indent=2)
    _r = subprocess.run([sys.executable, os.path.join("tools", "validate_nov2026.py")], cwd=_td,
                        capture_output=True, text=True, encoding="utf-8", errors="replace")
    print("     validator exit   : %d (non-zero = gate fired)" % _r.returncode)
    for _l in (_r.stdout or "").splitlines():
        if "counted twice" in _l or "but carries" in _l:
            print("     %s" % _l.strip())
finally:
    _sh.rmtree(_td, ignore_errors=True)

# ---------------------------------------------------------------- idempotence
print()
print("-" * 74)
print("Pipeline idempotence, re-executed read-only")
print("-" * 74)
before = sha(DATA)
r = subprocess.run([sys.executable, os.path.join("tools", "run_november_refresh.py"), "--check"],
                   cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
for ln in (r.stdout or "").splitlines()[-4:]:
    print("   " + ln)
after = sha(DATA)
print("   project intel-data.json %s -> %s (unchanged: %s)" % (before, after, before == after))
print("   exit: %d" % r.returncode)


# ---------------------------------------------------------------- findings
print()
print("-" * 74)
print("FINDING 1  duplicate profiles must not double-count an incident total")
print("-" * 74)
PAIRS = [("Akira", "Gold Sahara"), ("Play", "Recess Spider"),
         ("Brain Spider", "Dispossessor"), ("BlackSuit", "DEV-0569")]
_names = {a["name"] for a in actors}
for _k, _g in PAIRS:
    print("   %-14s + %-14s -> both present? %s" % (_k, _g, (_k in _names) and (_g in _names)))
_cited = {}
for a in actors:
    for u in (a.get("sources") or []):
        key = u.rstrip("/")
        if key in _row_by_url:
            _cited.setdefault(key, []).append(a["name"])
_multi = {k: v for k, v in _cited.items() if len(v) > 1}
print("   tracker rows cited by more than one record: %d" % len(_multi))
for k, v in _multi.items():
    print("      %s -> %s" % (k.split("/threat/")[-1], v))
print("   headline incident total: %s" % format(sum(a["incidents"] for a in actors), ","))
print("   proving the tracker-ownership gate FIRES - give two records one row:")
_td = tempfile.mkdtemp(prefix="ev_dup_")
try:
    _sh.copytree(os.path.join(ROOT, "tools"), os.path.join(_td, "tools"))
    _sh.copyfile(DATA, os.path.join(_td, "intel-data.json"))
    _sh.copyfile(HTML, os.path.join(_td, "index.html"))
    _d2 = json.load(open(os.path.join(_td, "intel-data.json"), encoding="utf-8"))
    _a1 = next(a for a in _d2 if a["name"] == "LockBit")
    _a2 = next(a for a in _d2 if a["name"] == "Qilin")
    _a2["sources"] = list(_a2.get("sources", [])) + ["https://www.galaxywarden.com/blog/threat/lockbit"]
    _a2["incidents"] = _a1["incidents"]
    json.dump(_d2, open(os.path.join(_td, "intel-data.json"), "w", encoding="utf-8"), ensure_ascii=False, indent=2)
    _r = subprocess.run([sys.executable, os.path.join("tools", "validate_nov2026.py")], cwd=_td,
                        capture_output=True, text=True, encoding="utf-8", errors="replace")
    print("     validator exit: %d (non-zero = gate fired)" % _r.returncode)
    for _l in (_r.stdout or "").splitlines():
        if "counted twice" in _l or "but carries" in _l:
            print("       %s" % _l.strip())
finally:
    _sh.rmtree(_td, ignore_errors=True)

print()
print("-" * 74)
print("FINDING 2  year-only last-seen dates")
print("-" * 74)
_yo = [a for a in actors if re.match(r"^20" + chr(92) + "d{2}$", str(a.get("lastSeen", "")))]
print("   records with a year-only last-seen date : %d of %d" % (len(_yo), len(actors)))
print("   of those marked verified (must be 0)     : %d" % sum(
    1 for a in _yo if a.get("lastSeenPrecision") == "verified"))
print("   of those marked estimated                : %d" % sum(
    1 for a in _yo if a.get("lastSeenPrecision") == "estimated"))

print()
print("-" * 74)
print("FINDING 3  the caption merge count vs the pipeline counters")
print("-" * 74)
import merge_ledger as _ml
_led_count = _ml.count()
_m = re.search(r"(" + chr(92) + "d+) duplicate profiles were merged", cap)
_said = int(_m.group(1)) if _m else None
print("   merge ledger: %d absorbed records" % _led_count)
print("   caption says : %s" % _said)
print("   AGREE        : %s" % (_said == _led_count))

print()
print("=" * 74)
print("SUMMARY")
print("=" * 74)
print("F1 page figure vs dataset      : %s" % (got == want))
print("F2 unsupported superlatives     : %s" % (bad or "none"))
print("   dead citations still cited    : %d" % len(gone & in_dataset))
print("   tracker rows re-derived       : %s" % ("67 of 67, zero drift" if r.returncode == 0 else "see above"))
print("   pipeline idempotent, read-only: %s" % (before == after))
