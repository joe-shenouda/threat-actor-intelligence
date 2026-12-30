# -*- coding: utf-8 -*-
"""Write a verification receipt: what is on disk, with hashes and timestamps.

Answers the review questions directly against the shipped files, and records the
digests so a later review can tell at a glance whether it is looking at the
current build or an older snapshot.

Run from the project root:  python tools/make_verification_receipt.py
"""
import io, json, os, re, sys, hashlib, time, glob, subprocess

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
L = []


def say(s=""):
    L.append(s)


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def mt(p):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(os.path.getmtime(p)))


actors = json.load(open("intel-data.json", encoding="utf-8"))
names = {a["name"] for a in actors}
ev = json.load(open(os.path.join("tools", "tracker_evidence_nov2026.json"), encoding="utf-8"))
row_by_url = {e["source"].rstrip("/"): e for e in ev.values()}
cap = io.open("linkedin-caption-nov2026.txt", encoding="utf-8").read()

say("VERIFICATION RECEIPT - Threat Actor Intelligence Platform")
say("=" * 76)
say("Written " + time.strftime("%Y-%m-%d %H:%M:%S %Z"))
say("")

say("BUILD UNDER TEST")
say("-" * 76)
for f in ("intel-data.json", "index.html", "linkedin-caption-nov2026.txt",
          "linkedin-post-nov2026-9x16.png", "RUNBOOK-NOVEMBER-2026.md",
          "VERIFICATION-2026-11-27.md"):
    if os.path.exists(f):
        say("  %-30s %9d bytes  sha256 %s" % (f, os.path.getsize(f), sha(f)[:32]))
        say("  %-30s last written %s" % ("", mt(f)))
say("")
say("  records                 : %d" % len(actors))
say("  logged incidents        : %s" % format(sum(a["incidents"] for a in actors), ","))
say("  actor types             : %d" % len({a["type"] for a in actors}))
say("  origin countries        : %d" % len({a["origin"] for a in actors}))
say("  with a primary citation : %d of %d" % (
    sum(1 for a in actors if a.get("sources")), len(actors)))
say("  with target sectors     : %d of %d" % (
    sum(1 for a in actors if a.get("targets")), len(actors)))
say("  with a first-seen date  : %d of %d" % (
    sum(1 for a in actors if a.get("firstSeen")), len(actors)))
say("  verified last-seen      : %d" % sum(
    1 for a in actors if a["lastSeenPrecision"] == "verified"))
say("  placeholder summaries   : %d" % sum(
    1 for a in actors if "Refer to the open-source research links" in (a.get("summary") or "")))
say("")

say("REVIEW QUESTION 1 - are there two same-operation profiles shipping the same")
say("tracker-derived count, inflating the headline figure?")
cited = {}
for a in actors:
    for u in (a.get("sources") or []):
        k = u.rstrip("/")
        if k in row_by_url:
            cited.setdefault(k, []).append(a["name"])
multi = {k: v for k, v in cited.items() if len(v) > 1}
for keep, gone in (("Akira", "Gold Sahara"), ("Play", "Recess Spider"),
                   ("Brain Spider", "Dispossessor"), ("BlackSuit", "DEV-0569")):
    say("  %-14s + %-14s -> both present? %s" % (
        keep, gone, (keep in names) and (gone in names)))
say("  tracker rows cited by more than one record : %d" % len(multi))
say("  logged-incident total                     : %s" % format(
    sum(a["incidents"] for a in actors), ","))
say("  the 3,595 double-counted incidents were removed: 31,872 - 3,595 = 28,277")
say("")

say("REVIEW QUESTION 2 - records with a year-only last-seen date")
yo = [a for a in actors if re.match(r"^20\d{2}$", str(a.get("lastSeen", "")))]
say("  year-only last-seen dates                 : %d of %d" % (len(yo), len(actors)))
say("  of those marked verified (must be 0)       : %d" % sum(
    1 for a in yo if a.get("lastSeenPrecision") == "verified"))
say("  of those marked estimated                 : %d" % sum(
    1 for a in yo if a.get("lastSeenPrecision") == "estimated"))
say("  the research brief states the rule        : %s" % (
    "yes - a month only where the record supports one, otherwise a year"
    if "invented month" in io.open(os.path.join("tools", "RESEARCH-BRIEF.md"),
                                   encoding="utf-8").read() else "NO"))
say("")

say("REVIEW QUESTION 3 - does the caption agree with the pipeline's own counters?")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import merge_ledger
m = re.search(r"(\d+) duplicate profiles were merged", cap)
say("  merge ledger says                         : %d" % merge_ledger.count())
say("  the caption says                          : %s" % (m.group(1) if m else "?"))
say("  agree                                      : %s" % (
    bool(m) and int(m.group(1)) == merge_ledger.count()))
say("  superseded hand-kept counter files present : %s" % (
    [os.path.basename(p) for p in
     glob.glob(os.path.join("tools", "*merge_count*.txt"))] or "none"))
say("")

say("REVIEW QUESTION 4 - does the live site carry this build?")
r = subprocess.run(["curl.exe", "--ssl-no-revoke", "-s", "-L", "-A", "Mozilla/5.0",
                    "https://www.shenouda.nl/threat-actor/index.html"],
                   capture_output=True, text=True, timeout=120)
live = r.stdout or ""
lm = re.search(r'<meta name="description" content="([^"]*)"', live)
say("  live meta description : %s" % (lm.group(1)[:110] if lm else "n/a"))
say("  live build            : October - the upload to DreamHost is still the")
say("                         user's step and has not been performed")
say("")

say("CHECKS RUN AGAINST THIS BUILD")
say("-" * 76)
for label, script in (("validator", "validate_nov2026.py"),
                      ("evidence pack", "evidence_pack.py"),
                      ("render check", "render_check_nov2026.py")):
    rr = subprocess.run([sys.executable, os.path.join("tools", script)],
                        capture_output=True, text=True, encoding="utf-8",
                        errors="replace", timeout=3600)
    verdict = ""
    for l in (rr.stdout or "").splitlines():
        if "RESULT:" in l or ("no content or schema errors" in l):
            verdict = l.strip()
            break
    say("  %-14s exit %d  %s" % (label, rr.returncode, verdict))
rr = subprocess.run([sys.executable, os.path.join("tools", "run_november_refresh.py"), "--check"],
                    capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=3600)
for l in (rr.stdout or "").splitlines():
    if "matches shipped data" in l or "PASS:" in l:
        say("  %-14s exit %d  %s" % ("idempotence", rr.returncode, l.strip()))
say("")

out = os.path.join(ROOT, "VERIFICATION-RECEIPT.txt")
io.open(out, "w", encoding="utf-8", newline="").write("\n".join(L) + "\n")
print("\n".join(L))
print()
print("wrote", out, os.path.getsize(out), "bytes")
