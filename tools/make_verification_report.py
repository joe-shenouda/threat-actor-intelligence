# -*- coding: utf-8 -*-
"""Write VERIFICATION-2026-11-27.md - the dated verification report.

The report is the evidence pack's own output with a header that states the
figures of the build it was produced from. It is generated, never hand-written,
so it cannot drift away from the shipped dataset.

Also writes tools/evidence_run.json, which records the exit code and the
timestamp of the run, so the receipt can quote it instead of re-running the
whole pack a second time.

Run from the project root:  python tools/make_verification_report.py
"""
import io, json, os, subprocess, sys, time

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
DATA = "intel-data.json"
OUT = "VERIFICATION-2026-11-27.md"
META = os.path.join("tools", "evidence_run.json")

PIVOT = ("attack.mitre.org/search/", "malpedia.caad.fkie.fraunhofer.de/search",
         "www.google.com/search")


def primary(a):
    return [s for s in (a.get("sources") or [])
            if not any(p in s for p in PIVOT)]


actors = json.load(open(DATA, encoding="utf-8"))
cited = set()
for a in actors:
    cited.update(a.get("sources") or [])
audit = json.load(open(os.path.join("tools", "audit_source_urls.json"), encoding="utf-8"))
gone = [x["url"] for x in audit.get("not_resolving", [])]
still_cited = [u for u in gone if u in cited]

N = len(actors)
INC = sum(a["incidents"] for a in actors)
ver = sum(1 for a in actors if a.get("lastSeenPrecision") == "verified")
est = sum(1 for a in actors if a.get("lastSeenPrecision") == "estimated")
tgt = sum(1 for a in actors if a.get("targets"))
fs = sum(1 for a in actors if a.get("firstSeen"))
prim = sum(1 for a in actors if primary(a))
place = sum(1 for a in actors
            if "refer to the open-source research links" in (a.get("summary") or "").lower())

r = subprocess.run([sys.executable, os.path.join("tools", "evidence_pack.py")],
                   cwd=ROOT, capture_output=True, text=True, encoding="utf-8",
                   errors="replace")
pack = r.stdout or ""
if r.returncode != 0:
    sys.stderr.write((r.stderr or "")[-1500:])
    sys.exit("FATAL: the evidence pack failed (exit %d)" % r.returncode)

head = [
    "Verification report - Threat Actor Intelligence Platform",
    "=" * 74,
    "",
    "Generated %s by tools/make_verification_report.py." % time.strftime("%d %B %Y"),
    "Re-run it at any time:  python tools/make_verification_report.py",
    "",
    "The shipped build:",
    "  records                 : %s" % format(N, ","),
    "  logged incidents        : %s" % format(INC, ","),
    "  actor types             : %s" % len({a["type"] for a in actors}),
    "  origin countries        : %s" % len({a["origin"] for a in actors}),
    "  with a primary citation : %s of %s" % (format(prim, ","), format(N, ",")),
    "  with target sectors     : %s of %s" % (format(tgt, ","), format(N, ",")),
    "  with a first-seen date  : %s of %s" % (format(fs, ","), format(N, ",")),
    "  verified last-seen      : %s" % format(ver, ","),
    "  estimated last-seen     : %s" % format(est, ","),
    "  placeholder summaries   : %s" % format(place, ","),
    "  unique URLs cited       : %s" % format(len(cited), ","),
    "  URLs audited            : %s" % format(audit.get("unique_urls", 0), ","),
    "  gone URLs pruned        : %s" % format(len(gone), ","),
    "  gone URLs still cited   : %s" % format(len(still_cited), ","),
    "",
    "The figures quoted in the earlier review - 744 records, 31,872 incidents,",
    "38 merges, 404 verified dates - describe the build BEFORE the three findings",
    "were fixed. Those were the numbers that were wrong; they are corrected here.",
    "=" * 74,
    "",
]

with io.open(OUT, "w", encoding="utf-8", newline="") as f:
    f.write("\n".join(head) + "\n")
    f.write(pack)
    if not pack.endswith("\n"):
        f.write("\n")

idem = [l.strip() for l in pack.splitlines() if "matches shipped data" in l or "idempotent" in l]
meta = {"exit": r.returncode, "finished": time.strftime("%Y-%m-%d %H:%M:%S"),
        "report": OUT, "idempotence_lines": idem}
json.dump(meta, io.open(META + ".tmp", "w", encoding="utf-8"), ensure_ascii=False, indent=1)
os.replace(META + ".tmp", META)

print("wrote", OUT, os.path.getsize(OUT), "bytes")
print("evidence pack exit", r.returncode)
for l in idem:
    print("   ", l)
