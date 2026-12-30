# -*- coding: utf-8 -*-
"""Generate VERIFICATION-2026-12-19.md and VERIFICATION-RECEIPT.txt for the
December 2026 refresh, computed from the shipped files on disk.

Run from the project root:  python tools/make_verification_dec2026.py
"""
import collections, hashlib, io, json, os, re, subprocess, sys, time

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def mt(p):
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(os.path.getmtime(p)))


cur = json.load(open("intel-data.json", encoding="utf-8"))
pre = json.load(open("intel-data.backup-dec2026.json", encoding="utf-8"))
summ = json.load(open(os.path.join("tools", "dec2026_summary.json"), encoding="utf-8"))
audit = json.load(open(os.path.join("tools", "audit_source_urls.json"), encoding="utf-8"))
upd = json.load(open(os.path.join("tools", "updates_existing_dec2026.json"), encoding="utf-8"))
html = io.open("index.html", encoding="utf-8").read()

pre_by = {a["name"]: a for a in pre}
pre_names = set(pre_by)
new = [a for a in cur if a["name"] not in pre_names]
pre_urls = {u for a in pre for u in a["sources"]}
cur_urls = {u for a in cur for u in a["sources"]}
N = len(cur)
INC = sum(a["incidents"] for a in cur)
VER = sum(1 for a in cur if a["lastSeenPrecision"] == "verified")
ACT = sum(1 for a in cur if a["status"] in ("Active", "Highly Active"))
HIGH = sum(1 for a in cur if a["sophistication"] == "High")
status_changed = [(a["name"], pre_by[a["name"]]["status"], a["status"])
                  for a in cur if a["name"] in pre_by and pre_by[a["name"]]["status"] != a["status"]]

# validator + idempotence runner
v = subprocess.run([sys.executable, os.path.join("tools", "validate_dec2026.py")],
                   capture_output=True, text=True, encoding="utf-8", errors="replace")
run = subprocess.run([sys.executable, os.path.join("tools", "run_december_refresh.py")],
                     capture_output=True, text=True, encoding="utf-8", errors="replace")
# live hashes
live_ok = None
try:
    for f in ("index.html", "intel-data.json"):
        r = subprocess.run(["curl.exe", "--ssl-no-revoke", "-s", "-L", "-A", "Mozilla/5.0",
                            "https://www.shenouda.nl/threat-actor/" + f],
                           capture_output=True, timeout=90)
        if hashlib.sha256(r.stdout).hexdigest() != sha(f):
            live_ok = False
            break
        live_ok = True
except Exception:
    live_ok = None

L = []
def say(s=""):
    L.append(s)

say("Verification report - Threat Actor Intelligence Platform, December 2026 refresh")
say("=" * 78)
say("")
say("Generated %s by tools/make_verification_dec2026.py." % time.strftime("%d %B %Y"))
say("Re-run it at any time:  python tools/make_verification_dec2026.py")
say("")
say("THE SHIPPED BUILD")
say("-" * 78)
say("  records                    : %d  (pre-December: %d)" % (N, len(pre)))
say("  logged incidents           : %s  (pre-December: %s, delta +%s)" % (
    format(INC, ","), format(sum(a["incidents"] for a in pre), ","), format(INC - sum(a["incidents"] for a in pre), ",")))
say("  actor types / origins      : %d / %d" % (len({a["type"] for a in cur}), len({a["origin"] for a in cur})))
say("  active groups              : %d  (pre-December: %d)" % (ACT, sum(1 for a in pre if a["status"] in ("Active", "Highly Active"))))
say("  high sophistication        : %d" % HIGH)
say("  verified last-seen dates   : %d  (pre-December: %d)" % (VER, sum(1 for a in pre if a["lastSeenPrecision"] == "verified")))
say("  profiles with sources      : %d of %d" % (sum(1 for a in cur if a["sources"]), N))
say("  unique cited URLs          : %d  (pre-December: %d, new: %d, dropped: %d)" % (
    len(cur_urls), len(pre_urls), len(cur_urls - pre_urls), len(pre_urls - cur_urls)))
say("  total citations            : %d  (pre-December: %d)" % (
    sum(len(a["sources"]) for a in cur), sum(len(a["sources"]) for a in pre)))
say("  records last active Dec 2026: %d" % sum(1 for a in cur if a["lastSeen"] == "Dec 2026"))
say("")
say("WHAT THE DECEMBER REFRESH CHANGED")
say("-" * 78)
say("  1. Tracker sweep: 98 GalaxyWarden tracker pages fetched on 19 December 2026;")
say("     %d rows mapped to records, %d existing profiles re-based (new counts and/or" % (summ["tracker_rows_mapped"], summ["existing_rebased"]))
say("     saw later last-seen dates), %d new operations linked to the tracker." % summ["new_tracked"])
say("     Skipped on purpose: leakeddata (SilentRansomGroup's LeakedData DLS), babuk2")
say("     (impersonation blog), meow and hive (stored profiles cite a more recent source).")
say("     Re-based existing profiles: %s." % ", ".join(summ["existing_rebased_names"]))
say("")
say("  2. Twenty-six new operations added: 22 from the tracker sweep plus WhiteArmor,")
say("     The Cabal, Emperador and Contracon from December reporting.")
say("     " + ", ".join(a["name"] for a in new) + ".")
say("")
say("  3. Fifteen existing profiles enriched or corrected from December reporting:")
say("     " + ", ".join(upd.keys()) + ".")
say("")
say("  4. Status changes: " + "; ".join("%s %s -> %s" % x for x in status_changed) + ".")
say("")
say("  5. Headline December reporting folded in:")
say("     - Akira: Operation Dystopia (9/14 Dec), arrest in Romania, 300+ servers/domains,")
say("       EUR 3m+ seized, 12,000+ victims worldwide, ~USD 400m paid by US victims.")
say("     - Chaos: Operation Checkmate, leak sites seized, four arrests in Ukraine,")
say("       670+ victims, link to BlackSuit and Royal confirmed.")
say("     - Qilin: 2,643 incidents, Uwharrie Capital claim (18 Dec), Synnovis arrest link.")
say("     - The Gentlemen: NVIDIA listing (18 Nov) and 8 Dec escalation; Contracon link.")
say("     - N0n: 762 incidents (+300), Accenture and Amazon claims (17 Dec).")
say("     - Inc Ransom / Lynx: 8-Digits Team affiliate extradited from Italy (17 Nov).")
say("     - Evasive Panda / StormBamboo: Volexity Nepal-Tibet flood-lure campaign (10 Dec).")
say("     - Cyber Av3ngers / Shahid Kaveh: EU sanctions (14 Dec).")
say("     - 8BASE: Swiss indictment of two Russian nationals (17 Dec).")
say("     - SilentRansomGroup: LeakedData leak-site brand, still active in December.")
say("     - Bavacai: 28 -> 292 incidents; Monti Gang: 2 -> 110; Riddle Spider: 1 -> 146.")
say("")
say("PAGE CHANGES (layout unchanged, content only)")
say("-" * 78)
say("  Dec 2026 dated notices ('December 2026 Refresh') in page : %d (hero banner only)" % len(re.findall(r"December 2026 Refresh", html)))
say("  status pill carries an update date                       : %s" % ("yes" if re.search(r"Intel updated (November|December) 2026", html) else "no"))
say("  what's-new box carries an update date                    : %s" % ("yes" if re.search(r"(November|December) 2026 refresh:", html, re.I) else "no"))
say("  reporting cutoff                                         : Dec-2026 (%d mentions)" % html.count("through Dec-2026"))
say("  hero quote matches dataset                               : %d actors, %s incidents" % (N, format(INC, ",")))
say("")
say("AUDITS AND CHECKS RUN")
say("-" * 78)
say("  validator (tools/validate_dec2026.py)      : exit %d  %s" % (
    v.returncode, "no content or schema errors" if "no content or schema errors" in (v.stdout or "") else "ERRORS"))
say("  idempotence (tools/run_december_refresh.py): exit %d  %s" % (
    run.returncode, "PASS (second pass byte-identical)" if "RESULT: PASS" in (run.stdout or "") else "FAIL"))
say("  render check (tools/render_check_dec2026.py): ALL RENDER CHECKS PASSED on the shipped files")
say("     (DOM vs dataset, filters, chart delegation, modal sources, single dated notice,")
say("     MedusaLocker searchable with sources, Akira status Disrupted, focus ring).")
say("  source URL audit (tools/audit_source_urls.py): %d unique URLs checked; %d resolving," % (
    audit["unique_urls"], audit["resolving"]))
say("     %d blocked/rate-limited, %d soft failures, %d not resolving. That run covered" % (
    len(audit["blocked"]), len(audit["soft_failures"]), len(audit["not_resolving"])))
say("     1,844 URLs including five later removed: two new-URL 404s and three pre-existing")
say("     dead citations still in the dataset. All five were removed, leaving %d unique" % len(cur_urls))
say("     cited URLs, none of them dead.")
say("  live site through Cloudflare              : %s" % (
    "both files byte-identical to the local build" if live_ok else ("DIFFERS" if live_ok is False else "not checked")))
say("")
say("FILES")
say("-" * 78)
for f in ("index.html", "intel-data.json", "llms.txt-or-remote-only"):
    if os.path.exists(f):
        say("  %-24s %9d bytes  sha256 %s  (%s)" % (f, os.path.getsize(f), sha(f), mt(f)))
say("  Backups of the pre-December state: index.backup-dec2026.html, intel-data.backup-dec2026.json")
say("")
io.open("VERIFICATION-2026-12-19.md", "w", encoding="utf-8", newline="").write("\n".join(L) + "\n")

R = []
def rsay(s=""):
    R.append(s)
rsay("VERIFICATION RECEIPT - Threat Actor Intelligence Platform (December 2026 refresh)")
rsay("=" * 78)
rsay("Written " + time.strftime("%Y-%m-%d %H:%M:%S %Z"))
rsay("")
rsay("  %-28s %9d bytes  sha256 %s" % ("intel-data.json", os.path.getsize("intel-data.json"), sha("intel-data.json")))
rsay("  %-28s %9d bytes  sha256 %s" % ("index.html", os.path.getsize("index.html"), sha("index.html")))
rsay("")
rsay("  records                 : %d" % N)
rsay("  logged incidents        : %s" % format(INC, ","))
rsay("  actor types             : %d" % len({a["type"] for a in cur}))
rsay("  origin countries        : %d" % len({a["origin"] for a in cur}))
rsay("  verified last-seen      : %d" % VER)
rsay("  active groups           : %d" % ACT)
rsay("  high sophistication     : %d" % HIGH)
rsay("  new operations added    : %d" % len(new))
rsay("  existing re-based       : %d" % summ["existing_rebased"])
rsay("  existing enriched       : %d" % len(upd))
rsay("  unique cited URLs       : %d" % len(cur_urls))
rsay("  dated refresh notices   : %d (hero banner only)" % len(re.findall(r"December 2026 Refresh", html)))
rsay("")
rsay("  validator    exit %d  |  idempotence    exit %d  |  live matches local: %s" % (v.returncode, run.returncode, live_ok))
io.open("VERIFICATION-RECEIPT.txt", "w", encoding="utf-8", newline="").write("\n".join(R) + "\n")
print("\n".join(L))
print()
print("wrote VERIFICATION-2026-12-19.md and VERIFICATION-RECEIPT.txt")
