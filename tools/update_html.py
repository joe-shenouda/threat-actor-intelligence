# -*- coding: utf-8 -*-
"""October 2026 update of index.html (presentation layer)."""
import io, sys
sys.stdout.reconfigure(encoding="utf-8")
P = "index.html"
html = io.open(P, encoding="utf-8").read()
orig = html

REPL = [
 # --- header pill + what's-new badge ---
 ("<span class=\"updated-pill\"><span class=\"dot\">\u25cf</span> Intel updated September 2026</span>",
  "<span class=\"updated-pill\"><span class=\"dot\">\u25cf</span> Intel updated October 2026</span>"),

 ("\u2728 September 2026 refresh: 21 new deep-enriched actors added (DeadLock, Warlock, Scattered LAPSUS$ Hunters, Silk Typhoon refresh, The Gentlemen, Chaos, Gunra, Eldorado, Interlock, Embargo, Colt, MISSION2025, STAC4749, Storm-1175, Water Curupira, GXC Team, Tracer Kitsune, Insula Group, Silent Lynx, Anubis, Lone None, Crypto24, Ghost/Cring, Nitrogen, NightSpire) and every marquee group re-verified against Sept-2026 reporting.",
  "\u2728 October 2026 refresh: 12 new actors added \u2014 headlined by <strong>Integrity Technology Group</strong>, the China-based access broker named in joint advisory AA26-281A \u2014 plus the 2026 ransomware wave (KryBit, 0APT, Settra, Insomnia, Aurora, Bavacai, M3Rx, 3AM, Icarus, Payload) and Storm-2460. <strong>29 duplicate profiles merged</strong> and 15 marquee groups re-verified against October 2026 reporting."),

 # --- hero banner ---
 ("<h3>\U0001f6f0\ufe0f September 2026 Refresh \u2014 Now the Most Complete Edition Yet</h3>",
  "<h3>\U0001f6f0\ufe0f October 2026 Refresh \u2014 Now the Most Complete Edition Yet</h3>"),

 ("<p>21 new deep-enriched actors (DeadLock, Warlock, Scattered LAPSUS$ Hunters, Silk Typhoon refresh, The Gentlemen, Chaos, Gunra, Eldorado, Interlock, Embargo, Colt, MISSION2025, STAC4749, Storm-1175, Water Curupira, GXC Team, Tracer Kitsune, Insula Group, Silent Lynx, Anubis, Lone None, Crypto24, Ghost/Cring, Nitrogen, NightSpire) added, 60+ top tracked groups re-verified against Sept-2026 reporting, and every actor now carries a verified or best-estimate <strong>Last Seen</strong> date.</p>",
  "<p>12 new actors added, headlined by <strong>Integrity Technology Group</strong> \u2014 the China-based access broker exposed in joint advisory AA26-281A (8 Oct 2026) \u2014 alongside the 2026 ransomware wave (KryBit, 0APT, Settra, Insomnia, Aurora, Bavacai, M3Rx, 3AM, Icarus, Payload) and Storm-2460. <strong>29 duplicate profiles merged</strong> (Lazarus/APT38/Covellite, Mustang Panda/APT23, Conti/FIN12/Gold Ulrick and more), the <strong>type taxonomy consolidated from 16 values to 13</strong>, and 15 marquee groups re-verified \u2014 Qilin, Akira, DragonForce and LockBit all restored to their correct 2026 activity levels.</p>"),

 # --- footer / modal disclaimer ---
 ("Severity, status, targets and notable campaigns reflect open-source reporting through Sept-2026 (2025-2026).",
  "Severity, status, targets and notable campaigns reflect open-source reporting through Oct-2026 (2025-2026)."),
 ("Intelligence compiled from open-source reporting through Sept-2026.",
  "Intelligence compiled from open-source reporting through Oct-2026."),
]

# --- defensive fix: 'Sept' was missing from MONTH_RANK, silently degrading
#     lastSeen sorting to year-only granularity. Accept all common spellings.
MONTH_OLD = "const MONTH_RANK = {Jan:1,January:1,Feb:2,February:2,Mar:3,March:3,Apr:4,April:4,May:5,Jun:6,June:6,\n        Jul:7,July:7,Aug:8,August:8,Sep:9,September:9,Oct:10,October:10,Nov:11,November:11,Dec:12,December:12};"
MONTH_NEW = "const MONTH_RANK = {Jan:1,January:1,Feb:2,February:2,Mar:3,March:3,Apr:4,April:4,May:5,Jun:6,June:6,\n        Jul:7,July:7,Aug:8,August:8,Sep:9,Sept:9,September:9,Oct:10,October:10,Nov:11,November:11,Dec:12,December:12};"

applied, missed = 0, []
for old, new in REPL:
    if old in html:
        html = html.replace(old, new, 1)
        applied += 1
    else:
        missed.append(old[:70])

if MONTH_OLD in html:
    html = html.replace(MONTH_OLD, MONTH_NEW, 1)
    applied += 1
    print("MONTH_RANK hardened: added 'Sept' alias (was silently breaking lastSeen sorting)")
elif MONTH_NEW in html:
    print("MONTH_RANK already hardened")
else:
    missed.append("MONTH_RANK block")

if missed:
    sys.exit("FATAL: these HTML fragments were not found:\n  " + "\n  ".join(missed))

io.open(P, "w", encoding="utf-8", newline="").write(html)
print("HTML replacements applied: %d/%d" % (applied, len(REPL) + 1))
print("index.html: %d -> %d bytes" % (len(orig), len(html)))
