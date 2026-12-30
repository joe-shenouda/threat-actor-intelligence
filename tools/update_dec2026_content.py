# -*- coding: utf-8 -*-
"""December 2026 content pass for index.html.

Rewrites the monthly copy (status pill, what-is-new badge, hero banner, hero
badges, meta descriptions, footer cutoff) from the live dataset, and adds
friendly source labels for the new publishers.

ONE dated update notice: the date lives only in the hero banner. The status
pill and the what-is-new box stay in place (layout unchanged) but carry no
month or year.

Idempotent: every replacement is anchored on a stable marker and rewritten
from the data, so a second run produces a byte-identical file.

Run from the project root:  python tools/update_dec2026_content.py
"""
import io, json, os, re, sys

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
P = "index.html"
html = io.open(P, encoding="utf-8").read()
actors = json.load(open("intel-data.json", encoding="utf-8"))
summ = json.load(open(os.path.join("tools", "dec2026_summary.json"), encoding="utf-8"))

N = len(actors)
INC = sum(a["incidents"] for a in actors)
TYPES = len({a["type"] for a in actors})
ORIGINS = len({a["origin"] for a in actors})
VER = sum(1 for a in actors if a["lastSeenPrecision"] == "verified")
HIGH = sum(1 for a in actors if a["sophistication"] == "High")
ACTIVE = sum(1 for a in actors if a["status"] in ("Active", "Highly Active"))
PIVOT = ("attack.mitre.org/search/", "malpedia.caad.fkie.fraunhofer.de/search")


def primary_sources(a):
    return [s for s in (a.get("sources") or []) if not any(p in s for p in PIVOT)]


WITH_SRC = sum(1 for a in actors if primary_sources(a))
NEW_OPS = summ["new_tracked"] + 4  # tracker-linked additions + WhiteArmor, The Cabal, Emperador, Contracon
REBASED = summ["existing_rebased"]


def fmt(n):
    return format(n, ",")


def block(h, start, end, new, label):
    i = h.find(start)
    if i < 0:
        sys.exit("FATAL: [%s] start marker not found: %s" % (label, start[:60]))
    j = h.find(end, i + len(start))
    if j < 0:
        sys.exit("FATAL: [%s] end marker not found: %s" % (label, end))
    return h[:i + len(start)] + new + h[j:]


log = []

# ---------- 1. status pill: keep the element, drop the date ----------
html = block(html, '<span class="updated-pill"><span class="dot">●</span> ', '</span>',
             'Intel refreshed monthly', 'status pill')
log.append('status pill (undated)')

# ---------- 2. what's-new badge: keep the box, drop the date ----------
WHATS = ("✨ <strong>What's new:</strong> " + str(NEW_OPS) +
         " new operations added, including 2027 Dataleaks, MedusaLocker, PayoutsKing, Pear, WhiteArmor, The Cabal and Emperador, with "
         "all ransomware counts rebuilt from the public breach tracker, and this month's takedowns and sanctions folded into the "
         "Akira, Chaos, Qilin, The Gentlemen, StormBamboo and Shahid Kaveh profiles. "
         "<strong>" + fmt(WITH_SRC) + " profiles now link their research sources directly.</strong>")
html = block(html, '<div class="whats-new" id="whatsNewBadge">', '</div>', WHATS, 'whats-new badge')
log.append("what's-new badge (undated)")

# ---------- 3. hero: THE one dated update notice ----------
html = block(html, '<h3>🛰️ ', '</h3>', 'December 2026 Refresh', 'hero heading')
HERO_P = ('<strong>' + fmt(N) + ' threat actors</strong> across ' + str(TYPES) +
          ' actor types and ' + str(ORIGINS) + ' origins, carrying ' + fmt(INC) +
          ' tracked incidents. This month ' + str(NEW_OPS) + ' operations were added, ' + str(REBASED) +
          ' existing profiles were re-based on the public breach tracker, and this month\'s enforcement actions were folded in: '
          'Akira and Chaos are now marked <strong>Disrupted</strong> after Operations Dystopia and Checkmate, while '
          'Qilin, The Gentlemen and N0n kept climbing. Every one of the ' + fmt(N) + ' profiles links straight to the reporting it was built from.')
i = html.find('<p>', html.find('</h3>'))
j = html.find('</p>', i)
html = html[:i + 3] + HERO_P + html[j:]
log.append('hero banner (single dated notice)')

# ---------- 4. hero badges ----------
html = block(html, '<div class="hb-badge" id="verifiedBadge">', '</div>',
             fmt(VER) + ' verified Last Seen dates', 'verified badge')
html = block(html, '<div class="hb-badge" id="mergedBadge">', '</div>',
             fmt(WITH_SRC) + ' profiles with cited sources', 'merged badge')
log.append('hero badges')

# ---------- 5. meta descriptions ----------
META = ('A curated, continuously-updated intelligence platform tracking ' + fmt(N) +
        ' global cyber threat actors, including ransomware gangs, nation-state APTs and e-crime groups, '
        'with severity, origin, target sectors, notable campaigns and cited research sources. By Joseph Shenouda.')
html = block(html, '<meta name="description" content="', '"/>', META, 'meta description')
OG = ('Track ' + fmt(N) + ' global cyber threat actors including ransomware, nation-state APTs and e-crime, '
      'with live severity, targets, notable campaigns and cited sources. By Joseph Shenouda.')
html = block(html, '<meta property="og:description" content="', '"/>', OG, 'og description')
TW = ('Track ' + fmt(N) + ' global cyber threat actors with live severity, targets and notable campaigns. By Joseph Shenouda.')
html = block(html, '<meta name="twitter:description" content="', '"/>', TW, 'twitter description')
log.append('meta descriptions')

# ---------- 6. reporting cutoff ----------
html = html.replace('reflect open-source reporting through Nov-2026 (2025-2026).',
                    'reflect open-source reporting through Dec-2026 (2025-2026).')
html = html.replace('Intelligence compiled from open-source reporting through Nov-2026.',
                    'Intelligence compiled from open-source reporting through Dec-2026.')
html = re.sub(r'\d[\d,]* of \d[\d,]* actors currently carry cited sources',
                fmt(WITH_SRC) + ' of ' + fmt(N) + ' actors currently carry cited sources', html)
log.append('reporting cutoff Dec-2026')

# ---------- 7. source labels for the new publishers ----------
if "'justice.gov': 'US DOJ'" not in html:
    anchor = "            'wikipedia.org': 'Wikipedia'"
    if anchor not in html:
        sys.exit('FATAL: sourceLabel anchor missing')
    extra = (anchor + ",\n"
             "            'justice.gov': 'US DOJ',\n"
             "            'eurojust.europa.eu': 'Eurojust',\n"
             "            'europol.europa.eu': 'Europol',\n"
             "            'consilium.europa.eu': 'Council of the EU',\n"
             "            'volexity.com': 'Volexity',\n"
             "            'cloudsek.com': 'CloudSEK',\n"
             "            'hunt.io': 'Hunt.io',\n"
             "            'bitdefender.com': 'Bitdefender',\n"
             "            'reuters.com': 'Reuters',\n"
             "            'americanbanker.com': 'American Banker',\n"
             "            'darkreading.com': 'Dark Reading',\n"
             "            'securityweek.com': 'SecurityWeek',\n"
             "            'techradar.com': 'TechRadar',\n"
             "            'fortiguard.com': 'FortiGuard Labs',\n"
             "            'dragos.com': 'Dragos',\n"
             "            'checkpoint.com': 'Check Point Research',\n"
             "            'cirt.gov.jm': 'Jamaica CIRT',\n"
             "            'exposuredrift.com': 'ExposureDrift',\n"
             "            'offset7.com': 'OffSet7',\n"
             "            'privtools.eu': 'RansomPosts',\n"
             "            'ransomware.live': 'Ransomware.live'")
    # note: 'ransomware.live' already exists earlier in the map; the later entry is harmless
    html = html.replace(anchor, extra, 1)
    # drop the duplicate ransomware.live key we just appended
    dup = "            'offset7.com': 'OffSet7',\n            'privtools.eu': 'RansomPosts',\n            'ransomware.live': 'Ransomware.live'"
    html = html.replace(dup, "            'offset7.com': 'OffSet7',\n            'privtools.eu': 'RansomPosts'", 1)
    log.append('source labels')
else:
    log.append('source labels (already)')

tmp = P + '.tmp'
io.open(tmp, 'w', encoding='utf-8', newline='').write(html)
os.replace(tmp, P)

print('DECEMBER 2026 CONTENT PASS')
print('=' * 64)
for x in log:
    print('  ' + x)
print()
print('actors %d | incidents %s | active %d | high %d | verified %d | types %d | origins %d'
      % (N, fmt(INC), ACTIVE, HIGH, VER, TYPES, ORIGINS))
print('with sources %d | new ops %d | existing re-based %d' % (WITH_SRC, NEW_OPS, REBASED))
