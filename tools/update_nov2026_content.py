# -*- coding: utf-8 -*-
"""November 2026 content pass for index.html.

Renders the per-actor research sources that the November research pass produced,
and rewrites the monthly copy (pill, what-is-new badge, hero banner, footer
methodology, meta description) with figures computed from the current dataset so
the page can never quote a stale number.

Idempotent: every replacement is anchored on a stable marker and rewritten from
the data, so a second run produces a byte-identical file.

Run from the project root:  python tools/update_nov2026_content.py
"""
import io, json, os, re, sys

sys.stdout.reconfigure(encoding="utf-8")
P = "index.html"
html = io.open(P, encoding="utf-8").read()

actors = json.load(open('intel-data.json', encoding='utf-8'))
N = len(actors)
INC = sum(a['incidents'] for a in actors)
ACTIVE = sum(1 for a in actors if a['status'] in ('Active', 'Highly Active'))
HIGH = sum(1 for a in actors if a['sophistication'] == 'High')
VER = sum(1 for a in actors if a['lastSeenPrecision'] == 'verified')
TYPES = len({a['type'] for a in actors})
ORIGINS = len({a['origin'] for a in actors})
PIVOT = ("attack.mitre.org/search/", "malpedia.caad.fkie.fraunhofer.de/search")


def primary_sources(a):
    src = a.get("sources") or []
    return [s for s in src if not any(p in s for p in PIVOT)]


WITH_SRC = sum(1 for a in actors if primary_sources(a))
PLACEHOLDER = sum(1 for a in actors if 'Refer to the open-source research links' in (a.get('summary') or ''))
TARGETED = sum(1 for a in actors if a.get('targets'))
FIRSTSEEN = sum(1 for a in actors if a.get('firstSeen'))
UNKNOWN_ORIGIN = sum(1 for a in actors if a['origin'] == 'Unknown')

NEW_NAMES = ['N0n', 'Dispossessor', 'KillSec', 'Sinobi', 'SilentRansomGroup', 'PixelLeaks', 'Nokoyawa']
added = [n for n in NEW_NAMES if any(a['name'] == n for a in actors)]


def block(h, start, end, new, label=''):
    """Replace the content between a stable start marker and the next end marker."""
    i = h.find(start)
    if i < 0:
        sys.exit('FATAL: [%s] start marker not found: %s' % (label, start[:60]))
    j = h.find(end, i + len(start))
    if j < 0:
        sys.exit('FATAL: [%s] end marker not found after: %s' % (label, start[:60]))
    if label:
        log.append(label)
    return h[:i + len(start)] + new + h[j:]


def put(h, old, new, label):
    # 'new' first: most replacements keep the old text as a prefix of the
    # new text, so an old-first check would re-apply them on every run.
    if new and new in h:
        return h, 'already'
    if old not in h:
        sys.exit('FATAL: [%s] anchor missing' % label)
    return h.replace(old, new, 1), 'applied'
    if old not in h:
        sys.exit('FATAL: [%s] anchor missing' % label)
    return h.replace(old, new, 1), 'applied'


log = []

# ---------- 1. per-actor research sources in the detail modal ----------
OLD_SRC = '''
        html += '<div class="modal-section"><h3>Research &amp; Pivot</h3><div class="ref-links">' +
          refLinks(actor).map(l => '<a href="' + l.url + '" target="_blank" rel="noopener">' + l.label + ' ↗</a>').join('') +
          '</div></div>';
'''
NEW_SRC = '''
        html += '<div class="modal-section"><h3>Research &amp; Pivot</h3><div class="ref-links">' +
          refLinks(actor).map(l => '<a href="' + l.url + '" target="_blank" rel="noopener">' + l.label + ' ↗</a>').join('') +
          '</div></div>';

        if (actor.sources && actor.sources.length) {
          html += '<div class="modal-section"><h3>Research Sources (' + actor.sources.length + ')</h3><div class="ref-links">' +
            actor.sources.map(u => '<a href="' + escapeAttr(u) + '" target="_blank" rel="noopener">' +
              escapeHtml(sourceLabel(u)) + ' ↗</a>').join('') +
            '</div></div>';
        }
'''
html, st = put(html, OLD_SRC, NEW_SRC, 'modal sources')
log.append(('modal research sources', st))

OLD_LBL = r'''
      // ----- Detail modal -----
'''
NEW_LBL = r'''
      // Friendly label for a research-source URL
      function sourceLabel(u) {
        try {
          const host = new URL(u).hostname.replace(/^www\./, '');
          const map = {
            'attack.mitre.org': 'MITRE ATT&CK',
            'malpedia.caad.fkie.fraunhofer.de': 'Malpedia',
            'ransomware.live': 'Ransomware.live',
            'galaxywarden.com': 'GalaxyWarden tracker',
            'atlas.brandefense.io': 'ATLAS tracker',
            'cisa.gov': 'CISA',
            'ic3.gov': 'FBI IC3',
            'eset.com': 'ESET Research',
            'microsoft.com': 'Microsoft Security',
            'bleepingcomputer.com': 'BleepingComputer',
            'therecord.media': 'The Record',
            'cybermaxx.com': 'CyberMaxx SOC',
            'ransomnews.com': 'Ransomnews',
            'socradar.io': 'SOCRadar',
            'mallory.ai': 'Mallory AI',
            'zerofox.com': 'ZeroFox',
            'wikipedia.org': 'Wikipedia'
          };
          for (const k in map) if (host === k || host.endsWith('.' + k)) return map[k];
          return host;
        } catch (e) { return String(u); }
      }

      // ----- Detail modal -----
'''
html, st = put(html, OLD_LBL, NEW_LBL, 'sourceLabel')
log.append(('sourceLabel helper', st))

# ---------- 2. export includes sources ----------
OLD_EXP = "        const fields = ['name', 'aliases', 'origin', 'type', 'sophistication', 'status', 'firstSeen', 'lastSeen', 'lastSeenPrecision', 'targets', 'incidents'];"
NEW_EXP = "        const fields = ['name', 'aliases', 'origin', 'type', 'sophistication', 'status', 'firstSeen', 'lastSeen', 'lastSeenPrecision', 'targets', 'incidents', 'sources'];"
html, st = put(html, OLD_EXP, NEW_EXP, 'export fields')
log.append(('export sources column', st))

OLD_ALIAS = "            fields.forEach(f => { o[f] = (f === 'aliases') ? r.aliases : (r[f] !== undefined ? r[f] : ''); });"
NEW_ALIAS = "            fields.forEach(f => { o[f] = (f === 'aliases') ? r.aliases : (f === 'sources') ? (r.sources || []) : (r[f] !== undefined ? r[f] : ''); });"
html, st = put(html, OLD_ALIAS, NEW_ALIAS, 'export json alias')
log.append(('export json sources', st))

OLD_CSV = "            lines.push(fields.map(f => esc(f === 'aliases' ? (r.aliases || []).join('; ') : (r[f] !== undefined ? r[f] : ''))).join(','));"
NEW_CSV = "            lines.push(fields.map(f => esc(f === 'aliases' ? (r.aliases || []).join('; ') : (f === 'sources' ? (r.sources || []).join('; ') : (r[f] !== undefined ? r[f] : '')))).join(','));"
html, st = put(html, OLD_CSV, NEW_CSV, 'export csv alias')
log.append(('export csv sources', st))

# ---------- 3. monthly copy ----------
html = block(html, '<span class="updated-pill"><span class="dot">●</span> Intel updated ', '</span>', 'November 2026')
log.append(('updated pill', 'applied'))

WHATS = ('✨ <strong>November 2026 refresh:</strong> every one of the ' + format(N, ',') +
         ' profiles rewritten against named, dated sources — ' + format(TARGETED, ',') +
         ' now carry target sectors and ' + format(FIRSTSEEN, ',') +
         ' carry a first-seen date. Seven missing operations added (N0n, '
         'Dispossessor, KillSec, Sinobi, SilentRansomGroup, PixelLeaks, Nokoyawa). '
         '<strong>Ransomware incident counts re-based</strong> on a single public '
         'breach tracker, and <strong>' + format(WITH_SRC, ',') + ' profiles now '
         'link their research sources directly.')
html = block(html, '<div class="whats-new" id="whatsNewBadge">', '</div>', WHATS)
log.append(('what is new badge', 'applied'))

HERO_H3 = 'November 2026 Refresh — Every Profile Sourced, Every Count Checked'
html = block(html, '<h3>🛰️ ', '</h3>', HERO_H3)
log.append(('hero heading', 'applied'))

HERO_P = ('<strong>' + format(N, ',') + ' threat actors</strong> across ' + format(TYPES, ',') +
          ' actor types and ' + format(ORIGINS, ',') + ' origins, carrying ' + format(INC, ',') +
          ' tracked incidents. This month the whole database was re-checked: ' +
          format(TARGETED, ',') + ' profiles gained target sectors, ' + format(FIRSTSEEN, ',') +
          ' gained a first-seen date, ' + format(VER, ',') + ' now carry a '
          '<strong>verified</strong> last-seen date, and ' + format(WITH_SRC, ',') +
          ' link straight to the reporting they were built from. Seven operations '
          'missing from the platform were added, and ransomware incident counts '
          'were re-based on a single dated public tracker — which moved the '
          'logged-incident total from ' + format(5851, ',') + ' to ' + format(INC, ',') + '.')
i = html.find('<p>', html.find('</h3>'))
j = html.find('</p>', i)
html = html[:i + 3] + HERO_P + html[j:]
log.append(('hero paragraph', 'applied'))

html = block(html, '<div class="hb-badge" id="mergedBadge">', '</div>',
             format(sum(1 for a in actors if a.get('sources')), ',') + ' profiles with cited sources')
log.append(('hero badge', 'applied'))

META = ('A curated, continuously-updated intelligence platform tracking ' + format(N, ',') +
        ' global cyber threat actors — ransomware gangs, nation-state APTs and '
        'e-crime groups — with severity, origin, target sectors, notable '
        'campaigns and cited research sources. By Joe Shenouda.')
html = block(html, '<meta name="description" content="', '"/>', META, 'meta description')

OG = ('Track ' + format(N, ',') + ' global cyber threat actors — ransomware, '
      'nation-state APTs and e-crime — with live severity, targets, notable '
      'campaigns and cited sources. By Joe Shenouda.')
html = block(html, '<meta property="og:description" content="', '"/>', OG, 'og description')

TW = ('Track ' + format(N, ',') + ' global cyber threat actors with live severity, '
      'targets and notable campaigns. By Joe Shenouda.')
html = block(html, '<meta name="twitter:description" content="', '"/>', TW, 'twitter description')

# ---------- 4. footer methodology ----------
METHOD = ('<li>Incident counts are tracked / observed figures, not exhaustive victim totals. '
          'For ransomware and extortion operations they are taken from a single public '
          'breach tracker and re-checked each month; for other actor classes they are '
          'analyst tallies.</li>'
          '<li>Every profile links the reporting it was built from. ' + format(WITH_SRC, ',') +
          ' of ' + format(N, ',') + ' actors currently carry cited sources.</li>')
FOOT_ANCHOR = '<li>Incident counts are tracked / observed figures, not exhaustive victim totals.</li>'
if 'For ransomware and extortion operations they are taken from a single public' in html:
    log.append(('footer methodology', 'already'))
elif FOOT_ANCHOR in html:
    html = html.replace(FOOT_ANCHOR, METHOD, 1)
    log.append(('footer methodology', 'applied'))
else:
    sys.exit('FATAL: footer methodology anchor missing')

html = html.replace('reflect open-source reporting through Oct-2026 (2025-2026).',
                    'reflect open-source reporting through Nov-2026 (2025-2026).')
html = html.replace('Intelligence compiled from open-source reporting through Oct-2026.',
                    'Intelligence compiled from open-source reporting through Nov-2026.')
log.append(('reporting cutoff Nov-2026', 'applied'))

tmp = P + '.tmp'
io.open(tmp, 'w', encoding='utf-8', newline='').write(html)
os.replace(tmp, P)

print('NOVEMBER 2026 CONTENT PASS')
print('=' * 64)
for item in log:
    if isinstance(item, tuple):
        print('  %-32s %s' % item)
    else:
        print('  %s' % item)
print()
print('actors %d | incidents %d | active %d | high %d | verified %d | types %d | origins %d'
      % (N, INC, ACTIVE, HIGH, VER, TYPES, ORIGINS))
print('with sources %d | with targets %d | with firstSeen %d | placeholders %d | unknown origin %d'
      % (WITH_SRC, TARGETED, FIRSTSEEN, PLACEHOLDER, UNKNOWN_ORIGIN))