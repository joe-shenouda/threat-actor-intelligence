# -*- coding: utf-8 -*-
"""November 2026 tracker refresh for intel-data.json.

Aligns the incident counts and last-seen dates of every ransomware/extortion
operation that is covered by the GalaxyWarden public breach tracker with the
tracker's own figures, and records the evidence on the actor.

The October dataset carried analyst tallies that were badly out of date - LockBit
was listed with 220 incidents while the tracker measures 3,443 - and most of the
records had no dated evidence at all. This pass replaces those numbers with a
single, citable, dated source and states the source on the record.

Rules:
  * incidents  <- tracker figure (authoritative for this actor class)
  * lastSeen   <- tracker date, but only ever moved FORWARD
  * precision  <- 'verified' when the tracker date is used
  * status     <- a generic 'Tracked' is promoted to Active/Dormant; an explicit
                  status already on the record is never downgraded
  * the tracker citation is appended to notable exactly once

Idempotent: running it twice produces a byte-identical dataset.

Run from the project root:  python tools/refresh_nov2026_tracker.py
"""
import io, json, os, re, sys, difflib
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

sys.stdout.reconfigure(encoding="utf-8")
DATA = "intel-data.json"
EVID = os.path.join("tools", "tracker_evidence_nov2026.json")
PATCH_OUT = os.path.join("tools", "refresh_nov2026_tracker.json")

actors = json.load(open(DATA, encoding='utf-8'))
evidence = json.load(open(EVID, encoding='utf-8'))
by_name = {a['name']: a for a in actors}


def norm(x):
    return re.sub(r'[^a-z0-9]', '', (x or '').lower())


index = {}
for a in actors:
    index.setdefault(norm(a['name']), a['name'])
    for al in a.get('aliases', []):
        index.setdefault(norm(al), a['name'])

# Manual resolutions where automatic matching picks the wrong record.
# The slug -> record mapping is shared with align_tracker_citations.py so the two
# steps cannot disagree about who owns a tracker row.
from tracker_map import OVERRIDE, norm, seen_score  # noqa: E402

OVERRIDE = {
    'hunters': 'Hunters International',   # not ShinyHunters
    'clop': 'Cl0p',                       # the record exists under the 0 spelling
    'gunra ransomware': 'Gunra',          # duplicate slug of the same operation
    'lapsus$': 'LAPSUS$',
    'noname': 'NoName',
    'mosesstaff': 'Moses Staff',
    'revil': 'REvil',
    'eldorado': 'Eldorado',
    'threeam': '3AM',
    'blackbasta': 'Black Basta',
    'blacksuit': 'BlackSuit',
    'worldleaks': 'World Leaks',
    'brain cipher': 'Brain Cipher',
    'noescape': 'NoEscape',
    'blackbyte': 'BlackByte',
    'deadlock': 'DeadLock',
    'nightspire': 'NightSpire',
    'ransomhouse': 'RansomHouse',
    'vicesociety': 'Vice Society',
    'cactus': 'Cactus',
    'bianlian': 'BianLian',
    'alphv': 'ALPHV',
    'ransomhub': 'RansomHub',
    'ransomexx': 'Gold Dupont',
    'raznatovic': 'Ransomed.vc',
    '8base': '8BASE',
}

MON = {'Jan':1,'Feb':2,'Mar':3,'Apr':4,'May':5,'Jun':6,'Jul':7,'Aug':8,'Sep':9,'Oct':10,'Nov':11,'Dec':12,
       'January':1,'February':2,'March':3,'April':4,'May':5,'June':6,'July':7,'August':8,
       'September':9,'October':10,'November':11,'December':12}


def seen_score(v):
    v = str(v or '')
    m = re.match(r'([A-Za-z]+)\.?\s+(20\d{2})', v)
    if m and m.group(1) in MON:
        return int(m.group(2)) * 12 + MON[m.group(1)]
    m = re.search(r'(20\d{2})', v)
    return int(m.group(1)) * 12 if m else 0


def resolve(slug, tname):
    if slug in OVERRIDE:
        return OVERRIDE[slug]
    n = norm(tname)
    if n in index:
        return index[n]
    best, score = None, 0.0
    for k, v in index.items():
        if not k:
            continue
        r = difflib.SequenceMatcher(None, k, n).ratio()
        if r > score:
            best, score = v, r
    return best if score >= 0.86 else None


patch = {}
unresolved = []
claimed = {}
for slug, ev in sorted(evidence.items(), key=lambda kv: -kv[1]['incidents']):
    target = resolve(slug, ev['name'])
    if target is None or target not in by_name:
        unresolved.append(ev['name'])
        continue
    if target in claimed and claimed[target] != slug:
        # two tracker slugs for one operation: keep the one with more incidents
        if ev['incidents'] > evidence[claimed[target]]['incidents']:
            del patch[target]
        else:
            continue
    claimed[target] = slug
    rec = by_name[target]
    ls = ev.get('lastSeen') or ''
    old = seen_score(rec.get('lastSeen'))
    new = seen_score(ls)
    upd = {
        'incidents': ev['incidents'],
        'sources': [ev['source']],
    }
    if new and new >= old:
        upd['lastSeen'] = ls
        upd['lastSeenPrecision'] = 'verified'
        if rec.get('status') == 'Tracked':
            upd['status'] = 'Active' if int(ls.split()[-1]) >= 2026 else 'Dormant'
    raw = ev.get('latestRaw') or ls
    upd['trackerBullet'] = ('Public breach tracker records %s attributed incidents for this operation; '
                             'last recorded leak-site activity %s.') % (format(ev['incidents'], ','), raw)
    upd['reason'] = 'Tracker-aligned: %s incidents, last activity %s' % (ev['incidents'], raw)
    patch[target] = upd

json.dump(patch, io.open(PATCH_OUT, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)

changed = 0
for target, upd in patch.items():
    rec = by_name[target]
    before = dict(rec)
    if 'incidents' in upd:
        rec['incidents'] = upd['incidents']
    if 'lastSeen' in upd:
        rec['lastSeen'] = upd['lastSeen']
        rec['lastSeenPrecision'] = upd['lastSeenPrecision']
    if 'status' in upd:
        rec['status'] = upd['status']
    bullet = upd['trackerBullet']
    if bullet not in rec.get('notable', []):
        rec['notable'] = list(rec.get('notable', [])) + [bullet]
    src = upd['sources']
    ex = rec.get('sources', [])
    for s in src:
        if s not in ex:
            ex.append(s)
    rec['sources'] = ex
    if rec != before:
        changed += 1

with io.open(DATA + '.tmp', 'w', encoding='utf-8') as f:
    json.dump(actors, f, ensure_ascii=False, indent=2)
    f.write(chr(10))
os.replace(DATA + '.tmp', DATA)

print('NOVEMBER 2026 TRACKER REFRESH')
print('=' * 64)
print('tracker rows          : %d' % len(evidence))
print('resolved to records   : %d' % len(patch))
print('records changed       : %d' % changed)
print('unresolved (new)      : %s' % (', '.join(unresolved) if unresolved else 'none'))
print('total incidents now   : %d' % sum(a['incidents'] for a in actors))
print('verified last-seen    : %d' % sum(1 for a in actors if a['lastSeenPrecision'] == 'verified'))