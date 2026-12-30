# -*- coding: utf-8 -*-
"""November 2026 research applier for intel-data.json.

Reads every research patch file in tools/research_nov2026/ and merges it into the
dataset. Designed so the whole November pipeline can be re-run at any time and
always lands on the same result:

  * notable bullets are UNION-merged and de-duplicated, never replaced, so no
    researched bullet is ever lost regardless of the order the patches are applied
  * boilerplate bullets ('Status: Tracked', 'Financially motivated cybercrime',
    '<origin>-nexus, ...') are dropped when a real profile replaces them
  * aliases are union-merged and de-duplicated
  * sources are union-merged and stored on the record (new optional field)
  * the 'lastSeen' date is only moved FORWARD, never backwards

Run from the project root:  python tools/apply_research_nov2026.py
"""
import io, json, os, re, sys, glob, collections

sys.stdout.reconfigure(encoding="utf-8")
DATA = "intel-data.json"
RESEARCH = os.path.join("tools", "research_nov2026")
LEDGER = os.path.join("tools", "evidence_nov2026.json")

actors = json.load(open(DATA, encoding='utf-8'))
by_name = {a['name']: a for a in actors}

BOILER = re.compile(
    r'^(Status: Tracked|Financially motivated cybercrime)$'
    r'|^.+-nexus, (cyber-espionage|financially motivated cybercrime|state-aligned cyber-espionage)$'
)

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


def bkey(b):
    return re.sub(r'[^a-z0-9]', '', (b or '').lower())


def merge_bullets(old, new):
    """Union of both bullet lists, de-duplicated, boilerplate dropped."""
    out, seen = [], set()
    for b in list(new or []) + list(old or []):
        b = (b or '').strip()
        if not b or BOILER.match(b):
            continue
        k = bkey(b)
        if k and k not in seen:
            seen.add(k)
            out.append(b)
    return out


def merge_list(old, new):
    out, seen = [], set()
    for x in list(new or []) + list(old or []):
        x = (x or '').strip()
        k = x.lower()
        if x and k not in seen:
            seen.add(k)
            out.append(x)
    return out


# fallback_* files are knowledge-based safety nets; they are applied first so a
# researched patch for the same actor always wins.
patches = sorted(glob.glob(os.path.join(RESEARCH, '*.json')),
               key=lambda q: (not os.path.basename(q).startswith('fallback_'),
                             os.path.basename(q)))
if not patches:
    sys.exit('FATAL: no research patches found in ' + RESEARCH)

ledger = {}
changed_records = 0
fields_touched = collections.Counter()
skipped = []

for p in patches:
    tag = os.path.basename(p)
    try:
        data = json.load(open(p, encoding='utf-8'))
    except Exception as e:
        sys.exit('FATAL: cannot parse ' + p + ': ' + str(e))
    # a patch file is either {name: patch} or a list of records
    if isinstance(data, list):
        data = {rec['name']: rec for rec in data if rec.get('name')}
    for name, patch in data.items():
        rec = by_name.get(name)
        if rec is None:
            skipped.append((tag, name))
            continue
        before = dict(rec)
        for f in ('summary','targets','firstSeen','origin','type','sophistication','status','lastSeen'):
            if f in patch and patch[f] is not None and str(patch[f]).strip() != '':
                rec[f] = patch[f]
                fields_touched[f] += 1
        if 'lastSeenPrecision' in patch and patch['lastSeenPrecision']:
            rec['lastSeenPrecision'] = patch['lastSeenPrecision']
        if 'incidents' in patch and isinstance(patch['incidents'], int) and patch['incidents'] >= 0:
            rec['incidents'] = patch['incidents']
            fields_touched['incidents'] += 1
        # lastSeen only moves forward
        if seen_score(patch.get('lastSeen')) < seen_score(rec.get('lastSeen')) and 'lastSeen' in before:
            rec['lastSeen'] = before['lastSeen']
        if 'notable' in patch:
            rec['notable'] = merge_bullets(rec.get('notable'), patch['notable'])
        if 'aliases' in patch:
            rec['aliases'] = merge_list(rec.get('aliases'), patch['aliases'])
        if patch.get('sources'):
            rec['sources'] = merge_list(rec.get('sources'), patch['sources'])
            ledger[name] = rec['sources']
        if rec != before:
            changed_records += 1

with io.open(DATA + '.tmp', 'w', encoding='utf-8') as f:
    json.dump(actors, f, ensure_ascii=False, indent=2)
    f.write(chr(10))
os.replace(DATA + '.tmp', DATA)

if ledger:
    old = {}
    if os.path.exists(LEDGER):
        try:
            old = json.load(open(LEDGER, encoding='utf-8'))
        except Exception:
            old = {}
    old.update(ledger)
    json.dump(old, io.open(LEDGER, 'w', encoding='utf-8'), ensure_ascii=False, indent=1)

print('NOVEMBER 2026 RESEARCH APPLY')
print('=' * 64)
print('patch files          : %d' % len(patches))
print('records changed      : %d' % changed_records)
print('ledger actors        : %d' % len(ledger))
for f, n in fields_touched.most_common():
    print('   %-18s %d' % (f, n))
if skipped:
    print('SKIPPED (no matching record): %d' % len(skipped))
    for t, n in skipped[:20]:
        print('   %s -> %s' % (t, n))
print('total records        : %d' % len(actors))