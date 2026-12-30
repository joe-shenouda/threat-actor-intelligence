# -*- coding: utf-8 -*-
"""November 2026 profile additions and corrections for intel-data.json.

Two jobs, in order:
  1. add the seven operations that were missing from the platform entirely
     (N0n, Dispossessor, KillSec, Sinobi, SilentRansomGroup, PixelLeaks,
     Nokoyawa) from tools/new_actors_nov2026.json;
  2. apply the hand-written profile corrections in
     tools/refresh_nov2026_profiles.json (Cl0p was in the database but carried
     4 incidents and an Unknown origin).

Idempotent: a record that is already present is left untouched, and every field
write is a full overwrite of the same value.

Run from the project root:  python tools/add_profiles_nov2026.py
"""
import io, json, os, re, sys

sys.stdout.reconfigure(encoding="utf-8")
DATA = "intel-data.json"
NEW = os.path.join("tools", "new_actors_nov2026.json")
PROF = os.path.join("tools", "refresh_nov2026_profiles.json")

actors = json.load(open(DATA, encoding='utf-8'))
by_name = {a['name']: a for a in actors}

REQUIRED = ['id','name','aliases','origin','type','sophistication','incidents',
            'status','firstSeen','targets','summary','notable','lastSeen','lastSeenPrecision']

added, skipped = [], []
for n in json.load(open(NEW, encoding='utf-8')):
    if n['name'] in by_name:
        skipped.append(n['name'])
        continue
    missing = [f for f in REQUIRED if f not in n]
    if missing:
        sys.exit('FATAL: new actor %r missing fields %s' % (n['name'], missing))
    actors.append(n)
    by_name[n['name']] = n
    added.append(n['name'])

fixed = []
if os.path.exists(PROF):
    for name, upd in json.load(open(PROF, encoding='utf-8')).items():
        rec = by_name.get(name)
        if rec is None:
            sys.exit('FATAL: profile patch target missing: ' + name)
        for f, v in upd.items():
            if f in ('reason',):
                continue
            if f == 'notable':
                rec['notable'] = v
            elif f == 'aliases':
                ex = list(rec.get('aliases', []))
                for a in v:
                    if a not in ex:
                        ex.append(a)
                rec['aliases'] = ex
            elif f == 'sources':
                ex = list(rec.get('sources', []))
                for s in v:
                    if s not in ex:
                        ex.append(s)
                rec['sources'] = ex
            else:
                rec[f] = v
        fixed.append(name)

with io.open(DATA + '.tmp', 'w', encoding='utf-8') as f:
    json.dump(actors, f, ensure_ascii=False, indent=2)
    f.write(chr(10))
os.replace(DATA + '.tmp', DATA)

print('NOVEMBER 2026 PROFILE ADDITIONS')
print('=' * 64)
print('added   : %d  %s' % (len(added), ', '.join(added) if added else '-'))
if skipped:
    print('skipped : %d  %s' % (len(skipped), ', '.join(skipped)))
print('corrected: %d  %s' % (len(fixed), ', '.join(fixed) if fixed else '-'))
print('records : %d' % len(actors))
print('incidents: %d' % sum(a['incidents'] for a in actors))