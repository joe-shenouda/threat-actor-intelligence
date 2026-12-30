# -*- coding: utf-8 -*-
"""Run the complete November 2026 refresh pipeline for the Threat Actor platform.

Order matters and is fixed:

  1. apply_research_nov2026.py     merge every research patch (union semantics)
  2. add_profiles_nov2026.py       add the new operations + hand-written fixes
  3. apply_corrections.py          remove non-actors, merge duplicates, rewrite
                                    the profiles that were never verified
  4. dedupe_nov2026.py             merge duplicate profiles + normalise the schema
  5. resolve_alias_collisions.py   merge same-operation profiles, reassign aliases
  6. refresh_nov2026_tracker.py    re-base ransomware counts on the public tracker
  7. align_tracker_citations.py    one tracker row -> one operation -> one count
  8. complete_nov2026.py           derive first-seen dates, add pivots, clamp dates
  9. update_nov2026_content.py     rewrite the viewer copy from the live figures
 10. refresh_page_figures.py       rewrite the footer figures from the live figures
 11. audit_source_urls.py          fetch every cited URL and record the result
 12. prune_dead_sources.py         drop citations that no longer resolve
 13. make_caption_nov2026.py       write the LinkedIn caption from the dataset
 14. make_post_image_nov2026.py    write the 9:16 poster from the dataset

The URL audit and the pruner run after every step that can add a citation, so
a dead URL can never survive the chain, and the pruner keeps a ledger of
confirmed-dead URLs so two passes cannot disagree.

Every step is idempotent, so this script can be re-run at any time and always
lands on the same dataset. It verifies that a second pass over the data changes
nothing before it reports success.

Run from the project root:  python tools/run_november_refresh.py
Verify without writing anything:  python tools/run_november_refresh.py --check
"""
import hashlib, io, json, os, subprocess, sys

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)

DATA = "intel-data.json"
STEPS = [
    ("research patches", "apply_research_nov2026.py"),
    ("new operations", "add_profiles_nov2026.py"),
    ("verified corrections", "apply_corrections.py"),
    ("dedupe + normalise", "dedupe_nov2026.py"),
    ("alias collisions", "resolve_alias_collisions.py"),
    ("tracker re-base", "refresh_nov2026_tracker.py"),
    ("tracker citation alignment", "align_tracker_citations.py"),
    ("completeness", "complete_nov2026.py"),
    ("viewer copy", "update_nov2026_content.py"),
    ("page figures", "refresh_page_figures.py"),
    ("citation URL audit", "audit_source_urls.py"),
    ("dead citations", "prune_dead_sources.py"),
    ("caption", "make_caption_nov2026.py"),
    ("poster", "make_post_image_nov2026.py"),
]


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()[:12]


def run(script):
    r = subprocess.run([sys.executable, os.path.join("tools", script)], cwd=ROOT,
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.returncode, r.stdout or "", r.stderr or ""


# ------------------------------------------------------------------
# Read-only verification mode.
#
#   python tools/run_november_refresh.py --check
#
# Runs the whole chain twice inside a throwaway copy of the project and
# proves that (a) the chain converges on a byte-identical dataset and
# (b) that dataset equals the one shipped in the project. The project
# itself is never written to, so this is safe to run against a checkout
# that must not be modified.
# ------------------------------------------------------------------
if '--check' in sys.argv:
    import shutil, tempfile
    tmpdir = tempfile.mkdtemp(prefix='nov_check_')
    try:
        for f in ('index.html', 'intel-data.json'):
            shutil.copyfile(os.path.join(ROOT, f), os.path.join(tmpdir, f))
        shutil.copytree(os.path.join(ROOT, 'tools'), os.path.join(tmpdir, 'tools'))
        shipped = sha(os.path.join(ROOT, 'intel-data.json'))
        first = None
        for pass_no in (1, 2):
            for label, script in STEPS:
                rr = subprocess.run([sys.executable, os.path.join('tools', script)], cwd=tmpdir,
                                    capture_output=True, text=True, encoding='utf-8',
                                    errors='replace')
                if rr.returncode != 0:
                    print('FATAL: step failed in the verification copy: ' + script)
                    print((rr.stderr or '')[:1500])
                    sys.exit(1)
            digest = sha(os.path.join(tmpdir, 'intel-data.json'))
            if first is None:
                first = digest
            elif digest != first:
                sys.exit('FATAL: the chain did not converge - pass 1 %s, pass 2 %s' % (first, digest))
        print('=' * 70)
        print('READ-ONLY VERIFICATION')
        print('=' * 70)
        print('chain converges      : yes (%s on both passes)' % first)
        print('matches shipped data : %s (%s vs %s)' % (first == shipped, first, shipped))
        if first != shipped:
            sys.exit('FATAL: the shipped dataset differs from the chain output')
        print()
        print('PASS: the pipeline is idempotent and the shipped dataset is what it produces.')
        print('The project directory was not modified.')
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)
    sys.exit(0)

before = sha(DATA)
for label, script in STEPS:
    code, out, err = run(script)
    print("=" * 70)
    print("STEP: %s  (%s)" % (label, script))
    print("=" * 70)
    print(out.strip())
    if err.strip():
        print("STDERR:", err.strip()[:1500])
    if code != 0:
        sys.exit("FATAL: step failed: " + script)

print("=" * 70)
print("FINAL VALIDATION")
print("=" * 70)
val_code, out, err = run("validate_nov2026.py")
print(out.strip())
if err.strip():
    print("STDERR:", err.strip()[:1500])

after = sha(DATA)

# idempotence proof: run the whole chain a second time
print()
print("=" * 70)
print("IDEMPOTENCE PROOF: second full pass")
print("=" * 70)
for label, script in STEPS:
    step_code, out, err = run(script)
    if step_code != 0:
        sys.exit("FATAL: second-pass step failed: " + script)
after2 = sha(DATA)
print("data sha: before=%s  after=%s  after-second-pass=%s" % (before, after, after2))
if after != after2:
    sys.exit("FATAL: pipeline is not idempotent")
print("PASS: a second full pass changed nothing")

if val_code != 0:
    sys.exit("FATAL: validation failed")
print()
print("NOVEMBER REFRESH COMPLETE - all gates passed")
