# -*- coding: utf-8 -*-
"""Run the December 2026 refresh chain for the Threat Actor platform.

Order:
  1. apply_dec2026_research.py   add new operations + merge December news patches
  2. dec2026_tracker_refresh.py  re-base ransomware counts on the December tracker sweep
  3. update_dec2026_content.py   rewrite the page copy from the live figures
  4. validate_dec2026.py         quality gate

Every step is idempotent. The runner executes the chain twice and fails if the
second pass changes the dataset or the page.

Run from the project root:  python tools/run_december_refresh.py
"""
import hashlib, os, subprocess, sys

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
STEPS = [
    ("research patch", "apply_dec2026_research.py"),
    ("tracker refresh", "dec2026_tracker_refresh.py"),
    ("page copy", "update_dec2026_content.py"),
    ("quality gate", "validate_dec2026.py"),
]


def sha(p):
    return hashlib.sha256(open(p, "rb").read()).hexdigest()


def run(script):
    r = subprocess.run([sys.executable, os.path.join("tools", script)], cwd=ROOT,
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    return r.returncode, (r.stdout or ""), (r.stderr or "")


fail = False
print("DECEMBER 2026 REFRESH CHAIN")
print("=" * 64)
for label, script in STEPS:
    code, out, err = run(script)
    print("  %-16s exit %d" % (label, code))
    if code != 0:
        print(out[-1500:]); print(err[-1500:]); fail = True

h = (sha("intel-data.json"), sha("index.html"))
for label, script in STEPS:
    code, out, err = run(script)
    if code != 0:
        fail = True
h2 = (sha("intel-data.json"), sha("index.html"))
print()
print("second pass byte-identical: data=%s page=%s" % (h[0] == h2[0], h[1] == h2[1]))
if h != h2:
    fail = True
print("RESULT:", "PASS" if not fail else "FAIL")
sys.exit(1 if fail else 0)
