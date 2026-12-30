# -*- coding: utf-8 -*-
"""Report where each block sits relative to the 1920px canvas, so the layout can
be tuned until the footer is fully inside the frame."""
import subprocess, tempfile, pathlib, sys, json
sys.stdout.reconfigure(encoding="utf-8")
ROOT = pathlib.Path(".").resolve()
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

src = (ROOT / "tools" / "make_post_image.py").read_text(encoding="utf-8")
src = src.split("# ============================== render")[0]
ns = {}
exec(compile(src, "gen", "exec"), ns)
BODY = ns["BODY"]

PROBE = """
<script>
addEventListener('load', () => setTimeout(() => {
  const bt = document.body.getBoundingClientRect().top;
  const rel = el => Math.round(el.getBoundingClientRect().bottom - bt);
  const rows = {};
  document.querySelectorAll('.topbar,.kicker,.hero h1,.bignum,.tiles,.sec,.foot')
    .forEach((el,i) => {
      const cls = el.className.split(' ')[0];
      rows[cls + (el.classList.contains('sec') ? i : '')] = rel(el);
    });
  const foot = document.querySelector('.foot');
  document.title = 'M' + JSON.stringify({
    canvasBottom: Math.round(document.body.getBoundingClientRect().bottom - bt),
    blocks: rows, footBottom: rel(foot)
  });
}, 400));
</script></body>"""

p = ROOT / "_probe_post.html"
p.write_text(BODY.replace("</body>", PROBE, 1), encoding="utf-8")
prof = tempfile.mkdtemp(prefix="pb_")
r = subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-sandbox",
                    "--hide-scrollbars", "--force-device-scale-factor=1",
                    "--window-size=1080,1920", "--virtual-time-budget=8000",
                    "--user-data-dir=" + prof, "--dump-dom", p.as_uri()],
                   capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
p.unlink(missing_ok=True)

i = r.stdout.find("<title>M")
m = json.loads(r.stdout[i + 8:r.stdout.find("</title>", i)])
print("canvas height :", m["canvasBottom"])
print("footer bottom :", m["footBottom"], "  (must be <= 1920, ideally <= 1900)")
print()
print("block bottoms relative to canvas top:")
for k, v in m["blocks"].items():
    flag = "  <-- OVERFLOW" if v > 1900 else ""
    print("   %-14s %4d%s" % (k, v, flag))
