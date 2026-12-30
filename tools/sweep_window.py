# -*- coding: utf-8 -*-
"""Sweep Chrome window sizes and measure where content is actually painted.

Chrome's screenshot PNG matches --window-size, but the *painted* viewport is
smaller (window chrome is subtracted), so the tail of the image is empty filler.
Find the window size whose painted area actually covers the full 1920px canvas.
"""
import subprocess, tempfile, pathlib, sys, importlib.util
sys.stdout.reconfigure(encoding="utf-8")
ROOT = pathlib.Path(".").resolve()
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"

spec = importlib.util.spec_from_file_location("pngtool", ROOT / "tools" / "pngtool.py")
pngtool = importlib.util.module_from_spec(spec); spec.loader.exec_module(pngtool)

src = (ROOT / "tools" / "make_post_image.py").read_text(encoding="utf-8")
src = src.split("# ============================== render")[0]
ns = {}; exec(compile(src, "gen", "exec"), ns)

tmp = ROOT / "_sweep.html"; tmp.write_text(ns["BODY"], encoding="utf-8")

def last_ink(path, axis="y"):
    w, h, nch, pix, ct, pal = pngtool.read_png(path)
    if axis == "y":
        best = -1
        for y in range(h):
            for x in range(0, w, 5):
                i = (y*w+x)*nch
                if max(pix[i], pix[i+1], pix[i+2]) > 90:
                    best = y; break
        return best, w, h
    else:
        best = -1
        for x in range(w):
            for y in range(0, h, 5):
                i = (y*w+x)*nch
                if max(pix[i], pix[i+1], pix[i+2]) > 90:
                    best = x; break
        return best, w, h

print("win(w x h)   png(w x h)   last_ink_y   last_ink_x")
for wh in [(1080,1920),(1096,2015),(1096,2050),(1100,2070)]:
    out = ROOT / "tools" / "render" / "_sweep.png"
    prof = tempfile.mkdtemp(prefix="sw_")
    subprocess.run([CHROME,"--headless=new","--disable-gpu","--no-sandbox",
                    "--hide-scrollbars","--force-device-scale-factor=1",
                    "--virtual-time-budget=7000","--user-data-dir="+prof,
                    "--window-size=%d,%d" % wh, "--screenshot="+str(out),
                    tmp.as_uri()], capture_output=True, timeout=120)
    ly, w, h = last_ink(out, "y")
    lx, _, _  = last_ink(out, "x")
    print("  %4dx%-5d  %4dx%-5d  y=%4d      x=%4d   %s"
          % (wh[0], wh[1], w, h, ly, lx,
             "OK" if ly >= 1900 and lx >= 1040 else "clipped"))
    out.unlink(missing_ok=True)
tmp.unlink(missing_ok=True)
