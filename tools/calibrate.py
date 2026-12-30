# -*- coding: utf-8 -*-
"""Build the 9:16 LinkedIn poster, auto-calibrating the headless window so the
captured PNG is exactly 1080x1920 (Chrome's --window-size is NOT the viewport;
it subtracts window chrome, which silently clipped the footer)."""
import subprocess, tempfile, pathlib, struct, sys
sys.stdout.reconfigure(encoding="utf-8")
ROOT = pathlib.Path(".").resolve()
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
TARGET_W, TARGET_H = 1080, 1920


def png_dims(p: pathlib.Path):
    b = p.read_bytes()
    if b[:8] != b"\x89PNG\r\n\x1a\n":
        return None
    return struct.unpack(">II", b[16:24])


def capture(html_path, out_png, win_w, win_h):
    prof = tempfile.mkdtemp(prefix="cal_")
    subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-sandbox",
                    "--hide-scrollbars", "--force-device-scale-factor=1",
                    "--virtual-time-budget=6000", "--user-data-dir=" + prof,
                    "--window-size=%d,%d" % (win_w, win_h),
                    "--screenshot=" + str(out_png), html_path.as_uri()],
                   capture_output=True, timeout=180)
    return png_dims(out_png)


def calibrate(html_path, out_png, tw=TARGET_W, th=TARGET_H, max_iters=6):
    """Grow the window until the captured PNG matches the target exactly."""
    win_w, win_h = tw, th
    for i in range(max_iters):
        got = capture(html_path, out_png, win_w, win_h)
        if got == (tw, th):
            print("calibrated in %d iteration(s): window %dx%d -> png %dx%d"
                  % (i + 1, win_w, win_h, got[0], got[1]))
            return got
        if got is None:
            print("  iter %d: no PNG produced" % (i + 1)); return None
        dw, dh = tw - got[0], th - got[1]
        print("  iter %d: window %dx%d -> png %dx%d (need +%d/+%d)"
              % (i + 1, win_w, win_h, got[0], got[1], dw, dh))
        win_w += dw; win_h += dh
    return png_dims(out_png)


if __name__ == "__main__":
    src = (ROOT / "tools" / "make_post_image.py").read_text(encoding="utf-8")
    src = src.split("def shoot(")[0]
    ns = {}
    exec(compile(src, "gen", "exec"), ns)

    tmp = ROOT / "_post.html"
    tmp.write_text(ns["BODY"], encoding="utf-8")
    png = ROOT / "tools" / "render" / "linkedin-9x16-oct2026.png"
    dims = calibrate(tmp, png)
    tmp.unlink(missing_ok=True)

    print("final size: %s" % (dims,))
    print("verdict   :", "EXACT 9:16 @ 1080x1920" if dims == (TARGET_W, TARGET_H) else "NOT ON SPEC")
