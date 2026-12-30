# -*- coding: utf-8 -*-
"""Poster builder: render tall enough that the whole 1920px canvas is painted,
then crop to exactly 1080x1920 and verify no content was clipped."""
import json, collections, html, subprocess, tempfile, pathlib, sys, struct, importlib.util, shutil
sys.stdout.reconfigure(encoding="utf-8")
ROOT = pathlib.Path(".").resolve()
OUT = ROOT / "tools" / "render"; OUT.mkdir(parents=True, exist_ok=True)
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
CW, CH = 1080, 1920

spec = importlib.util.spec_from_file_location("pngtool", ROOT / "tools" / "pngtool.py")
pngtool = importlib.util.module_from_spec(spec); spec.loader.exec_module(pngtool)

# ---------------- live figures ----------------
d = json.load(open(ROOT / "intel-data.json", encoding="utf-8"))
N_ACTORS   = len(d)
N_INCID    = sum(a["incidents"] for a in d)
N_ACTIVE   = sum(1 for a in d if a["status"] in ("Active", "Highly Active"))
N_HIGH     = sum(1 for a in d if a["sophistication"] == "High")
N_VERIFIED = sum(1 for a in d if a["lastSeenPrecision"] == "verified")
N_TYPES    = len({a["type"] for a in d})
N_NEW = len(json.load(open(ROOT / 'tools' / 'new_actors_nov2026.json', encoding='utf-8'))) if (ROOT / 'tools' / 'new_actors_nov2026.json').exists() else 0
N_CURATED = sum(1 for a in d if a.get('sources'))
N_MERGED = 7
N_REFRESH = sum(1 for a in d if a.get('sources')) 

inc = collections.Counter()
for a in d:
    inc["Russia" if a["origin"] == "Russia/CIS" else a["origin"]] += a["incidents"]
named = [(o, v) for o, v in inc.most_common() if o != "Unknown"][:5]
top_inc = max(v for _, v in named)

tc = collections.Counter(a["type"] for a in d)
TYPE_META = [("APT", "#F85149"), ("Organized Crime", "#DBA22A"), ("Ransomware Gang", "#58A6FF"),
             ("Hacktivists", "#A371F7"), ("Mercenary", "#3FB950"),
             ("Business Email Compromise", "#DB6D28"), ("Access Broker", "#39C5CF"),
             ("Data Extortion", "#F778BA"), ("Cyber Terrorists", "#7D8590"),
             ("Script Kiddies", "#6E7681"), ("Unknown", "#484F58"), ("Other", "#30363D"),
             ("Insider Threat", "#FF7B72")]
KEY = ["APT", "Organized Crime", "Ransomware Gang", "Hacktivists", "Mercenary"]
KEY = ["APT", "Organized Crime", "Ransomware Gang", "Hacktivists", "Mercenary"]

seg = "".join('<div class="seg" style="width:%.4f%%;background:%s"></div>'
              % (tc.get(t, 0) / N_ACTORS * 100, c)
              for t, c in TYPE_META if tc.get(t))
leg = "".join('<div class="leg"><span class="dotc" style="background:%s"></span>'
              '<span class="legn">%s</span><span class="legv">%d</span></div>'
              % (dict(TYPE_META)[t], html.escape(t), tc.get(t, 0)) for t in KEY)
rest = N_ACTORS - sum(tc.get(t, 0) for t in KEY)
leg += ('<div class="leg"><span class="dotc" style="background:#6E7681"></span>'
        '<span class="legn">%d other types</span><span class="legv">%d</span></div>'
        % (N_TYPES - len(KEY), rest))

fmt = lambda n: f"{n:,}".replace(",", "\u2009")
bars = "".join(
    '<div class="bar-row"><div class="bar-label"><span>%s</span>'
    '<span class="bar-num">%s</span></div><div class="bar-track">'
    '<div class="bar-fill" style="width:%.1f%%"></div></div></div>'
    % (html.escape(o), fmt(v), v / top_inc * 100) for o, v in named)

tiles = [(fmt(N_INCID), "LOGGED INCIDENTS", "blue"), (str(N_ACTIVE), "ACTIVE GROUPS", "red"),
         (str(N_HIGH), "HIGH SOPH.", "amber"), (str(N_VERIFIED), "VERIFIED DATES", "green")]
tiles = "".join('<div class="tile t-%s"><div class="t-num">%s</div>'
                '<div class="t-lab">%s</div></div>' % (c, n, l) for n, l, c in tiles)

CSS = """
*{margin:0;padding:0;box-sizing:border-box}
body{width:1080px;height:1920px;background:#0D1117;color:#C9D1D9;overflow:hidden;
 font-family:'Segoe UI',system-ui,-apple-system,Arial,sans-serif;
 -webkit-font-smoothing:antialiased;position:relative}
.glow{position:absolute;border-radius:50%;filter:blur(80px);pointer-events:none}
.g1{width:780px;height:780px;top:-300px;right:-250px;background:rgba(88,166,255,.17)}
.g2{width:640px;height:640px;bottom:-280px;left:-230px;background:rgba(248,81,73,.10)}
.wrap{position:relative;z-index:2;height:100%;padding:54px 66px 0;
 display:flex;flex-direction:column}
.topbar{display:flex;justify-content:space-between;align-items:center;margin-bottom:28px}
.brand{font-size:22px;font-weight:700;color:#E6EDF3}
.brand span{color:#58A6FF}
.pill{display:inline-flex;align-items:center;gap:9px;background:rgba(88,166,255,.11);
 border:1px solid rgba(88,166,255,.34);color:#82B8FF;border-radius:999px;
 padding:8px 17px;font-size:15px;font-weight:600;letter-spacing:.5px;text-transform:uppercase}
.dot{width:8px;height:8px;border-radius:50%;background:#3FB950;
 box-shadow:0 0 0 4px rgba(63,185,80,.16)}
.kicker{font-size:17px;font-weight:600;letter-spacing:3.2px;text-transform:uppercase;
 color:#8B949E;margin-bottom:9px}
.hero h1{font-size:66px;line-height:1.05;font-weight:800;letter-spacing:-2px;color:#E6EDF3}
.hero h1 em{font-style:normal;color:#58A6FF}
.rule{width:120px;height:5px;border-radius:3px;margin:18px 0 20px;
 background:linear-gradient(90deg,#58A6FF,#3FB950)}
.bignum{font-size:196px;line-height:.84;font-weight:800;letter-spacing:-10px;
 color:#F0F6FC;display:flex;align-items:baseline;gap:20px}
.bignum .u{font-size:34px;font-weight:700;letter-spacing:0;color:#58A6FF}
.biglab{font-size:28px;font-weight:700;letter-spacing:4.4px;text-transform:uppercase;
 color:#8B949E;margin-top:16px}
.tiles{display:grid;grid-template-columns:repeat(4,1fr);gap:15px;margin-top:42px}
.tile{background:#161B22;border:1px solid #30363D;border-radius:14px;padding:20px 17px 18px;
 border-top-width:3px}
.t-blue{border-top-color:#58A6FF}.t-red{border-top-color:#F85149}
.t-amber{border-top-color:#DBA22A}.t-green{border-top-color:#3FB950}
.t-num{font-size:44px;font-weight:800;letter-spacing:-1.8px;color:#F0F6FC;line-height:1}
.t-lab{font-size:12.5px;font-weight:700;letter-spacing:1.3px;color:#8B949E;margin-top:10px}
.sec{margin-top:44px}
.sec-h{font-size:15px;font-weight:700;letter-spacing:2.8px;text-transform:uppercase;
 color:#8B949E;display:flex;align-items:center;gap:14px;margin-bottom:20px}
.sec-h::after{content:'';flex:1;height:1px;background:linear-gradient(90deg,#30363D,transparent)}
.bar-row{margin-bottom:15px}
.bar-row:last-child{margin-bottom:0}
.bar-label{display:flex;justify-content:space-between;align-items:baseline;
 font-size:23px;color:#C9D1D9;margin-bottom:9px}
.bar-num{font-size:20px;font-weight:700;color:#8B949E}
.bar-track{height:11px;background:#21262D;border-radius:6px;overflow:hidden}
.bar-fill{height:100%;border-radius:6px;background:linear-gradient(90deg,#58A6FF,#A371F7)}
.mixbar{display:flex;height:26px;border-radius:7px;overflow:hidden;margin-bottom:20px;
 border:1px solid #21262D}
.seg{height:100%}
.leggrid{display:grid;grid-template-columns:repeat(3,1fr);gap:12px 18px}
.leg{display:flex;align-items:center;gap:9px;font-size:18px;color:#C9D1D9}
.dotc{width:11px;height:11px;border-radius:3px;flex:0 0 auto}
.legn{flex:1;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.legv{font-weight:700;color:#F0F6FC}
.upd{background:#161B22;border:1px solid #30363D;border-radius:16px;padding:26px 28px}
.upd-h{font-size:16px;font-weight:700;letter-spacing:2.4px;text-transform:uppercase;
 color:#DBA22A;margin-bottom:18px;display:flex;align-items:center;gap:10px}
.upd li{list-style:none;display:flex;gap:13px;font-size:20px;line-height:1.34;
 color:#C9D1D9;margin-bottom:11px}
.upd li:last-child{margin-bottom:0}
.upd li b{color:#F0F6FC;font-weight:700}
.upd li .x{color:#3FB950;font-weight:700;flex:0 0 auto}
.foot{margin-top:auto;padding:26px 0 44px;border-top:1px solid #21262D;
 display:flex;justify-content:space-between;align-items:flex-end}
.cta{font-size:26px;font-weight:700;color:#58A6FF}
.cta small{display:block;font-size:14px;font-weight:600;color:#8B949E;
 letter-spacing:1.8px;text-transform:uppercase;margin-top:7px}
.by{text-align:right;font-size:15px;color:#8B949E;line-height:1.5}
.by b{color:#C9D1D9;font-weight:600}
"""

BODY = f"""<!DOCTYPE html><html><head><meta charset="utf-8"><style>{CSS}</style></head><body>
<div class="glow g1"></div><div class="glow g2"></div>
<div class="wrap">
  <div class="topbar">
    <div class="brand">Threat Actor <span>Intelligence Platform</span></div>
    <div class="pill"><span class="dot"></span>November 2026</div>
  </div>
  <div class="hero">
    <div class="kicker">Global Cyber Threat Tracking</div>
    <h1>Nation-states, ransomware<br>&amp; e-crime &mdash; <em>one index.</em></h1>
    <div class="rule"></div>
    <div class="bignum">{fmt(N_ACTORS)}<span class="u">across {N_TYPES} actor types</span></div>
    <div class="biglab">Threat Actors Tracked</div>
    <div class="tiles">{tiles}</div>
  </div>
  <div class="sec"><div class="sec-h">Top attribution origins &middot; logged incidents</div>
    {bars}</div>
  <div class="sec"><div class="sec-h">Actor mix by type</div>
    <div class="mixbar">{seg}</div><div class="leggrid">{leg}</div></div>
  <div class="sec"><div class="upd">
    <div class="upd-h">&#11088; November 2026 refresh</div>
    <ul>
      <li><span class="x">&#10003;</span><span><b>{N_NEW} operations added</b> &mdash; N0n, PixelLeaks,
          SilentRansomGroup, Sinobi, KillSec, Dispossessor, Nokoyawa</span></li>
      <li><span class="x">&#10003;</span><span><b>{N_CURATED} profiles rewritten</b> against named,
          dated sources &mdash; every actor now links its own research</span></li>
      <li><span class="x">&#10003;</span><span><b>Ransomware counts re-based</b> on one public
          tracker, so every incident figure traces to a single dated source</span></li>
      <li><span class="x">&#10003;</span><span><b>Viewer rebuilt</b> &mdash; every profile now links\n          its own research, with new filters for year and date precision</span></li>
    </ul></div></div>
  <div class="foot">
    <div class="cta">shenouda.nl/threat-actor
      <small>Free &middot; continuously updated</small></div>
    <div class="by">Curated by<br><b>Joe Shenouda</b></div>
  </div>
</div></body></html>"""

# ---------------- render tall, then crop ----------------
def dims(p):
    b = p.read_bytes()
    return struct.unpack(">II", b[16:24]) if b[:8] == b"\x89PNG\r\n\x1a\n" else None

def capture(html_path, out_png, ww, wh):
    prof = tempfile.mkdtemp(prefix="r_")
    subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-sandbox",
                    "--hide-scrollbars", "--force-device-scale-factor=1",
                    "--virtual-time-budget=8000", "--user-data-dir=" + prof,
                    "--window-size=%d,%d" % (ww, wh),
                    "--screenshot=" + str(out_png), html_path.as_uri()],
                   capture_output=True, timeout=180)
    return dims(out_png)

def last_ink(path):
    w, h, nch, pix, ct, pal = pngtool.read_png(path)
    best = -1
    for y in range(h):
        for x in range(0, w, 4):
            i = (y*w+x)*nch
            if max(pix[i], pix[i+1], pix[i+2]) > 100:
                best = y; break
    return best

tmp = ROOT / "_post.html"; tmp.write_text(BODY, encoding="utf-8")
final = OUT / "linkedin-9x16-nov2026.png"
best = None
for margin in (0, 40, 95, 140, 200):
    raw = OUT / "_raw.png"
    capture(tmp, raw, CW, CH + margin)
    li = last_ink(raw)
    print("window h=%4d -> last painted ink row %4d %s"
          % (CH + margin, li, "(full canvas visible)" if li > 1870 else "(clipped)"))
    if li > 1870:
        pngtool.crop(str(raw), str(final), 0, CH)
        best = (li, margin)
        break
    best = (li, margin)
tmp.unlink(missing_ok=True)
(OUT / "_raw.png").unlink(missing_ok=True)

# publish to the project root as well, so the delivered poster can never lag
# behind the dataset it was generated from
_root_copy = ROOT / "linkedin-post-nov2026-9x16.png"
if str(final) != str(_root_copy):
    shutil.copyfile(str(final), str(_root_copy))
    print("published to:", _root_copy)


d2 = dims(final)
print("\nfinal   : %dx%d  ratio %.4f (9/16=%.4f)"
      % (d2[0], d2[1], d2[0]/d2[1], 9/16))
print("verdict :", "EXACT 1080x1920 9:16" if d2 == (CW, CH) else "OFF-SPEC")
print("bytes   :", final.stat().st_size)
print("ink rows: %d (window margin %d)" % best)
