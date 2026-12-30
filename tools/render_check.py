# -*- coding: utf-8 -*-
"""Render index.html in headless Chrome over HTTP (fetch() cannot run from file://)
and assert the live DOM matches the refreshed dataset."""
import http.server, socketserver, threading, subprocess, tempfile, os, sys, json, pathlib, time, re
sys.stdout.reconfigure(encoding="utf-8")

ROOT = pathlib.Path(".").resolve()
OUT = ROOT / "tools" / "render"; OUT.mkdir(parents=True, exist_ok=True)
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
PORT = 8731

class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(ROOT), **kw)
    def log_message(self, *a): pass

socketserver.TCPServer.allow_reuse_address = True
httpd = socketserver.TCPServer(("127.0.0.1", PORT), H)
threading.Thread(target=httpd.serve_forever, daemon=True).start()
time.sleep(0.5)

def probe(extra_js=""):
    """Append an in-page probe to a temp copy of the page and dump the live DOM."""
    html = (ROOT / "index.html").read_text(encoding="utf-8")
    js = """
<script>
(async () => {
  const g = id => document.getElementById(id);
  const out = {};
  try {
    await new Promise(r => setTimeout(r, 1500));
    out.totalActors=g('totalActors').textContent; out.incidents=g('totalIncidents').textContent;
    out.activeGroups=g('activeGroups').textContent; out.highSoph=g('highSeverity').textContent;
    out.verified=g('verifiedBadge').textContent; out.results=g('resultsCount').textContent;
    out.pill=document.querySelector('.updated-pill').textContent.trim();
    out.hero=document.querySelector('.hero-banner h3').textContent.trim();
    out.cards=document.querySelectorAll('.actor-card').length;
    out.origins=g('originSelect').options.length; out.types=g('typeSelect').options.length;
    out.statuses=[...g('statusSelect').options].map(o=>o.value);
    out.typeList=[...g('typeSelect').options].map(o=>o.value);
    %s
  } catch (e) { out.__error = String(e); }
  document.title = 'PROBE' + JSON.stringify(out);
})();
</script>
</body>""" % extra_js
    p = ROOT / "_probe.html"
    p.write_text(html.replace("</body>", js, 1), encoding="utf-8")
    try:
        prof = tempfile.mkdtemp(prefix="chr_")
        r = subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-sandbox",
                            "--virtual-time-budget=8000", "--user-data-dir=" + prof,
                            "--dump-dom", "http://127.0.0.1:%d/_probe.html" % PORT],
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=180)
        dom = r.stdout
        i = dom.find("<title>PROBE")
        if i < 0:
            return None
        j = dom.find("</title>", i)
        return json.loads(dom[i + len("<title>PROBE"):j])
    finally:
        p.unlink(missing_ok=True)

def shot(name):
    prof = tempfile.mkdtemp(prefix="sh_")
    o = str(OUT / name)
    subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-sandbox",
                    "--virtual-time-budget=8000", "--window-size=1500,1100",
                    "--user-data-dir=" + prof, "--screenshot=" + o,
                    "http://127.0.0.1:%d/index.html" % PORT],
                   capture_output=True, timeout=180)
    print("   screenshot ->", os.path.basename(o), os.path.getsize(o), "bytes")

try:
    print("[1] INITIAL RENDER")
    d = probe()
    if not d:
        print("   !! probe returned nothing"); sys.exit(1)
    if "__error" in d: print("   !! in-page error:", d["__error"])
    for k in ("totalActors","incidents","activeGroups","highSoph","verified","results",
              "cards","origins","types","pill","hero"):
        print("   %-12s %s" % (k, d.get(k)))
    print("   statuses     %s" % ", ".join(d["statuses"]))
    shot("01-home.png")

    print("\n[2] LIVE DOM vs DATASET")
    ds = json.load(open("intel-data.json", encoding="utf-8"))
    checks = [
        ("totalActors", len(ds)),
        ("incidents",   sum(a["incidents"] for a in ds)),
        ("activeGroups",sum(1 for a in ds if a["status"] in ("Active","Highly Active"))),
        ("highSoph",    sum(1 for a in ds if a["sophistication"] == "High")),
        ("verified",    sum(1 for a in ds if a["lastSeenPrecision"] == "verified")),
        ("origins",     len({a["origin"] for a in ds}) + 1),
        ("types",       len({a["type"] for a in ds}) + 1),
    ]
    ok = True
    for label, want in checks:
        got = re.sub(r"[^0-9]", "", str(d[label]))
        good = str(want) == got
        ok &= good
        print("   [%s] %-14s dataset=%-6s dom=%-6s" % ("OK" if good else "FAIL", label, want, got))
    print("   taxonomy: %s" % ", ".join(d["typeList"]))

    print("\n[3] lastSeen SORT (exercises MONTH_RANK)")
    d2 = probe("""
      g('sortSelect').value='lastseen_desc';
      g('sortSelect').dispatchEvent(new Event('change'));
      await new Promise(r=>setTimeout(r,600));
      out.topLastSeen=[...document.querySelectorAll('.actor-card')].slice(0,8)
        .map(c=>c.querySelector('h2').textContent+' :: '+[...c.querySelectorAll('.value')].pop().textContent
             +(c.classList.contains('recent-hot')?'  [hot]':''));
    """)
    for t in (d2 or {}).get("topLastSeen", ["<none>"]): print("   ", t)

    print("\n[4] SEARCH + DETAIL MODAL (Integrity Technology Group)")
    d3 = probe("""
      const s=g('searchInput'); s.value='Integrity Technology Group';
      s.dispatchEvent(new Event('input')); await new Promise(r=>setTimeout(r,700));
      out.searchResults=g('resultsCount').textContent;
      document.querySelector('.actor-card').click(); await new Promise(r=>setTimeout(r,600));
      out.modalTitle=g('modalTitle').textContent.trim();
      out.modalSections=[...document.querySelectorAll('#modalBody .modal-section h3')].map(h=>h.textContent);
      out.modalBullets=document.querySelectorAll('#modalBody .modal-section ul li').length;
      out.modalAliases=document.querySelectorAll('#modalBody .modal-alias').length;
      out.disclaimer=(document.querySelector('#modalBody .modal-disclaimer')||{}).textContent;
      out.metaCells=[...document.querySelectorAll('#modalBody .modal-meta .cell')].map(c=>c.textContent.trim());
    """)
    d3 = d3 or {}
    print("   results     ", d3.get("searchResults"))
    print("   modal title ", d3.get("modalTitle"))
    print("   sections    ", d3.get("modalSections"))
    print("   bullets     ", d3.get("modalBullets"), "| alias chips:", d3.get("modalAliases"))
    for m in d3.get("metaCells", []): print("      ", m)
    print("   disclaimer  ", (d3.get("disclaimer") or "")[:130])
    if d3.get("modalBullets"): shot("05-integrity-modal.png")

    print("\n[5] CHART VIEW")
    d4 = probe("""
      g('chartViewBtn').click(); await new Promise(r=>setTimeout(r,600));
      out.chartRows=document.querySelectorAll('.chart-table tbody tr').length;
      out.chartTop=[...document.querySelectorAll('.chart-table tbody tr')].slice(0,6)
        .map(r=>[...r.cells].slice(0,3).map(c=>c.textContent.trim()).join(' | '));
    """)
    d4 = d4 or {}
    print("   rows:", d4.get("chartRows"))
    for r in d4.get("chartTop", []): print("      ", r)
    shot("06-chart.png")

    print("\nRESULT:", "ALL DOM/DATASET CROSS-CHECKS PASSED" if ok else "MISMATCH DETECTED")
finally:
    httpd.shutdown()
