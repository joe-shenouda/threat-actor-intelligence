# -*- coding: utf-8 -*-
"""December 2026 render check for the Threat Actor platform.

Serves the project over HTTP (fetch() cannot run from file://), drives the live
DOM in headless Chrome and asserts that the page matches intel-data.json AND
that every November viewer feature actually works:

  * the two new filters (last-seen year, last-seen precision) exist and filter
  * the "Active in 2026" chip really filters instead of only re-sorting
  * the ransomware / APT chips map onto the visible type dropdown
  * a chart row click filters by origin (delegation, no inline handler)
  * the detail modal renders the per-actor research sources

Run from the project root:  python tools/render_check_nov2026.py
"""
import http.server, socketserver, threading, subprocess, tempfile, os, sys, json, pathlib, time, re

sys.stdout.reconfigure(encoding="utf-8")

ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = ROOT / "tools" / "render"
OUT.mkdir(parents=True, exist_ok=True)
CHROME = r"C:\Program Files\Google\Chrome\Application\chrome.exe"
PORT = 8734


class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **kw):
        super().__init__(*a, directory=str(ROOT), **kw)

    def log_message(self, *a):
        pass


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
    await new Promise(r => setTimeout(r, 1800));
    out.totalActors = g('totalActors').textContent;
    out.incidents = g('totalIncidents').textContent;
    out.activeGroups = g('activeGroups').textContent;
    out.highSoph = g('highSeverity').textContent;
    out.verified = g('verifiedBadge').textContent;
    out.results = g('resultsCount').textContent;
    out.pill = document.querySelector('.updated-pill').textContent.trim();
    out.dateHeads = (document.body.innerText.match(/December 2026/g) || []).length;
    out.pillDate = /(November|December) 2026/.test(out.pill);
    out.whatsDate = /(November|December) 2026/.test(document.querySelector('.whats-new').textContent);
    out.hero = document.querySelector('.hero-banner h3').textContent.trim();
    out.cards = document.querySelectorAll('.actor-card').length;
    out.origins = g('originSelect').options.length;
    out.types = g('typeSelect').options.length;
    out.years = g('yearSelect') ? g('yearSelect').options.length : -1;
    out.precisions = g('precisionSelect') ? g('precisionSelect').options.length : -1;
    out.statuses = [...g('statusSelect').options].map(o => o.value);
    out.inlineRows = document.querySelectorAll('tr[onclick]').length;
    out.qfLabels = [...document.querySelectorAll('.qf-btn')].map(b => b.textContent.trim());
    %s
  } catch (e) { out.__error = String(e); }
  document.title = 'PROBE' + JSON.stringify(out);
})();
</script>
</body>""" % extra_js
    p = ROOT / "_probe_dec.html"
    p.write_text(html.replace("</body>", js, 1), encoding="utf-8")
    try:
        prof = tempfile.mkdtemp(prefix="chr_")
        r = subprocess.run([CHROME, "--headless=new", "--disable-gpu", "--no-sandbox",
                            "--virtual-time-budget=9000", "--user-data-dir=" + prof,
                            "--dump-dom", "http://127.0.0.1:%d/_probe_dec.html" % PORT],
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=420)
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
                    "--virtual-time-budget=9000", "--window-size=1500,1100",
                    "--user-data-dir=" + prof, "--screenshot=" + o,
                    "http://127.0.0.1:%d/index.html" % PORT],
                   capture_output=True, timeout=420)
    print("   screenshot ->", os.path.basename(o), os.path.getsize(o), "bytes")


FAIL = []


def check(label, ok, detail=""):
    print("   [%s] %-38s %s" % ("OK" if ok else "FAIL", label, detail))
    if not ok:
        FAIL.append(label)


try:
    print("[1] INITIAL RENDER")
    d = probe()
    if not d:
        print("   !! probe returned nothing")
        sys.exit(1)
    if "__error" in d:
        print("   !! in-page error:", d["__error"])
    for k in ("totalActors", "incidents", "activeGroups", "highSoph", "verified",
              "results", "cards", "origins", "types", "years", "precisions", "pill", "hero"):
        print("   %-14s %s" % (k, d.get(k)))
    print("   qf labels      %s" % d.get("qfLabels"))
    shot("dec-01-home.png")

    print()
    print("[2] LIVE DOM vs DATASET")
    ds = json.load(open(os.path.join(ROOT, "intel-data.json"), encoding="utf-8"))
    checks = [
        ("totalActors", len(ds)),
        ("incidents", sum(a["incidents"] for a in ds)),
        ("activeGroups", sum(1 for a in ds if a["status"] in ("Active", "Highly Active"))),
        ("highSoph", sum(1 for a in ds if a["sophistication"] == "High")),
        ("verified", sum(1 for a in ds if a["lastSeenPrecision"] == "verified")),
        ("origins", len({a["origin"] for a in ds}) + 1),
        ("types", len({a["type"] for a in ds}) + 1),
        ("years", len({(re.search(r"(20\d{2})", str(a.get("lastSeen", ""))) or [None, ""])[1]
                       for a in ds if re.search(r"(20\d{2})", str(a.get("lastSeen", "")))}) + 1),
    ]
    for label, want in checks:
        got = re.sub(r"[^0-9]", "", str(d.get(label)))
        check(label, str(want) == got, "dataset=%s dom=%s" % (want, got))

    print()
    print("[3] INLINE HANDLER REMOVED")
    check("no inline onclick on chart rows", (d.get("inlineRows") or 0) == 0, str(d.get("inlineRows")))

    print()
    print("[4] QUICK FILTER 'Active in 2026' REALLY FILTERS")
    d2 = probe("""
      const before = g('resultsCount').textContent;
      document.querySelector('.qf-btn[data-qf="recent"]').click();
      await new Promise(r=>setTimeout(r,700));
      out.beforeResults = before;
      out.afterResults = g('resultsCount').textContent;
      out.yearValue = g('yearSelect').value;
      out.sortValue = g('sortSelect').value;
      out.chipActive = document.querySelector('.qf-btn[data-qf="recent"]').classList.contains('active');
      out.topYears = [...document.querySelectorAll('.actor-card')].slice(0,6).map(c => {
        const v = [...c.querySelectorAll('.value')].map(x=>x.textContent);
        return c.querySelector('h2').textContent + ' :: ' + (v.find(x=>/20\d{2}/.test(x)) || '?');
      });
    """)
    d2 = d2 or {}
    before = re.sub(r"[^0-9]", "", str(d2.get("beforeResults", "")))
    after = re.sub(r"[^0-9]", "", str(d2.get("afterResults", "")))
    check("result count changed", before != after, "%s -> %s" % (before, after))
    check("year dropdown populated", bool(d2.get("yearValue")), str(d2.get("yearValue")))
    check("chip marked active", bool(d2.get("chipActive")))
    check("sorted by last seen", d2.get("sortValue") == "lastseen_desc", str(d2.get("sortValue")))
    print("      top results:")
    for t in d2.get("topYears", []):
        print("        ", t)

    print()
    print("[5] YEAR + PRECISION FILTERS")
    d3 = probe(r"""
      const sel = g('yearSelect');
      const opt = [...sel.options].find(o => o.value && o.value !== '');
      sel.value = opt.value; sel.dispatchEvent(new Event('change'));
      await new Promise(r=>setTimeout(r,600));
      out.yearResults = g('resultsCount').textContent;
      out.yearChosen = opt.value;
      out.allMatchYear = [...document.querySelectorAll('.actor-card')].every(c => {
        const v = [...c.querySelectorAll('.value')].map(x=>x.textContent).join(' ');
        return v.includes(opt.value);
      });
      const ps = g('precisionSelect');
      ps.value = 'estimated'; ps.dispatchEvent(new Event('change'));
      await new Promise(r=>setTimeout(r,600));
      out.estimatedResults = g('resultsCount').textContent;
      out.chipsTotal = document.querySelectorAll('.last-seen-chip').length;
      out.estChips = document.querySelectorAll('.last-seen-chip.est').length;
    """)
    d3 = d3 or {}
    print("   year filter    :", d3.get("yearResults"), "(chose", d3.get("yearChosen"), ")")
    print("   estimated only :", d3.get("estimatedResults"))
    print("   chips total    :", d3.get("chipsTotal"), " estimated:", d3.get("estChips"))
    check("year filter narrows results", d3.get("allMatchYear") is True)
    check("precision filter shows estimated chips only", (d3.get("estChips") or 0) > 0 and (d3.get("estChips") or 0) == (d3.get("chipsTotal") or 0), "%s of %s" % (d3.get("estChips"), d3.get("chipsTotal")))

    print()
    print("[6] RANSOMWARE / APT CHIPS DRIVE THE TYPE DROPDOWN")
    d4 = probe("""
      document.querySelector('.qf-btn[data-qf="ransomware"]').click();
      await new Promise(r=>setTimeout(r,600));
      out.ransomType = g('typeSelect').value;
      out.ransomResults = g('resultsCount').textContent;
      document.querySelector('.qf-btn[data-qf="apt"]').click();
      await new Promise(r=>setTimeout(r,600));
      out.aptType = g('typeSelect').value;
      out.aptResults = g('resultsCount').textContent;
      out.searchBox = g('searchInput').value;
    """)
    d4 = d4 or {}
    check("ransomware chip -> type dropdown", d4.get("ransomType") == "Ransomware Gang", str(d4.get("ransomType")))
    check("apt chip -> type dropdown", d4.get("aptType") == "APT", str(d4.get("aptType")))
    check("search box not hidden", d4.get("searchBox", "") == "", "search box shows %r" % d4.get("searchBox"))

    print()
    print("[7] DETAIL MODAL WITH RESEARCH SOURCES")
    d5 = probe("""
      const s = g('searchInput');
      s.value = 'Qilin'; s.dispatchEvent(new Event('input'));
      await new Promise(r=>setTimeout(r,800));
      out.searchResults = g('resultsCount').textContent;
      document.querySelector('.actor-card').click();
      await new Promise(r=>setTimeout(r,700));
      out.modalTitle = g('modalTitle').textContent.trim();
      out.sections = [...document.querySelectorAll('#modalBody .modal-section h3')].map(h=>h.textContent);
      out.sourceLinks = document.querySelectorAll('#modalBody .modal-section a[target="_blank"]').length;
      out.metaCells = [...document.querySelectorAll('#modalBody .modal-meta .cell')].map(c=>c.textContent.trim());
      out.aliasChips = document.querySelectorAll('#modalBody .modal-alias').length;
    """)
    d5 = d5 or {}
    print("   modal title   :", d5.get("modalTitle"))
    print("   sections      :", d5.get("sections"))
    print("   source links  :", d5.get("sourceLinks"))
    for m in d5.get("metaCells", []):
        print("      ", m[:120])
    check("modal opens on a record", bool(d5.get("modalTitle")))
    check("research sources rendered", (d5.get("sourceLinks") or 0) > 0)
    shot("dec-02-modal.png")

    print()
    print("[8] CHART VIEW + ROW DELEGATION")
    d6 = probe("""
      g('chartViewBtn').click(); await new Promise(r=>setTimeout(r,700));
      out.chartRows = document.querySelectorAll('.chart-table tbody tr[data-origin]').length;
      out.chartTop = [...document.querySelectorAll('.chart-table tbody tr')].slice(0,5)
        .map(r=>[...r.cells].slice(0,3).map(c=>c.textContent.trim()).join(' | '));
      const tr = document.querySelector('.chart-table tbody tr[data-origin]');
      tr.click(); await new Promise(r=>setTimeout(r,800));
      out.originAfterClick = g('originSelect').value;
      out.gridVisible = g('actorsGrid').style.display !== 'none';
      out.resultsAfterClick = g('resultsCount').textContent;
    """)
    d6 = d6 or {}
    print("   chart rows      :", d6.get("chartRows"))
    for r in d6.get("chartTop", []):
        print("      ", r)
    check("chart rows carry data-origin", (d6.get("chartRows") or 0) > 0)
    check("row click set the origin filter", bool(d6.get("originAfterClick")), str(d6.get("originAfterClick")))
    check("back to grid after click", bool(d6.get("gridVisible")))
    shot("dec-03-chart.png")

    print()
    print("[9] SINGLE DATED UPDATE NOTICE + NEW DECEMBER PROFILES")
    check("only one 'December 2026' date in page", (d.get("dateHeads") or 0) == 1, str(d.get("dateHeads")))
    check("status pill carries no date", d.get("pillDate") is False, str(d.get("pill")))
    check("what's-new box carries no date", d.get("whatsDate") is False)
    d8 = probe("""
      const s = g('searchInput');
      s.value = 'MedusaLocker'; s.dispatchEvent(new Event('input'));
      await new Promise(r=>setTimeout(r,700));
      out.newCount = g('resultsCount').textContent;
      const card = document.querySelector('.actor-card');
      out.newCard = card ? card.querySelector('h2').textContent : '';
      if (card) card.click();
      await new Promise(r=>setTimeout(r,600));
      out.newModal = g('modalTitle').textContent.trim();
      out.newSources = document.querySelectorAll('#modalBody .modal-section a[target="_blank"]').length;
    """)
    d8 = d8 or {}
    print("   MedusaLocker  :", d8.get("newCount"), "|", d8.get("newModal"), "| source links", d8.get("newSources"))
    check("new December actor is searchable", "MedusaLocker" in str(d8.get("newCard", "")), str(d8.get("newCard")))
    check("new actor modal renders sources", (d8.get("newSources") or 0) > 0, str(d8.get("newSources")))
    d9 = probe("""
      const s = g('searchInput');
      s.value = 'Akira'; s.dispatchEvent(new Event('input'));
      await new Promise(r=>setTimeout(r,700));
      const card = document.querySelector('.actor-card');
      out.akiraStatus = card ? (card.querySelector('.status-badge') || {}).textContent : '';
    """)
    d9 = d9 or {}
    print("   Akira status  :", d9.get("akiraStatus"))
    check("Akira marked Disrupted", str(d9.get("akiraStatus", "")).strip() == "Disrupted", str(d9.get("akiraStatus")))

    print()
    print("[10] FOCUS VISIBILITY")
    d7 = probe("""
      const inp = g('searchInput'); inp.focus();
      const cs = getComputedStyle(inp);
      out.focusOutline = cs.outlineStyle + ' ' + cs.outlineWidth;
      out.focusOffset = cs.outlineOffset;
    """)
    d7 = d7 or {}
    check("focus ring is visible", "none" not in str(d7.get("focusOutline", "none")), str(d7.get("focusOutline")))

    print()
    print("RESULT:", "ALL RENDER CHECKS PASSED" if not FAIL else "FAILED: " + ", ".join(FAIL))
finally:
    httpd.shutdown()

sys.exit(1 if FAIL else 0)
