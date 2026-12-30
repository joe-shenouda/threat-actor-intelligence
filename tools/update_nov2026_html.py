# -*- coding: utf-8 -*-
"""November 2026 structural code sweep for index.html.

Idempotent by construction: every replacement declares BOTH the 'before' and the
'after' fragment. A second run detects the 'after' text and skips the edit. A
fragment matching neither state is a hard failure, so a stale copy can never be
silently half-patched.

Fixes applied:
  1. focus ring: 'ring:' is not a CSS property and 'outline:none' removed the
     focus indicator entirely -> real outline + offset.
  2. inline onclick="selectCountry('...')" could break on any origin name
     containing a quote -> data-attribute + event delegation.
  3. the 'Active in 2026' quick filter only re-sorted, it never filtered.
  4. the ransomware / APT quick filters set a hidden search term, leaving an
     empty search box the user could not see or clear.
  5. 'recent-hot' used a hardcoded year (2026*12) -> rolling 12-month window
     derived from the newest activity actually present in the dataset.
  6. dead CSS rules (.hidden, .stat-value.trend-up) removed.
  7. new filters: Last-seen year and Last-seen precision (verified / estimated).
  8. chart rows are now keyboard reachable.

Run from the project root:  python tools/update_nov2026_html.py
"""
import io, os, re, sys

sys.stdout.reconfigure(encoding="utf-8")
P = "index.html"
html = io.open(P, encoding="utf-8").read()
n0 = len(html)


def drop_rule(h, selector):
    """Remove one complete CSS rule (selector + body). Returns (html, removed)."""
    pat = re.compile(r"\n[ \t]*" + re.escape(selector) + r"\s*\{[^}]*\}")
    return pat.subn("", h, count=1)


REPL = [
    (
        r"""input[type="text"]:focus, select:focus {
        outline: none;
        ring: 2px solid var(--accent);
        border-color: var(--accent);
      }""",
        r"""input[type="text"]:focus, select:focus {
        outline: 2px solid var(--accent);
        outline-offset: 1px;
        border-color: var(--accent);
      }""",
    ),
    (
        r"""content:"⚡ Active in 2026"; position:absolute; top:-10px; right:12px; z-index:2;""",
        r"""content:attr(data-recent); position:absolute; top:-10px; right:12px; z-index:2;""",
    ),
    (
        r"""      .chart-table tbody tr:hover {
        background-color: var(--border);
        cursor: pointer;
      }""",
        r"""      .chart-table tbody tr:hover {
        background-color: var(--border);
        cursor: pointer;
      }

      .chart-table tbody tr:focus {
        background-color: var(--border);
        outline: 2px solid var(--accent);
        outline-offset: -2px;
      }""",
    ),
    (
        r"""<div class="filter-item">
<select id="statusSelect">
<option value="">All Status</option>
</select>
</div>""",
        r"""<div class="filter-item">
<select id="statusSelect">
<option value="">All Status</option>
</select>
</div>

<div class="filter-item" style="flex:0 1 140px; min-width:120px;">
<select id="yearSelect">
<option value="">All Years</option>
</select>
</div>

<div class="filter-item" style="flex:0 1 170px; min-width:140px;">
<select id="precisionSelect">
<option value="">Any Last-Seen Source</option>
<option value="verified">Verified Last Seen</option>
<option value="estimated">Estimated Last Seen</option>
</select>
</div>""",
    ),
    (
        r"""      let selectedStatus = '';
      let sortBy = 'incidents_desc';""",
        r"""      let selectedStatus = '';
      let selectedYear = '';
      let selectedPrecision = '';
      let sortBy = 'incidents_desc';""",
    ),
    (
        r"""      const statusSelect = document.getElementById('statusSelect');""",
        r"""      const statusSelect = document.getElementById('statusSelect');
      const yearSelect = document.getElementById('yearSelect');
      const precisionSelect = document.getElementById('precisionSelect');""",
    ),
    (
        r"""        const matchesStatus = selectedStatus === '' || (actor.status || 'Tracked') === selectedStatus;
        return matchesSearch && matchesOrigin && matchesType && matchesSophistication && matchesStatus;""",
        r"""        const matchesStatus = selectedStatus === '' || (actor.status || 'Tracked') === selectedStatus;
        const matchesYear = selectedYear === '' || String(actor.lastSeen || '').indexOf(selectedYear) > -1;
        const matchesPrecision = selectedPrecision === '' || (actor.lastSeenPrecision || 'estimated') === selectedPrecision;
        return matchesSearch && matchesOrigin && matchesType && matchesSophistication && matchesStatus && matchesYear && matchesPrecision;""",
    ),
    (
        r"""        const uniqueTypes = [...new Set(allActors.map(a => a.type))].sort();""",
        r"""        const uniqueTypes = [...new Set(allActors.map(a => a.type))].sort();
        const uniqueYears = [...new Set(allActors.map(a => (String(a.lastSeen || '').match(/(20\d{2})/) || [])[1]).filter(Boolean))].sort().reverse();
        LATEST_YEAR = uniqueYears[0] || '';
        if (yearSelect) {
          uniqueYears.forEach(y => {
            const option = document.createElement('option');
            option.value = y;
            option.textContent = y;
            yearSelect.appendChild(option);
          });
        }
        const rf = document.querySelector('.qf-btn[data-qf="recent"]');
        if (rf && LATEST_YEAR) rf.textContent = '\u26a1 Active in ' + LATEST_YEAR;""",
    ),
    (
        r"""        if (lastSeenScore(actor) >= 2026 * 12) card.classList.add('recent-hot');""",
        r"""        // Recent = within the last 12 months of the newest activity present in the
        // dataset. Derived from the data so it cannot silently go stale.
        const score = lastSeenScore(actor);
        if (score && LATEST_SCORE && score >= LATEST_SCORE - 11) {
          card.classList.add('recent-hot');
          const yr = (String(actor.lastSeen || '').match(/(20\d{2})/) || [])[1] || '';
          card.setAttribute('data-recent', yr ? '\u26a1 Active in ' + yr : '\u26a1 Recent activity');
        }""",
    ),
    (
        r"""      // Escape HTML to prevent XSS
      function escapeHtml(text) {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
      }""",
        r"""      // Escape HTML to prevent XSS
      function escapeHtml(text) {
        const div = document.createElement('div');
        div.textContent = text;
        return div.innerHTML;
      }

      // Escape for a double-quoted HTML attribute. escapeHtml() does not touch
      // quotes, which is exactly what broke the old inline onclick handlers.
      function escapeAttr(text) {
        return String(text == null ? '' : text)
          .replace(/&/g, '&amp;')
          .replace(/</g, '&lt;')
          .replace(/>/g, '&gt;')
          .replace(/"/g, '&quot;')
          .replace(/'/g, '&#39;');
      }""",
    ),
    (
        r"""                  <tr onclick="selectCountry('${escapeHtml(row.name)}')">
                    <td>${escapeHtml(row.name)}</td>""",
        r"""                  <tr data-origin="${escapeAttr(row.name)}" tabindex="0" role="button" aria-label="Filter by origin ${escapeAttr(row.name)}">
                    <td>${escapeHtml(row.name)}</td>""",
    ),
    (
        r"""          const qf = btn.dataset.qf;
          searchInput.value = '';
          searchTerm = '';
          selectedType = '';
          selectedSophistication = '';
          typeSelect.value = '';
          sophisticationSelect.value = '';
          sortBy = 'incidents_desc';
          sortSelect.value = 'incidents_desc';
          if (qf === 'recent') {
            sortBy = 'lastseen_desc';
            sortSelect.value = 'lastseen_desc';
            btn.classList.add('active');
          } else if (qf === 'high') {
            selectedSophistication = 'High';
            sophisticationSelect.value = 'High';
            btn.classList.add('active');
          } else if (qf === 'ransomware') {
            searchTerm = 'ransom';
            searchInput.value = '';
            btn.classList.add('active');
          } else if (qf === 'apt') {
            searchTerm = 'apt';
            btn.classList.add('active');
          }""",
        r"""          // Every quick filter maps onto a visible control so the user can
          // always see what is applied, adjust it, or clear it.
          const qf = btn.dataset.qf;
          searchInput.value = '';
          searchTerm = '';
          selectedOrigin = '';
          selectedType = '';
          selectedSophistication = '';
          selectedStatus = '';
          selectedYear = '';
          selectedPrecision = '';
          originSelect.value = '';
          typeSelect.value = '';
          sophisticationSelect.value = '';
          statusSelect.value = '';
          if (yearSelect) yearSelect.value = '';
          if (precisionSelect) precisionSelect.value = '';
          sortBy = 'incidents_desc';
          sortSelect.value = 'incidents_desc';
          if (qf === 'recent') {
            if (yearSelect && LATEST_YEAR) {
              selectedYear = LATEST_YEAR;
              yearSelect.value = LATEST_YEAR;
            }
            sortBy = 'lastseen_desc';
            sortSelect.value = 'lastseen_desc';
            btn.classList.add('active');
          } else if (qf === 'high') {
            selectedSophistication = 'High';
            sophisticationSelect.value = 'High';
            btn.classList.add('active');
          } else if (qf === 'ransomware') {
            selectedType = 'Ransomware Gang';
            typeSelect.value = 'Ransomware Gang';
            btn.classList.add('active');
          } else if (qf === 'apt') {
            selectedType = 'APT';
            typeSelect.value = 'APT';
            btn.classList.add('active');
          }""",
    ),
    (
        r"""      statusSelect.addEventListener('change', (e) => {
        selectedStatus = e.target.value;
        updateUI();
      });""",
        r"""      statusSelect.addEventListener('change', (e) => {
        selectedStatus = e.target.value;
        updateUI();
      });

      if (yearSelect) yearSelect.addEventListener('change', (e) => {
        selectedYear = e.target.value;
        updateUI();
      });

      if (precisionSelect) precisionSelect.addEventListener('change', (e) => {
        selectedPrecision = e.target.value;
        updateUI();
      });""",
    ),
    (
        r"""      let allActors = [];
      let filteredActors = [];""",
        r"""      let allActors = [];
      let LATEST_SCORE = 0;
      let LATEST_YEAR = '';
      let filteredActors = [];""",
    ),
    (
        r"""        allActors = await res.json();""",
        r"""        allActors = await res.json();
        LATEST_SCORE = allActors.reduce((m, a) => Math.max(m, lastSeenScore(a)), 0);""",
    ),
    (
        r"""      // Select country from chart
      function selectCountry(country) {
        selectedOrigin = country;
        originSelect.value = country;
        setViewMode('grid');
        window.scrollTo({ top: 0, behavior: 'smooth' });
      }""",
        r"""      // Select country from chart
      function selectCountry(country) {
        selectedOrigin = country;
        originSelect.value = country;
        setViewMode('grid');
        window.scrollTo({ top: 0, behavior: 'smooth' });
      }

      // Chart rows are wired by delegation, never by inline handlers, so an origin
      // name containing a quote can never break the generated JavaScript.
      function setupChartDelegation() {
        chartContainerEl.addEventListener('click', (e) => {
          const tr = e.target.closest('tr[data-origin]');
          if (tr) selectCountry(tr.getAttribute('data-origin'));
        });
        chartContainerEl.addEventListener('keydown', (e) => {
          if (e.key !== 'Enter' && e.key !== ' ') return;
          const tr = e.target.closest('tr[data-origin]');
          if (tr) { e.preventDefault(); selectCountry(tr.getAttribute('data-origin')); }
        });
      }""",
    ),
    (
        r"""        initFilters();
        updateStats();""",
        r"""        initFilters();
        setupChartDelegation();
        updateStats();""",
    ),]

def apply_repl(h):
    # 'new' is checked FIRST: most replacements keep the old text as a prefix of
    # the new text, so an old-first check would re-apply them on every run.
    ap = al = 0
    ms = []
    for old, new in REPL:
        if new and new in h:
            al += 1
        elif old in h:
            h = h.replace(old, new, 1)
            ap += 1
        else:
            ms.append(old[:90])
    for sel in ('.hidden', '.stat-value.trend-up::after'):
        h, n = drop_rule(h, sel)
        if n:
            ap += 1
        else:
            al += 1
    return h, ap, al, ms


html, applied, already, missed = apply_repl(html)

if missed:
    sys.exit(
        'FATAL: %d fragment(s) matched neither the before nor the after state:\n  %s'
        % (len(missed), '\n  '.join(missed)),
    )

# ---- idempotence gate: a second pass over the result must change nothing ----
_h2, _ap2, _al2, _ms2 = apply_repl(html)
if _ap2 or _ms2:
    sys.exit(
        'FATAL: script is not idempotent - a second pass would apply %d change(s)'
        % _ap2,
    )

tmp = P + '.tmp'
io.open(tmp, 'w', encoding='utf-8', newline='').write(html)
os.replace(tmp, P)

print('NOVEMBER 2026 HTML SWEEP')
print('=' * 64)
print('replacements applied : %d' % applied)
print('already in place    : %d' % already)
print('index.html          : %d -> %d bytes' % (n0, len(html)))