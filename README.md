# Threat Actor Intelligence Platform

Track 766 global cyber threat actors including ransomware gangs, nation-state APTs, hacktivists and e-crime groups, with severity, origins, targets, campaigns and cited sources in a fast, dependency-free static web app.

**Project page:** [www.shenouda.nl/threat-actor-intelligence](https://www.shenouda.nl/threat-actor-intelligence/)  
**Live demo:** [www.shenouda.nl/threat-actor](https://www.shenouda.nl/threat-actor/)

[![CI](https://github.com/joe-shenouda/threat-actor-intelligence/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/joe-shenouda/threat-actor-intelligence/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Live demo](https://img.shields.io/badge/Live%20demo-online-2ea44f?style=flat-square)](https://www.shenouda.nl/threat-actor/)

![Threat Actor Intelligence Platform dashboard with filters, hero stats and high-severity actor cards](screenshot.png)

## What it is

A single-page intelligence workbench built on a curated dataset (`intel-data.json`) that is fetched at runtime (`cache: no-cache`). Every count, filter and chart derives from that file.

Current snapshot (December 2026 refresh):

| Metric | Value |
| --- | --- |
| Actor profiles | 766 |
| Actor types / origins | 13 / 44 |
| Tracked incidents | 33,352 |
| Active groups (Active or Highly Active) | 284 |
| High-sophistication profiles | 281 |
| Verified last-seen dates | 427 |
| Profiles with cited sources | 766 of 766 |
| Citations / unique cited URLs | 2,116 / 1,796 |

## Features

- **Full-text search** across names, aliases and profile text, with faceted filters for origin, type, sophistication, status, year and last-seen precision (`Any`, `Verified`, `Estimated`).
- **Sort** by incidents (high/low), name (A-Z/Z-A), severity or most recent last-seen date; quick filters for *Active in 2026*, *High Sophistication*, *Ransomware* and *Nation-State / APT*.
- **Grid view and chart view**, with incremental card rendering (Load more actors) so the full set stays responsive.
- **Profile modal** with the analyst summary, notable campaigns, target sectors, first/last seen and every cited research source as a clickable link.
- **JSON and CSV export** of the filtered, sorted result set.
- **No backend, no account, no build step** for the viewer; the app is HTML + CSS + vanilla JavaScript.

## Dataset

Each record in `intel-data.json` carries: `id`, `name`, `aliases`, `origin`, `type`, `sophistication`, `incidents`, `status`, `firstSeen`, `targets`, `summary`, `notable`, `lastSeen`, `lastSeenPrecision` and `sources`.

- Severity, status, targets and notable campaigns reflect open-source reporting through December 2026.
- Incident counts are tracked/observed figures, not exhaustive victim totals. For ransomware and extortion operations they follow one public breach tracker and are re-checked each month; other actor classes are analyst tallies.
- `lastSeenPrecision` is `verified` only when reporting supports a month-level date; year-only dates are marked `estimated`.
- Citations are rechecked monthly. Ten Brandefense source URLs that stopped resolving were removed on 30 December 2026, leaving 2,116 citations across 1,796 unique URLs; every profile still carries primary reporting.

## Monthly refresh pipeline

The refresh chain is month-agnostic. Each month gets a folder under `tools/months/<YYYY-MM>/` with a `config.json` (input files, tracker skip/manual maps and the dead-URL ledger) and a `copy.json` (page copy with placeholders such as `{N}`, `{INC}`, `{TYPES}`, `{ORIGINS}` and `{WITH_SRC}`). `tools/current_month.json` points at the active month. The December 2026 inputs live in `tools/*_dec2026.json` and `tools/months/2026-12/`; `docs/REFRESH-2026-12.md` documents the round.

```bash
python tools/monthly_refresh.py --month 2026-12   # research patch -> tracker refresh -> dead-URL prune -> page copy -> validate, twice for idempotence
python tools/validate_month.py --month 2026-12    # month-aware quality gate for intel-data.json and page copy
python tools/render_check_dec2026.py              # optional headless-Chrome DOM render gate
python tools/audit_source_urls.py                 # re-check every cited URL (network, slow)
python tools/prune_dead_sources.py                # prune URLs confirmed dead by the audit and update the ledger
```

To start a new month, copy `tools/months/_template/` to `tools/months/<YYYY-MM>/`, add `new_actors.json`, `updates_existing.json` and `tracker_evidence.json`, write the month's `copy.json`, update `tools/current_month.json`, and run `monthly_refresh.py --month <YYYY-MM>`. The December-only scripts such as `run_december_refresh.py` and `validate_dec2026.py` are kept for history only; do not re-run them over current data.

A separate monthly `Link check` workflow runs `scripts/link_check.py` against owned URLs and every cited source URL. Hard 404/410/451 responses fail the check; bot blocks, rate limits and timeouts are reported as blocked or unverified.

## Run locally and test

```bash
python -m http.server 8000     # open http://127.0.0.1:8000/
python scripts/check.py        # data + page checks and tools/validate_month.py
```

GitHub Actions runs the same checks on every push and pull request (`.github/workflows/ci.yml`).

## License and data notes

Code is MIT-licensed (see [LICENSE](LICENSE)). The records compile publicly reported research and link to their sources; check each linked report for its own terms. Built by [Joseph Shenouda](https://www.shenouda.nl/).
