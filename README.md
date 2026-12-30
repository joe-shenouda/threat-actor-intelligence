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
| Citations / unique cited URLs | 2,126 / 1,806 |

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

## Monthly refresh pipeline

The `tools/` folder contains the December 2026 refresh pipeline and its data inputs; `docs/REFRESH-2026-12.md` documents the round.

```bash
python tools/run_december_refresh.py   # apply research -> tracker refresh -> page update -> validate, twice for idempotence
python tools/validate_dec2026.py       # quality gate for intel-data.json and page copy
python tools/render_check_dec2026.py   # optional headless-Chrome DOM render gate
python tools/audit_source_urls.py      # re-check every cited URL (network, slow)
```

Older month scripts are kept for history only; do not re-run them over current data (they would restore earlier counts).

## Run locally and test

```bash
python -m http.server 8000     # open http://127.0.0.1:8000/
python scripts/check.py        # data + page checks and tools/validate_dec2026.py
```

GitHub Actions runs the same checks on every push and pull request (`.github/workflows/ci.yml`).

## License and data notes

Code is MIT-licensed (see [LICENSE](LICENSE)). The records compile publicly reported research and link to their sources; check each linked report for its own terms. Built by [Joseph Shenouda](https://www.shenouda.nl/).
