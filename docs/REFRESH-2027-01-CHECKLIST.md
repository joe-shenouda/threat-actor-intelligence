# January 2027 refresh checklist

This checklist is the starting point for the next monthly edition. It is intentionally not applied to the live page on 30 December 2026: January 2027 research and events do not exist yet.

## Inputs to collect in January 2027

1. `tools/months/2027-01/new_actors.json`: only genuinely new operations with at least one primary cited source, a month-level or year-only `lastSeen` no later than Jan 2027, and no placeholder summaries.
2. `tools/months/2027-01/updates_existing.json`: dated changes keyed by the exact existing actor name, including new sources and notable events.
3. `tools/months/2027-01/tracker_evidence.json`: refreshed public breach-tracker rows; copy the skip/manual maps from the 2026-12 config only where still needed.
4. `tools/months/2027-01/copy.json`: replace every DRAFT sentence with verified January 2027 copy, keep `cutoff_short` at `Jan-2027` and `previous_cutoff_short` at `Dec-2026`.

## Gates before activating the month

- Confirm no future date appears in `new_actors.json`, `updates_existing.json` or `copy.json`.
- Review `tools/dead_urls.json` after the monthly link check and add newly confirmed dead URLs before running the pipeline.
- Set `"draft": false` in `tools/months/2027-01/config.json`, or pass `--allow-draft` only for a dry run in a temporary copy.
- Update `tools/current_month.json` to `2027-01`.
- Run `python tools/monthly_refresh.py --month 2027-01`. It must pass twice byte-identically and finish with `tools/validate_month.py` green.
- Refresh MITRE ATT&CK enrichment from the then-current official `attack-stix-data` commit and run `node --check` on the inline script after rebuilding the page.
- Generate a new two-snapshot change report against the 30 December 2026 snapshot and publish it under `docs/`.
- Update `README.md`, the project page, `screenshot.png` and the live deployment, then verify the live page through the Cloudflare edge.

## Current state until that work is done

`tools/current_month.json` stays at `2026-12`; the page remains the December 2026 Refresh with the 30 December 2026 year-end source audit and ATT&CK enrichment. `monthly_refresh.py` refuses this draft folder unless `--allow-draft` is passed.
