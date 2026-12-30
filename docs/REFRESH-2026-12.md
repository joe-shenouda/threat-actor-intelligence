# December 2026 refresh — runbook

Round notes for the December 2026 update of the Threat Actor Intelligence
Platform. Reads on top of `RUNBOOK-NOVEMBER-2026.md`; the November scripts are
kept unchanged and **must not be re-run** — they would restore November counts
(Akira 1,681 instead of 1,703) and November page copy.

| | Before (Nov 2026) | After (Dec 2026) |
|---|---|---|
| Records | 740 | **766** (+26) |
| Logged incidents | 28,277 | **33,352** (+5,075) |
| Verified last-seen dates | 400 | **427** |
| Active groups | 267 | **284** |
| High sophistication | 280 | **281** |
| Actor types / origins | 13 / 44 | 13 / 44 |
| Profiles with cited sources | 740 / 740 | 766 / 766 |
| Unique cited URLs | 1,680 | **1,806** (129 new, 3 dead pruned) |
| Total citations | 1,992 | **2,126** |

## What changed

* **Tracker sweep.** `tools/gw_sweep_dec2026.json` holds 98 GalaxyWarden tracker
  pages fetched on 19 December 2026 (67 November rows + 31 slugs from the tracker
  index). `tools/tracker_evidence_dec2026.json` is the cleaned version used by
  `tools/dec2026_tracker_refresh.py`. 93 rows map to records; 26 existing
  profiles were re-based and 22 new tracker operations added.
* **Deliberate skips.** `leakeddata` is SilentRansomGroup's LeakedData DLS (same
  operation as the `silentransomgroup` row — counting both would double-count);
  `babuk2` is an impersonation blog; `meow` and `hive` were left alone because
  their stored profiles cite a more recent source for activity dates.
  `gunra` / `gunraransomware` are two rows for one operation: the higher count wins.
* **New operations (26).** 22 tracker-linked: 2027 Dataleaks, APT73, Arcus Media,
  Cloak, Coinbase Cartel, DevMan, Dire Wolf, FunkSec, Genesis, Malas,
  MedusaLocker, Nova, PayoutsKing, Pear, Pysa, RagnarLocker, Raworld, Sarcoma,
  Snatch, Space Bears, Storm, Stormous. 4 from December reporting: WhiteArmor,
  The Cabal, Emperador, Contracon. Profiles live in `tools/new_actors_dec2026.json`.
* **Existing profiles patched (15).** `tools/updates_existing_dec2026.json`:
  Akira, Chaos, Qilin, The Gentlemen, N0n, Inc Ransom, Lynx, Evasive Panda,
  Cyber Av3ngers, 8BASE, SilentRansomGroup, KryBit, Bavacai, Monti Gang,
  Riddle Spider. Akira and Chaos are now **Disrupted**.
* **Page copy.** `tools/update_dec2026_content.py` rewrites the pill, what's-new
  box, hero banner, hero badges, meta descriptions and footer cutoff from the
  live dataset, and adds source labels for the new publishers.
* **One dated update notice.** The date lives only in the hero banner
  (`December 2026 Refresh`). The status pill (`Intel refreshed monthly`) and the
  what's-new box stay in place so the layout is unchanged, but carry no date.
  The validator and render check fail if a second dated notice appears.
* **Live footer preserved.** The live copy carries a related-links footer that
  the local copy lacked; the pre-December live `index.html` was copied into the
  project and backed up as `index.backup-dec2026.html` before editing.

## Pipeline

Run from the project root:

```
python tools\run_december_refresh.py
```

It runs `apply_dec2026_research.py` → `dec2026_tracker_refresh.py` →
`update_dec2026_content.py` → `validate_dec2026.py`, then runs the chain a
second time and fails if the data or page changes (idempotence gate).

Other commands:

```
python tools\render_check_dec2026.py        # headless Chrome DOM render gate
python tools\audit_source_urls.py           # every cited URL (takes ~12 minutes)
python tools\validate_dec2026.py            # quality gate
python tools\deploy_sftp_dec2026.py         # SFTP upload + remote SHA-256 check
python tools\make_verification_dec2026.py   # VERIFICATION-2026-12-19.md + receipt
```

## Publishing

`deploy_sftp_dec2026.py` uses the saved FileZilla SFTP login (same source as
`canonical-audit.py`) and uploads `index.html` and `intel-data.json` atomically to
`/home/shenouda/shenouda.nl/threat-actor/`, then updates the actor count in
`llms.txt` (740 → 766) and compares remote SHA-256 with the local files. The
live site through Cloudflare matched the local build immediately after upload.

## Viewing rule

The viewer loads `intel-data.json` at runtime and derives every figure from it.
The hero paragraph and footer figures are the only hand-written numbers; the
validator checks that the hero (`N threat actors ... types ... origins ... tracked
incidents`) and the footer (`N of N actors currently carry cited sources`) match
the dataset exactly.
