# November 2026 refresh — runbook

Everything in this file is hard-won knowledge about running the Threat Actor
Intelligence Platform refresh. Read it before changing anything in `tools/`.

## The project

| Item | Value |
|---|---|
| Project root | `C:\Users\SKIKK\Downloads\Vice Coding\Threat Actor` |
| Data | `intel-data.json` — a flat JSON **list** of actor records |
| Viewer | `index.html` — static page, fetches `intel-data.json` at runtime |
| Live site | `https://www.shenouda.nl/threat-actor/` (DreamHost shared hosting) |
| Delivery | LinkedIn post: `linkedin-caption-nov2026.txt` + `linkedin-post-nov2026-9x16.png` |

The live site is **not** published from this tooling — there is no saved FTP
credential and no website node on the Space drive, so the upload is a manual
step. Two files have to reach the server:

```
index.html      ->  public_html/threat-actor/index.html
intel-data.json ->  public_html/threat-actor/intel-data.json
```

`tools/deploy_dreamhost.py` does it once the credentials are in the
environment (`SHENOUDA_FTP_HOST`, `SHENOUDA_FTP_USER`, `SHENOUDA_FTP_PASS`,
optional `SHENOUDA_FTP_DIR`) and then verifies the result by fetching both
files back and comparing digests. `--check` verifies without uploading.

Always `curl.exe --ssl-no-revoke` to read the live files back
(`Invoke-WebRequest` is blocked by socket policy) and diff them against the
local copy before and after an upload.

## What the November round changed

| | Before (Oct 2026) | After (Nov 2026) |
|---|---|---|
| Records | 779 | **740** (+7 new, −44 duplicates merged, −2 non-actors removed) |
| Logged incidents | 5,851 | **28,277** |
| Profiles with a real summary | 344 | **740** (0 placeholders) |
| Profiles with target sectors | 72 | **740** |
| Profiles with a first-seen date | 210 | **740** |
| Profiles with a primary citation | 0 | **740** |
| Verified last-seen dates | 205 | **400** |
| Generic "Tracked" status | 707 | **86** |
| Origins / actor types | 43 / 13 | 44 / 13 |
| Unique URLs cited | ~1,600 | **1,680** (1,992 citations across 740 profiles) |
| Cited URLs that no longer resolve | unknown | **0** — 33 gone URLs found and pruned, 4 substituted |

### The tracker-ownership defect

Four operations were tracked twice under two vendor names, and **both copies
carried the same tracker row**, so their incident counts were added twice and the
headline figure was inflated by 3,595:

| Duplicate pair | Tracker row | Count counted twice |
|---|---|---|
| Gold Sahara / **Akira** | `akira` | 1,681 |
| Recess Spider / **Play** | `play` | 1,359 |
| Dispossessor / **Brain Spider** | `dispossessor` | 344 |
| DEV-0569 / **BlackSuit** | `royal` | 211 |

Each pairing is corroborated by the vendor that owns the name: GOLD SAHARA is
Secureworks' label for Akira (also PUNK SPIDER, Howling Scorpius, Storm-1567);
CrowdStrike's own adversary profile says RECESS SPIDER "develops and privately
operates PLAY ransomware"; CrowdStrike lists Dispossessor among Brain Spider's
community identifiers; and Microsoft and Malpedia both describe DEV-0569 /
Storm-0569 as the operator cluster behind Royal and its BlackSuit rebrand.

The fix is structural rather than a one-off correction:
`tools/align_tracker_citations.py` makes the tracker citation set **derived, not
accumulated** — every tracker row is resolved to exactly one record, the owning
record gets the row's count and date, and every mis-owned citation is removed.
`tools/tracker_map.py` holds the single slug-to-record map that both the
tracker refresh and the alignment pass use, and the validator fails if a row is
ever cited by two records or if a record's count disagrees with the row it
cites.

The September 2026 refresh had added a batch of actor records that were never
checked against a primary source. Verifying them found three classes of defect,
all fixed in `tools/apply_corrections.py`:

* **Two records were not actors.** "Colt" is Colt Technology Services, a
  Warlock victim; "Insula Group" is a Victorian IT services company hit by
  BianLian. Both were victim company names mistaken for ransomware families.
  Both records were removed.
* **Two records duplicated an existing actor.** MISSION2025 is Cyfirma's name
  for APT41; Silent Lynx is the Kazakhstan cluster also tracked as YoroTrooper
  (UAT-6275 / TAG-193). Both were merged into the primary record.
* **The rest described the right group with the wrong details** — STAC4749 was
  attributed to IBM X-Force when it is Sophos (Teams vishing into Chaos);
  GXC Team was described as a ransomware crew when it is a fraud-tool operation;
  Water Curupira and Lone None had the wrong origin; Ghost (Cring) is
  China-nexus per the CISA/FBI joint advisory, not Russian. Nine profiles were
  rewritten with sources.

## Record schema

```json
{
  "id": "Qilin-6",
  "name": "Qilin",
  "aliases": ["Qilin", "Qilin Ransomware"],
  "origin": "Russia",
  "type": "Ransomware Gang",
  "sophistication": "High",
  "incidents": 2561,
  "status": "Highly Active",
  "firstSeen": "Jul 2022",
  "targets": "Manufacturing, industrial, engineering and healthcare organisations, US-weighted",
  "summary": "45-120 word factual profile",
  "notable": ["3-6 specific, dated bullets"],
  "lastSeen": "Nov 2026",
  "lastSeenPrecision": "verified",
  "sources": ["https://..."]
}
```

`sources` is the November addition: every profile links the reporting it was
built from, and the viewer renders them in the detail modal. A **primary**
citation is any source that is not one of the platform's own scoped-search
pivots; the validator requires at least one primary citation per record.

Controlled vocabularies are enforced by `tools/validate_nov2026.py`:
sophistication, status, lastSeenPrecision, type and origin. The origin list is
generated from the data, so adding a new origin means regenerating
`VALID_ORIGIN` in that validator and adding it to the canonicalisation maps.

## The pipeline

`tools/run_november_refresh.py` runs the whole chain in the only order that is
safe:

1. `apply_research_nov2026.py` - merge every research patch in
   `tools/research_nov2026/` (agent patches and knowledge fallbacks)
2. `add_profiles_nov2026.py` - add new operations, apply hand-written fixes
3. `apply_corrections.py` - remove non-actors, merge duplicates, rewrite
   the profiles that were never verified against a source
4. `dedupe_nov2026.py` - merge duplicate profiles, normalise the schema
5. `resolve_alias_collisions.py` - merge same-operation profiles, reassign aliases
6. `refresh_nov2026_tracker.py` - re-base ransomware counts on the tracker
7. `align_tracker_citations.py` - derive the tracker citation set: one row,
   one operation, one count
8. `complete_nov2026.py` - derive first-seen dates, add pivots, clamp dates
9. `update_nov2026_content.py` - rewrite the viewer copy from live figures
10. `refresh_page_figures.py` - rewrite the footer figures from live figures
11. `audit_source_urls.py` - fetch every cited URL and record what resolved
12. `prune_dead_sources.py` - drop citation URLs that no longer resolve
13. `make_caption_nov2026.py` - regenerate the LinkedIn caption
14. `make_post_image_nov2026.py` - regenerate the poster and publish it

`validate_nov2026.py` runs after the chain as the quality gate.

Run it from the project root:

```
cd "C:\Users\SKIKK\Downloads\Vice Coding\Threat Actor"
python tools\run_november_refresh.py
```

It prints a second full pass and fails if that pass changed anything.

### Verifying it without touching the project

```
python tools\run_november_refresh.py --check
```

Copies the project into a throwaway directory, runs the whole chain twice
there, and proves that the chain converges on a byte-identical dataset that
also equals the shipped one. **The project directory is never written to**, so
this is safe to run against a checkout that must not be modified — and it is the
way to check idempotence independently rather than taking the pipeline's own
word for it.

### Why the order is fixed

**Merges run before the tracker steps.** A tracker row is re-based onto the
final record set, so a row that belonged to a record which has since been
merged away lands on the record that absorbed it. The alignment pass then makes
the tracker citation set derived rather than accumulated.

Research patches use **union** semantics for `notable`, `aliases` and
`sources`, so no researched bullet is ever lost regardless of order — but the
tracker pass appends one citation bullet, so it must run *after* the research
pass, the collision resolver must run *after* both so it merges fully enriched
records rather than empty shells, and the URL audit and the dead-citation
pruner must run *after* every step that can write a citation, because the
union would otherwise put the dead URLs back.

### Dead citations need three guards, not one

The pruner used to trust the stored audit file. Three things now make it safe:

* the audit runs as step 11, immediately before the pruner, so the file it
  reads is never stale;
* every URL the audit did not cover is fetched live inside the pruner, so a
  stale audit file cannot let a dead citation through;
* the URLs confirmed gone are kept in `tools/dead_urls.json`, and that ledger
  is added to the dead set on every run, so one flaky HTTP response cannot make
  two passes of the chain disagree.

A replacement URL is fetched before it is accepted, so the substitution map
cannot trade one dead citation for another, and the pruner aborts rather than
ship a record with no primary citation.

### The caption must not claim the site is live when it is not

`make_caption_nov2026.py` compares the shipped dataset with what the live site
actually serves. If they match, the opening line says the refresh *is live*;
if they do not — because the upload has not happened yet — it says the refresh
is *built, verified and ready*. Re-run the caption script after publishing to
move the wording on.

### One owner per block of the page

`update_nov2026_content.py` owns the hero banner, the what's-new badge, the
hero badge and the meta descriptions. `refresh_page_figures.py` owns the
footer figures. Two scripts rewriting the same block is how the hero paragraph
was mangled once — do not give the hero to both.

### Starting a new round

The caption's merge count comes from `tools/merge_ledger.json`, which every
merging step writes to - there is no hand-kept counter to drift out of step.
Reset it at the start of a round:

```
del tools\merge_ledger.json
```

## Verification receipt

  `python tools/make_verification_receipt.py`

Writes `VERIFICATION-RECEIPT.txt`: the SHA-256 and timestamp of every
shipped file, the headline figures recomputed from the dataset, and the answers to
the review questions - all computed from the files on disk at that moment. It is a
point-in-time artefact, so regenerate it after any change: a receipt whose digests
do not match the shipped files is the signal that the build moved on without it.
## Audits (read-only)

| Script | What it proves |
|---|---|
| `tools/audit_tracker_evidence.py` | Re-fetches every tracker page live and compares name, incident count and last-activity date against the stored evidence. Currently: 67 of 67 rows match, zero drift. |
| `tools/audit_source_urls.py` | Fetches every unique source URL in the dataset and classifies it. Currently 1,713 unique: 1,560 resolve, 110 block a bare request (paywall / auth / rate limit), 10 are soft failures, 33 are genuinely gone — and those 33 are pruned by the next step, leaving 0 dead citations in the shipped dataset. Writes `tools/audit_source_urls.json`. |
| `tools/render_check_nov2026.py` | Drives the live DOM in headless Chrome over HTTP and asserts every DOM figure, the filters, the chart delegation, the modal sources and the focus ring. |

The URL audit distinguishes **404 (the page is gone — prune it)** from **401 /
402 / 409 / 202 / 500 (the page exists but will not serve a bare request — keep
it)**. Pruning on the second kind would throw away valid citations.

## Non-negotiables

- **Every edit script must be idempotent.** Check the "after" text first, not
  the "before" text. Eight replacements in `update_nov2026_html.py` kept the
  old text as a prefix of the new text, so an old-first check re-applied them on
  every run and the file grew 53 KB -> 57 KB -> 60 KB. The fix is a
  `new in html` check first plus a self-check gate that runs the whole
  replacement list over its own output and aborts if a second pass would change
  anything.
- **Content scripts must be marker-based, not value-based.** The November
  content pass originally compared exact old/new strings; as soon as a count
  changed, the anchors stopped matching and the script aborted. It now anchors
  on stable markers (`<meta name="description" content="`) and rewrites the
  value from the data, so it can be re-run at any time.
- **A figure quoted on the page is a gate, not decoration.** The first version
  of the footer block was inserted once and never refreshed, so the page kept
  quoting "276 of 786 actors carry cited sources" long after the dataset had
  moved on — and the idempotence check passed, because the file was perfectly
  stable. `validate_nov2026.py` now parses the figures out of `index.html`
  and fails if they disagree with the dataset.
- **A citation is a claim, so it must resolve.** A URL that 404s is worse than
  no URL, because it looks like evidence. `prune_dead_sources.py` removes
  them and the validator fails if a known-dead URL comes back.
- **Do not invent a URL format.** ATT&CK and Malpedia have **no** working
  `/search/?q=` endpoint (both 404). The platform's pivots are scoped Google
  searches instead; group and actor deep links (`attack.mitre.org/groups/G0125/`,
  `malpedia.caad.fkie.fraunhofer.de/actor/silk_typhoon`) do work.
- **Write to `.tmp` then `os.replace`**, never straight to the working file.
- **Never run the old October scripts again.** `tools/dedupe.py`,
  `tools/update_oct2026.py` and `tools/fix_hygiene.py` are destructive and
  not idempotent. `tools/update_html.py` aborts when a fragment is missing,
  which is correct behaviour but means it cannot be re-run.
- **The validator is the gate, not a report.** `validate_nov2026.py` fails on
  placeholder summaries, missing targets/firstSeen/sources, a record with no
  primary citation, a citation that no longer resolves, future dates,
  `firstSeen` after `lastSeen`, `verified` precision on a year-only date,
  duplicate names, alias collisions, taxonomy drift, boilerplate bullets, and
  any figure on the page that the dataset does not support.
- **Scripts must be path-independent.** Use `os.path.dirname(__file__)` and
  `os.chdir(ROOT)`; the session's working directory is a scratch folder, and
  a script that reads `intel-data.json` relative to the cwd will silently
  operate on the wrong copy.
- **Anchor on the element, not on the first match of a substring.**
  `refresh_page_figures.py` once searched for the first `<strong>` after the
  string "hero-banner", which matched the CSS class rather than the markup and
  then rewrote the what's-new badge instead of the hero. Anchor on
  `<div class="hero-banner">` first, then on the element inside it.

## One command to check the whole thing

```
python tools\evidence_pack.py
```

Prints the evidence for every review question against the live build, and proves
the gates actually fire by feeding the validator deliberately broken copies in
throwaway directories (a stale page figure, a reinstated dead citation). It
never writes to the project.

Current output: page figure matches the dataset, no unsupported superlatives,
0 of 1,713 audited URLs gone-and-still-cited, 740 of 740 records with a
primary citation, 67 of 67 tracker rows re-derived live with zero drift, and
the pipeline idempotent under a read-only `--check` run.

## Dates that are only a year

160 of the 740 records carry a year-only last-seen date (`2019`, not
`Mar 2019`). The public record supports the year but no month for those
operations, so the date is stored as the year and marked `estimated`; the
validator fails any year-only date that claims `verified` precision. The
validator prints the count as a warning so the gap stays visible instead of
being quietly filled in with an invented month.

## Research sources used

- **GalaxyWarden** breach tracker (`tools/tracker_evidence_nov2026.json`) —
  the incident counts and last-activity dates for every ransomware operation it
  covers. This is the single source the ransomware rows are aligned to.
- **ATLAS** (Brandefense) ransomware intelligence — corroboration and victim
  shares. A superlative about "most active" must name its metric and its
  source: ATLAS ranks N0n first by *confirmed victims over 30 days*, while
  LockBit leads on *incident count*.
- **ransomware.live** `/v2/groups` — 430 groups with leak-site liveness,
  ATT&CK technique lists and descriptions.
- **CISA / FBI / NSA joint advisories**, **MITRE ATT&CK**, **ESET APT Activity
  Report**, **Cyfirma**, **Sophos**, **Recorded Future**, **Kaspersky**,
  **Trend Micro** and vendor advisories — per-actor provenance, recorded per
  record in `sources` and in `tools/evidence_nov2026.json`.

## Viewer quirks worth knowing

- The card badge and the "recent activity" chip are driven by
  `LATEST_SCORE`, computed from the newest activity actually present in the
  dataset — a hardcoded year silently breaks the next year.
- `escapeHtml()` escapes `&`, `<` and `>` but **not quotes**. It must never
  be used inside an attribute or a JS string. `escapeAttr()` exists for that.
- Chart rows are wired by event delegation (`tr[data-origin]`), never by an
  inline `onclick`, because an origin name containing a quote breaks the
  generated JavaScript.
- `ring:` is not a CSS property. It was in the focus rule next to
  `outline: none`, which together removed the focus indicator entirely.
- The quick-filter chips drive the visible dropdowns, so the user can always
  see and clear what is applied.
- A probe that searches the page for a literal string will match its own
  source. Use a selector instead (e.g. `tr[onclick]`) when asserting that an
  inline handler is gone.

## Headless Chrome

Poster and screenshot work needs the window/PNG calibration dance: Chrome's
`--window-size` is not the viewport, it subtracts window chrome. The poster
builder renders progressively taller windows until the painted area covers the
full 1920 px canvas, then crops. Verify the final PNG is exactly 1080x1920
before shipping it. Give the screenshot subprocess a generous timeout (420 s) —
a 1.4 MB data file makes the page load noticeably slower than the old build.
