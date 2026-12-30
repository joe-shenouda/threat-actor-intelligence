Verification report - Threat Actor Intelligence Platform, December 2026 refresh
==============================================================================

Generated 19 December 2026 by tools/make_verification_dec2026.py.
Re-run it at any time:  python tools/make_verification_dec2026.py

THE SHIPPED BUILD
------------------------------------------------------------------------------
  records                    : 766  (pre-December: 740)
  logged incidents           : 33,352  (pre-December: 28,277, delta +5,075)
  actor types / origins      : 13 / 44
  active groups              : 284  (pre-December: 267)
  high sophistication        : 281
  verified last-seen dates   : 427  (pre-December: 400)
  profiles with sources      : 766 of 766
  unique cited URLs          : 1806  (pre-December: 1680, new: 129, dropped: 3)
  total citations            : 2126  (pre-December: 1992)
  records last active Dec 2026: 32

WHAT THE DECEMBER REFRESH CHANGED
------------------------------------------------------------------------------
  1. Tracker sweep: 98 GalaxyWarden tracker pages fetched on 19 December 2026;
     93 rows mapped to records, 26 existing profiles re-based (new counts and/or
     saw later last-seen dates), 22 new operations linked to the tracker.
     Skipped on purpose: leakeddata (SilentRansomGroup's LeakedData DLS), babuk2
     (impersonation blog), meow and hive (stored profiles cite a more recent source).
     Re-based existing profiles: Akira, Anubis, Aurora, Bavacai, Brain Cipher, Cl0p, DeadLock, Everest, Inc Ransom, Insomnia, Interlock, LockBit, M3Rx, Monti Gang, N0n, NightSpire, Payload, PixelLeaks, Play, Qilin, RansomHouse, Rhysida, Riddle Spider, SafePay, SilentRansomGroup, The Gentlemen.

  2. Twenty-six new operations added: 22 from the tracker sweep plus WhiteArmor,
     The Cabal, Emperador and Contracon from December reporting.
     2027 Dataleaks, APT73, Arcus Media, Cloak, Coinbase Cartel, DevMan, Dire Wolf, FunkSec, Genesis, Malas, MedusaLocker, Nova, PayoutsKing, Pear, Pysa, RagnarLocker, Raworld, Sarcoma, Snatch, Space Bears, Storm, Stormous, WhiteArmor, The Cabal, Emperador, Contracon.

  3. Fifteen existing profiles enriched or corrected from December reporting:
     Akira, Chaos, Qilin, The Gentlemen, N0n, Inc Ransom, Lynx, Evasive Panda, Cyber Av3ngers, 8BASE, SilentRansomGroup, KryBit, Bavacai, Monti Gang, Riddle Spider.

  4. Status changes: Akira Highly Active -> Disrupted; Chaos Active -> Disrupted.

  5. Headline December reporting folded in:
     - Akira: Operation Dystopia (9/14 Dec), arrest in Romania, 300+ servers/domains,
       EUR 3m+ seized, 12,000+ victims worldwide, ~USD 400m paid by US victims.
     - Chaos: Operation Checkmate, leak sites seized, four arrests in Ukraine,
       670+ victims, link to BlackSuit and Royal confirmed.
     - Qilin: 2,643 incidents, Uwharrie Capital claim (18 Dec), Synnovis arrest link.
     - The Gentlemen: NVIDIA listing (18 Nov) and 8 Dec escalation; Contracon link.
     - N0n: 762 incidents (+300), Accenture and Amazon claims (17 Dec).
     - Inc Ransom / Lynx: 8-Digits Team affiliate extradited from Italy (17 Nov).
     - Evasive Panda / StormBamboo: Volexity Nepal-Tibet flood-lure campaign (10 Dec).
     - Cyber Av3ngers / Shahid Kaveh: EU sanctions (14 Dec).
     - 8BASE: Swiss indictment of two Russian nationals (17 Dec).
     - SilentRansomGroup: LeakedData leak-site brand, still active in December.
     - Bavacai: 28 -> 292 incidents; Monti Gang: 2 -> 110; Riddle Spider: 1 -> 146.

PAGE CHANGES (layout unchanged, content only)
------------------------------------------------------------------------------
  Dec 2026 dated notices ('December 2026 Refresh') in page : 1 (hero banner only)
  status pill carries an update date                       : no
  what's-new box carries an update date                    : no
  reporting cutoff                                         : Dec-2026 (2 mentions)
  hero quote matches dataset                               : 766 actors, 33,352 incidents

AUDITS AND CHECKS RUN
------------------------------------------------------------------------------
  validator (tools/validate_dec2026.py)      : exit 0  no content or schema errors
  idempotence (tools/run_december_refresh.py): exit 0  PASS (second pass byte-identical)
  render check (tools/render_check_dec2026.py): ALL RENDER CHECKS PASSED on the shipped files
     (DOM vs dataset, filters, chart delegation, modal sources, single dated notice,
     MedusaLocker searchable with sources, Akira status Disrupted, focus ring).
  source URL audit (tools/audit_source_urls.py): 1844 unique URLs checked; 1674 resolving,
     115 blocked/rate-limited, 18 soft failures, 37 not resolving. That run covered
     1,844 URLs including five later removed: two new-URL 404s and three pre-existing
     dead citations still in the dataset. All five were removed, leaving 1806 unique
     cited URLs, none of them dead.
  live site through Cloudflare              : both files byte-identical to the local build

FILES
------------------------------------------------------------------------------
  index.html                   61840 bytes  sha256 c71330ff3c06a4af907c2d4030918809a56e59f480c8c0b566e01be5263dc34c  (2026-12-19 15:01:45)
  intel-data.json            1491870 bytes  sha256 587c516c173778f8dcdb2c75adeb9ccbe26b92e2f5512f6d5076e06ec8700d23  (2026-12-19 15:01:45)
  Backups of the pre-December state: index.backup-dec2026.html, intel-data.backup-dec2026.json

