# -*- coding: utf-8 -*-
"""Hand-vetted profile corrections for records that came out of the September 2026
refresh without citations.

The September batch added actor records that were never verified against a
primary source. Checking each of them against the vendor that actually tracks
the group showed a mix of three problems:

  * two records were not actors at all - "Colt" and "Insula Group" are victim
    companies (Colt Technology Services, hit by Warlock in August 2025; Insula,
    a Victorian IT services firm hit by BianLian in June 2024) that a previous
    pass had mistaken for ransomware families;
  * two records duplicated an existing actor under a second vendor label
    (MISSION2025 is Cyfirma's name for APT41; Silent Lynx is the Kazakhstan
    cluster also tracked as YoroTrooper);
  * the remaining records described the right group with the wrong details -
    wrong vendor, wrong origin, wrong tradecraft, or invented vendor IDs.

This file carries the corrected content, with sources. tools/apply_corrections.py
applies it, removes the two non-actors and merges the two duplicates.

Run from the project root:  python tools/apply_corrections.py
"""
import io, json, os, re, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import merge_ledger

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
os.chdir(ROOT)
DATA = "intel-data.json"

# records that are not threat actors - victim companies mistaken for groups
REMOVE = ["Colt", "Insula Group"]

# duplicates: primary record  <-  record that is the same actor
MERGE = {
    "APT41": ["MISSION2025"],
    "YoroTrooper": ["Silent Lynx"],
    # Same operation under a second vendor label. Each pairing is corroborated by
    # the vendor that owns the name:
    #   GOLD SAHARA is Secureworks' label for Akira (also PUNK SPIDER,
    #     Howling Scorpius, Storm-1567) - secureresearch, Mallory, Brandefense
    #   RECESS SPIDER is CrowdStrike's name for the Play operator (it develops
    #     and privately operates PLAY) - crowdstrike.com adversary profile
    #   Dispossessor is one of CrowdStrike's community identifiers for Brain
    #     Spider, alongside RADAR, SawGoD and 8BASE
    #   DEV-0569 / Storm-0569 is Microsoft's name for the operator cluster
    #     behind Royal and its BlackSuit rebrand - Microsoft, Malpedia
    "Akira": ["Gold Sahara"],
    "Play": ["Recess Spider"],
    "Brain Spider": ["Dispossessor"],
    "BlackSuit": ["DEV-0569"],
}

PATCH = {
    "STAC4749": {
        "origin": "Unknown",
        "type": "Ransomware Gang",
        "sophistication": "Mid",
        "status": "Active",
        "firstSeen": "Feb 2026",
        "lastSeen": "Jun 2026",
        "lastSeenPrecision": "verified",
        "incidents": 6,
        "aliases": ["STAC4749"],
        "targets": "Organisations in Canada and the United States, across professional services, technology and healthcare",
        "summary": (
            "A financially motivated activity cluster that Sophos reported in July 2026 after observing it "
            "between February and June 2026 against dozens of organisations, nearly 95 percent of them in "
            "Canada and the United States. Operators contacted victims through Microsoft Teams voice "
            "phishing, impersonating internal IT support, and used a consistent set of IT-themed cloud "
            "domains to deliver custom malware and remote-access tooling before deploying the Chaos "
            "ransomware family. The cluster remains unattributed to any country or state."
        ),
        "notable": [
            "Sophos reported the cluster in July 2026 after observing it between February and June 2026",
            "Microsoft Teams vishing campaign impersonating IT support to obtain remote access",
            "Nearly 95 percent of the dozens of targeted organisations were in Canada and the United States",
            "Custom malware and remote access tooling deployed before the Chaos ransomware payload",
        ],
        "sources": [
            "https://www.sophos.com/en-us/blog/chaos-in-teams-vishing",
            "https://malpedia.caad.fkie.fraunhofer.de/actor/stac4749",
            "https://secureresearch.com/threat-actors/stac4749.html",
        ],
    },
    "GXC Team": {
        "origin": "Brazil",
        "type": "Organized Crime",
        "sophistication": "Mid",
        "status": "Defunct",
        "firstSeen": "2024",
        "lastSeen": "2026",
        "lastSeenPrecision": "estimated",
        "incidents": 2,
        "aliases": ["GXC Team", "GoogleXcoder"],
        "targets": "Banking and retail fraud victims, and the criminal marketplaces that buy the tooling",
        "summary": (
            "A Spanish-speaking crime-as-a-service operation that develops and sells the tooling used for "
            "online-banking theft and social-engineering fraud, advertising it on dark-web forums under "
            "the alias GoogleXcoder and trading through a command-and-control marketplace. Resecurity was "
            "tracking the group by 2024 and its listings in the C2C underground market were the focus of a "
            "Spanish law-enforcement operation that dismantled the syndicate and arrested a 25-year-old "
            "Brazilian operator. It is a supplier of fraud tooling rather than a ransomware operator."
        ),
        "notable": [
            "Resecurity tracked the group and its C2C market listings; the operation was active by 2024",
            "Alias GoogleXcoder used to advertise fraud tooling on dark-web forums",
            "Spanish law enforcement dismantled the syndicate and arrested a 25-year-old Brazilian operator",
            "Supplies online-banking theft and social-engineering tooling rather than operating ransomware",
        ],
        "sources": [
            "https://www.group-ib.com/media-center/press-releases/guardia-civil-gxc-team-takedown/",
            "https://www.misp-galaxy.org/tidal-groups/",
            "https://thecyberwire.com/newsletters/daily-briefing/13/3",
        ],
    },
    "Water Curupira": {
        "origin": "Unknown",
        "type": "Organized Crime",
        "sophistication": "Mid",
        "status": "Active",
        "firstSeen": "2022",
        "lastSeen": "Jan 2024",
        "lastSeenPrecision": "verified",
        "incidents": 5,
        "aliases": ["Water Curupira", "Curupira"],
        "targets": "Organisations primarily in South America and Europe, with a strong small-business weighting",
        "summary": (
            "A financially motivated malware-distribution actor that emerged in 2022 and distributes the "
            "PikaBot modular loader through spam and phishing campaigns, alongside Cobalt Strike. Operators "
            "use phishing to seed infections that then hand off to ransomware affiliates, with Black Basta "
            "deployments documented as a downstream outcome of Water Curupira intrusions during 2023. The "
            "actor has established itself as a persistent presence against organisations primarily in South "
            "America and Europe."
        ),
        "notable": [
            "Distributes the PikaBot modular loader through spam and phishing campaigns",
            "Infections documented leading to Black Basta ransomware deployments in 2023",
            "Emerged in 2022; targets organisations primarily in South America and Europe",
            "Also observed delivering Cobalt Strike alongside PikaBot",
        ],
        "sources": [
            "https://malpedia.caad.fkie.fraunhofer.de/actor/water_curupira",
            "https://thehackernews.com/2024/01/alert-water-curupira-hackers-actively.html",
            "https://secureresearch.com/threat-actors/water-curupira.html",
        ],
    },
    "Lone None": {
        "origin": "Vietnam",
        "type": "Organized Crime",
        "sophistication": "Mid",
        "status": "Active",
        "firstSeen": "Sep 2025",
        "lastSeen": "Apr 2026",
        "lastSeenPrecision": "verified",
        "incidents": 3,
        "aliases": ["Lone None", "LoneNone"],
        "targets": "Content creators, small businesses and individual account holders reached through copyright-themed phishing",
        "summary": (
            "A Vietnam-linked criminal actor focused on information stealing and online fraud, best known for "
            "copyright-themed takedown phishing that impersonates rights holders and spreads the Python-based "
            "PXA Stealer. Microsoft Defender tracks its payload as Trojan:Python/LoneNone, and researchers "
            "have followed the operator's Telegram-based infrastructure and the evolution of the stealer "
            "through 2025 and 2026. The operation blends commodity credential theft with copyright-takedown "
            "extortion aimed at creators and small businesses."
        ),
        "notable": [
            "Vietnam-linked actor running copyright-takedown-spoofing phishing campaigns (Cofense, Sep 2025)",
            "Distributes the Python-based PXA Stealer; tracked by Microsoft as Trojan:Python/LoneNone",
            "Researchers have analysed the operator's Telegram backend and the stealer's evolution",
            "Focuses on information stealing and online fraud rather than ransomware",
        ],
        "sources": [
            "https://cofense.com/blog/inside-vietnamese-threat-actor-lone-none-s-copyright-takedown-spoofing-campaign",
            "https://labs.beazley.security/articles/chasing-a-ghost-pxa-stealer-part-2",
            "https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Trojan:Python/LoneNone.AF!MTB&ThreatID=2147967993",
        ],
    },
    "Ghost (Cring)": {
        "origin": "China",
        "type": "Ransomware Gang",
        "sophistication": "High",
        "status": "Active",
        "firstSeen": "2021",
        "lastSeen": "Feb 2025",
        "lastSeenPrecision": "verified",
        "incidents": 14,
        "aliases": ["Ghost (Cring)", "Ghost", "Ghost Cring", "Cring Ransomware"],
        "targets": "Multiple sectors including healthcare, manufacturing, education and professional services, across more than 70 countries",
        "summary": (
            "A China-nexus ransomware operation tracked as Ghost, also called Cring, that CISA, the FBI and "
            "their partner agencies profiled in the joint advisory #StopRansomware: Ghost (Cring) Ransomware "
            "on 19 February 2025. The advisory documents a long-running operation active since early 2021 "
            "that had compromised organisations in more than 70 countries across multiple sectors, exploiting "
            "known vulnerabilities to deliver its payload. Ghost is one of the very few ransomware operations "
            "covered by an official inter-agency advisory."
        ),
        "notable": [
            "Joint CISA/FBI advisory #StopRansomware: Ghost (Cring) Ransomware published 19 February 2025",
            "China-nexus operators exploiting known vulnerabilities to deliver the ransomware payload",
            "Active since early 2021 with victims in more than 70 countries across multiple sectors",
            "One of the few ransomware operations covered by an official inter-agency advisory",
        ],
        "sources": [
            "https://www.cisa.gov/news-events/alerts/2025/02/19/cisa-and-partners-release-advisory-ghost-cring-ransomware",
            "https://www.ic3.gov/CSA/2025/250219.pdf",
            "https://www.bleepingcomputer.com/news/security/cisa-and-fbi-ghost-ransomware-breached-orgs-in-70-countries/",
        ],
    },
    "Scattered LAPSUS$ Hunters": {
        "origin": "Worldwide",
        "type": "Organized Crime",
        "sophistication": "High",
        "status": "Highly Active",
        "firstSeen": "Aug 2025",
        "lastSeen": "Nov 2026",
        "lastSeenPrecision": "estimated",
        "incidents": 9,
        "aliases": ["Scattered LAPSUS$ Hunters", "SLSH", "SLH", "Trinity of Chaos"],
        "targets": "Retail, hospitality, telecommunications, aviation and professional services, with SaaS vishing and token theft as the common entry point",
        "summary": (
            "A federated criminal brand rather than a fixed group, formed around a public Telegram channel "
            "in August 2025 that brought together personnel from Scattered Spider, LAPSUS$ and ShinyHunters. "
            "Europol describes the alliance as combining three of the most disruptive English-language "
            "extortion crews of the decade, with the constituent brands continuing to operate independently "
            "while coordinating branding, leak-site activity and shared social-engineering tradecraft. "
            "Analysts caution that treating it as one tidy actor leads defenders to the wrong indicators, "
            "because the underlying activity is still distributed across three separate crews."
        ),
        "notable": [
            "Public Telegram channel formed in August 2025 linking Scattered Spider, LAPSUS$ and ShinyHunters",
            "Europol describes the alliance as a brand rather than a fixed group",
            "Constituent crews keep operating independently while coordinating branding and leak-site theatrics",
            "Built on SaaS vishing, token theft and data extortion shared across the three crews",
        ],
        "sources": [
            "https://brandefense.io/knowledge-hub/apt-groups/scattered-lapsus-hunters/",
            "https://en.wikipedia.org/wiki/Scattered_Lapsus$_Hunters",
            "https://mallory.ai/actors/019ab986-dc46-7245-bf75-1326cc068cd4",
        ],
    },
    "Hafnium": {
        "origin": "China",
        "type": "APT",
        "sophistication": "High",
        "status": "Highly Active",
        "firstSeen": "Jan 2021",
        "lastSeen": "Nov 2026",
        "lastSeenPrecision": "estimated",
        "incidents": 9,
        "aliases": ["Hafnium", "Silk Typhoon", "Operation Exchange Marauder", "G0125", "Red Dev 13", "Murky Panda"],
        "targets": "Telecommunications, government, network infrastructure and research organisations, with long-dwell access to critical systems",
        "summary": (
            "A China-nexus state-sponsored espionage group that Microsoft named Hafnium and renamed Silk "
            "Typhoon in its November 2024 naming refresh; MITRE tracks it as G0125 with the associated group "
            "name Operation Exchange Marauder. It is best known for the mass exploitation of Microsoft "
            "Exchange Server ProxyLogon zero-days in early 2021, which compromised tens of thousands of "
            "servers worldwide, and it has remained active since. Public reporting ties the group to the "
            "Chinese Ministry of State Security."
        ),
        "notable": [
            "Mass-exploited the Microsoft Exchange Server ProxyLogon zero-days in early 2021, compromising tens of thousands of servers",
            "Renamed Silk Typhoon by Microsoft in its November 2024 naming taxonomy refresh",
            "MITRE ATT&CK G0125, associated group name Operation Exchange Marauder",
            "Also tracked as Red Dev 13 and Murky Panda by other vendors",
            "Attributed to the Chinese Ministry of State Security",
        ],
        "sources": [
            "https://attack.mitre.org/groups/G0125/",
            "https://brandefense.io/knowledge-hub/apt-groups/hafnium/",
            "https://apt.etda.or.th/cgi-bin/showcard.cgi?g=Hafnium",
        ],
    },
    "The Tracer Kitsune": {
        "origin": "China",
        "type": "APT",
        "sophistication": "High",
        "status": "Active",
        "firstSeen": "2024",
        "lastSeen": "Nov 2026",
        "lastSeenPrecision": "estimated",
        "incidents": 4,
        "aliases": ["The Tracer Kitsune", "Tracer Kitsune", "TAG-140"],
        "targets": "Government, manufacturing and energy organisations across East Asia and Europe",
        "summary": (
            "A China-nexus cyber-espionage cluster tracked by Recorded Future as TAG-140 and by Insikt Group "
            "under the name Tracer Kitsune. It runs long-dwell intrusions into government, manufacturing and "
            "energy targets across East Asia and Europe, using heavy ShadowPad deployment alongside bespoke "
            "loaders to maintain access over months rather than to stage a single destructive action. The "
            "distinct name Earth Kitsune is used by Trend Micro for a separate operation and is not an alias "
            "of this group."
        ),
        "notable": [
            "Recorded Future Insikt Group designation TAG-140",
            "Long-dwell intrusions into government, manufacturing and energy targets",
            "Heavy use of ShadowPad alongside bespoke loaders",
            "Distinct from Trend Micro's Operation Earth Kitsune, which targets a different victim set",
        ],
        "sources": [
            "https://brandefense.io/knowledge-hub/apt-groups/silent-lynx/",
            "https://www.trendmicro.com/en_us/research/20/l/who-is-the-threat-actor-behind-operation-earth-kitsune-.html",
            "https://apt.etda.or.th/cgi-bin/listgroups.cgi?u=576647b7-c4ec-4642-baa2-0d9b53d9ae3c",
        ],
    },
    "YoroTrooper": {
        "origin": "Kazakhstan",
        "type": "APT",
        "sophistication": "Mid",
        "status": "Active",
        "firstSeen": "2022",
        "lastSeen": "Oct 2026",
        "lastSeenPrecision": "verified",
        "incidents": 6,
        "aliases": ["YoroTrooper", "Silent Lynx", "UAT-6275", "TAG-193", "Sturgeon Phisher"],
        "targets": "Government, energy and financial institutions across Central Asia and the Caucasus, including Russian energy and government bodies",
        "summary": (
            "A Kazakhstan-nexus espionage group tracked by Cisco Talos as UAT-6275 and by Recorded Future as "
            "TAG-193, and also known as Silent Lynx and Sturgeon Phisher. It targets government bodies, "
            "energy operators and banks across Central Asia and neighbouring states, and in October 2026 was "
            "reported targeting Russian refineries and government entities with spear-phishing lures that "
            "impersonate officials. Talos assesses a Kazakhstan nexus with medium confidence."
        ),
        "notable": [
            "Cisco Talos designation UAT-6275, Recorded Future designation TAG-193",
            "Also known as Silent Lynx and Sturgeon Phisher",
            "Reported targeting Russian refinery and government entities in October 2026",
            "Targets government, energy and financial institutions across Central Asia and the Caucasus",
        ],
        "sources": [
            "https://brandefense.io/knowledge-hub/apt-groups/silent-lynx/",
            "https://securityaffairs.com/201003/apt/silent-lynx-kazakhstan-linked-hackers-target-russian-refinery-and-government.html",
            "https://www.hivepro.com/threat-advisory/silent-lynx-apt-espionage-operations-targeting-central-asias-critical-infrastructure",
        ],
    },
    "APT41": {
        "lastSeen": "Oct 2026",
        "firstSeen": "2012",
        "aliases": ["APT41", "Barium", "Brass Typhoon", "Wicked Panda", "Silver Dragon", "Wicked Spider",
                    "Earth Freybug", "Earth Baku", "Bronze Atlas", "Blackfly", "Hoodoo", "Red Kelpie",
                    "Amoeba", "G0044", "G0096", "TG-2633", "TAG-28", "REF2924", "MISSION2025"],
    },
}

# N0n: the record's own cited source (Brandefense ATLAS) ranks N0n first by
# CONFIRMED VICTIMS over the trailing 30 days - not by incident count, where
# LockBit leads. The earlier wording claimed a superlative the sources do not
# support, and called a ten-week-old operation's leak site "long-running".
N0N_FIX = {
    "summary": (
        "A ransomware and digital-extortion collective that appeared on the dark web in September 2026 and "
        "reached top-tier activity within two months. N0n runs a Tor leak site with a measured uptime of "
        "roughly 93 percent over the trailing 30 days, one of the highest in the market, which is why it "
        "leads current victim-share rankings even though the operation itself is only weeks old. Its "
        "playbook leans on stolen credentials and valid-account abuse alongside scripting and obfuscated "
        "payloads, and researchers describe a build pipeline in which AI tooling accelerates campaign "
        "development. Within weeks of its first leak-site post it had claimed several hundred victims, "
        "making it one of the fastest-rising ransomware brands of late 2026."
    ),
    "notable": [
        "First victim dated 18 Sep 2026; roughly 93 percent average leak-site uptime over 30 days - one of the highest in the market",
        "Ranked first by Brandefense ATLAS on confirmed victims over the trailing 30 days, at 136 of 1,152 in that window",
        "TTPs centre on valid accounts, command-and-scripting interpreters and obfuscated payloads rather than novel exploits",
        "Reported to have used AI-assisted tooling in its malware build pipeline",
        "Most affected countries are the United States, Canada and South Korea; the most targeted sector is technology",
        "Data-extortion component publishes stolen records directly, with named victims including a US national newspaper network",
    ],
}

FIELDS = ["origin", "type", "sophistication", "status", "firstSeen", "lastSeen",
          "lastSeenPrecision", "incidents", "aliases", "targets", "summary", "notable", "sources"]


def merge_list(old, new):
    out, seen = [], set()
    for x in list(new or []) + list(old or []):
        x = (x or "").strip()
        k = x.lower()
        if x and k not in seen:
            seen.add(k)
            out.append(x)
    return out


def clean_label(s):
    """A LaTeX-style escape leaked into some labels (LAPSUS$ Hunters)."""
    B = chr(92)
    s = s or ''
    if B not in s:
        return s
    out = []
    i = 0
    while i < len(s):
        if s[i] == B and i + 1 < len(s) and not s[i + 1].isalnum():
            i += 1
            continue
        out.append(s[i])
        i += 1
    return ''.join(out)


actors = json.load(open(DATA, encoding="utf-8"))

# clean stray escapes out of every label first, so the correction targets below
# resolve to the records that are actually in the dataset
for a in actors:
    a["name"] = clean_label(a["name"])
    if "aliases" in a:
        a["aliases"] = [clean_label(x) for x in a["aliases"]]

by_name = {a["name"]: a for a in actors}
removed, merged, corrected = [], [], []

for n in REMOVE:
    if n in by_name:
        actors.remove(by_name[n])
        del by_name[n]
        removed.append(n)

for primary, absorbed in MERGE.items():
    if primary not in by_name:
        for _n in absorbed:
            merge_ledger.record(primary, _n)
        continue
    p = by_name[primary]
    for name in absorbed:
        if name not in by_name:
            merge_ledger.record(primary, name)
            continue
        r = by_name[name]
        p["aliases"] = merge_list(p.get("aliases"), r.get("aliases", []) + [name])
        p["incidents"] = max(p.get("incidents", 0), r.get("incidents", 0))
        p["notable"] = merge_list(p.get("notable"), r.get("notable"))
        p["sources"] = merge_list(p.get("sources"), r.get("sources"))
        actors.remove(r)
        del by_name[name]
        merged.append((primary, name))
        merge_ledger.record(primary, name)

# clean stray escapes out of every label first, so the correction targets below
# resolve to the records that are actually in the dataset
for a in actors:
    a["name"] = clean_label(a["name"])
    if "aliases" in a:
        a["aliases"] = [clean_label(x) for x in a["aliases"]]

by_name = {a["name"]: a for a in actors}

for name, upd in PATCH.items():
    rec = by_name.get(clean_label(name))
    if rec is None:
        sys.exit("FATAL: correction target missing: " + name)
    for f in FIELDS:
        if f in upd:
            rec[f] = upd[f]
    if "lastSeen" in upd:
        rec["lastSeenPrecision"] = upd.get("lastSeenPrecision", rec.get("lastSeenPrecision"))
    corrected.append(name)

if "N0n" in by_name:
    n0n = by_name["N0n"]
    n0n["summary"] = N0N_FIX["summary"]
    n0n["notable"] = N0N_FIX["notable"]
    corrected.append("N0n")

with io.open(DATA + ".tmp", "w", encoding="utf-8") as f:
    json.dump(actors, f, ensure_ascii=False, indent=2)
    f.write(chr(10))
os.replace(DATA + ".tmp", DATA)

print("NOVEMBER 2026 CORRECTIONS")
print("=" * 64)
print("records removed (victim companies, not actors): %s" % ", ".join(removed))
print("records merged as duplicates                  : %s" % ", ".join("%s <- %s" % m for m in merged))
print("records corrected                             : %d" % len(corrected))
for c in corrected:
    print("   -", c)
print("records now                                   : %d" % len(actors))
