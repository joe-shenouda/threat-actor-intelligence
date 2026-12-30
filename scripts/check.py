#!/usr/bin/env python3
"""Repository checks for the Threat Actor Intelligence Platform."""
import json
import re
import subprocess
import sys
import unicodedata
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
errors = []


def check(cond, msg):
    print(("PASS " if cond else "FAIL ") + msg)
    if not cond:
        errors.append(msg)


def nkey(value):
    text = unicodedata.normalize("NFKD", str(value or "")).encode("ascii", "ignore").decode("ascii").lower()
    return re.sub(r"[^a-z0-9]", "", text)


def main():
    data = json.loads((ROOT / "intel-data.json").read_text(encoding="utf-8"))
    html = (ROOT / "index.html").read_text(encoding="utf-8")
    attack = json.loads((ROOT / "attack_mapping.json").read_text(encoding="utf-8"))

    check(isinstance(data, list) and len(data) == 766, "intel-data.json holds 766 actor records")
    required = {"id", "name", "aliases", "origin", "type", "sophistication", "incidents", "status",
                "firstSeen", "targets", "summary", "notable", "lastSeen", "lastSeenPrecision", "sources"}
    check(all(required <= set(a) for a in data), "every record carries the full field set")
    check(all(isinstance(a.get("sources"), list) and len(a["sources"]) >= 1 for a in data),
          "every profile carries at least one cited source")
    check(len({a["id"] for a in data}) == 766, "record ids are unique")
    check(sum(int(a.get("incidents") or 0) for a in data) == 33352, "incident total is 33,352")
    active = sum(1 for a in data if a.get("status") in ("Active", "Highly Active"))
    check(active == 284, f"active/highly active groups total 284 (got {active})")
    high = sum(1 for a in data if a.get("sophistication") == "High")
    check(high == 281, f"high-sophistication profiles total 281 (got {high})")
    verified = sum(1 for a in data if a.get("lastSeenPrecision") == "verified")
    check(verified == 427, f"verified last-seen dates total 427 (got {verified})")
    citations = sum(len(a["sources"]) for a in data)
    unique_sources = len({u for a in data for u in a["sources"]})
    check(unique_sources > 1700, f"unique cited URLs: {unique_sources}")
    check(citations == 2116, f"citations total 2,116 (got {citations})")

    # ATT&CK enrichment invariants
    source = attack.get("source", {})
    entries = attack.get("entries", {})
    summary = attack.get("summary", {})
    ambiguous = attack.get("ambiguous", [])
    by_id = {a["id"]: a for a in data}
    check(attack.get("schema") == 1 and attack.get("snapshot") == "2026-12-30", "attack_mapping.json is schema 1, snapshot 2026-12-30")
    check(bool(re.fullmatch(r"[0-9a-f]{40}", str(source.get("commit", "")))), "ATT&CK source commit is a 40-character SHA")
    check(bool(re.fullmatch(r"[0-9a-f]{64}", str(source.get("rawSha256", "")))), "ATT&CK source records raw SHA-256")
    check(source.get("attackVersion") == "20.2" and source.get("commit", "").startswith("1a83e72"),
          "ATT&CK mapping records Enterprise v20.2 and its commit")
    check(bool(source.get("url", "").startswith("https://raw.githubusercontent.com/mitre-attack/attack-stix-data/" + str(source.get("commit", "")) + "/")),
          "ATT&CK pinned raw URL matches the recorded commit")
    check(set(entries) <= set(by_id), "ATT&CK entries reference known actor ids")
    check(summary.get("actors") == len(data) and summary.get("matchedActors") == len(entries),
          "ATT&CK matched actor count agrees with the dataset")
    check(summary.get("ambiguousActors") == len(ambiguous) and summary.get("unmatchedActors") == len(data) - len(entries) - len(ambiguous),
          "ATT&CK unmatched and ambiguous counts add up")
    software = [s for e in entries.values() for s in e.get("software", [])]
    check(summary.get("softwareLinks") == len(software), "ATT&CK software link total agrees with entries")
    check(summary.get("malwareLinks") == sum(1 for s in software if s.get("type") == "malware") and
          summary.get("toolLinks") == sum(1 for s in software if s.get("type") == "tool"),
          "ATT&CK malware and tool link totals agree with entries")
    bad = []
    for aid, entry in entries.items():
        actor = by_id[aid]
        local_labels = [actor.get("name", "")] + list(actor.get("aliases") or [])
        attack_labels = [entry.get("attackName", "")] + list(entry.get("aliases") or [])
        matched_on = entry.get("matchedOn", "")
        if matched_on not in local_labels or nkey(matched_on) not in {nkey(x) for x in attack_labels}:
            bad.append(aid + ": match label")
        if not re.fullmatch(r"G\d{4}", str(entry.get("attackId", ""))):
            bad.append(aid + ": attack id")
        if entry.get("url") != "https://attack.mitre.org/groups/" + str(entry.get("attackId", "")) + "/":
            bad.append(aid + ": group url")
        for item in entry.get("software", []):
            if item.get("type") not in ("malware", "tool") or not re.fullmatch(r"S\d{4}", str(item.get("id", ""))) or not item.get("name"):
                bad.append(aid + ": software " + str(item.get("id", "")))
    check(not bad, "ATT&CK entries are exact name/alias matches with valid group and software ids" + (" (" + "; ".join(bad[:4]) + ")" if bad else ""))
    check(all(re.fullmatch(r"G\d{4}", c) for item in ambiguous for c in item.get("candidates", [])),
          "ambiguous ATT&CK candidates are valid group ids")

    # Draft month guard: the January 2027 scaffold must remain inactive
    current_month = json.loads((ROOT / "tools" / "current_month.json").read_text(encoding="utf-8")).get("month")
    check(current_month == "2026-12", "tools/current_month.json stays on 2026-12")
    draft_cfg_path = ROOT / "tools" / "months" / "2027-01" / "config.json"
    draft_ok = draft_cfg_path.exists()
    if draft_ok:
        draft_cfg = json.loads(draft_cfg_path.read_text(encoding="utf-8"))
        draft_ok = draft_cfg.get("draft") is True and draft_cfg.get("month") == "2027-01"
        for key in ("new_actors", "updates_existing", "tracker_evidence", "copy"):
            draft_ok = draft_ok and (ROOT / draft_cfg.get(key, "")).exists()
    check(draft_ok, "January 2027 draft inputs exist and are marked draft")
    check((ROOT / "docs" / "REFRESH-2027-01-CHECKLIST.md").exists(), "January 2027 refresh checklist exists")
    check((ROOT / "docs" / "CHANGES-2026-12-30.md").exists(), "30 December 2026 change report exists")

    check(html.count("<h1") == 1, "index.html has exactly one <h1>")
    for needle in ["fetch('intel-data.json'", "fetch('attack_mapping.json'", "766 threat actors", "33,352", "766 of 766",
                   "766 profiles with cited sources", "427 verified Last Seen dates", 'id="attackSelect"', "MITRE ATT&amp;CK Enterprise",
                   'rel="canonical" href="https://www.shenouda.nl/threat-actor/"', "G-DYDFW7EL6L"]:
        check(needle in html, "index.html contains " + needle)
    check("Also published on shenouda.nl" in html and "All 213 projects" in html, "shenouda.nl footer present")
    check("<script type=\"application/ld+json\">" in html, "JSON-LD block present")
    check("\u2014" not in html and "\u2013" not in html, "no em/en dash characters in index.html")

    proc = subprocess.run([sys.executable, str(ROOT / "tools" / "validate_month.py")],
                          cwd=str(ROOT), capture_output=True, text=True, timeout=180)
    check(proc.returncode == 0, "tools/validate_month.py exits 0")
    if proc.returncode != 0:
        print(proc.stdout[-800:])
        print(proc.stderr[-400:])

    print(f"records={len(data)} incidents=33352 citations={citations} unique_sources={unique_sources} attack_matched={len(entries)}")
    print("ERRORS:", len(errors))
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
