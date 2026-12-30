#!/usr/bin/env python3
"""Enrich Threat Actor profiles with official MITRE ATT&CK Enterprise metadata.

Matching rule: an actor matches only when its name or one of its aliases has
the exact same alphanumeric-normalised form as an active ATT&CK intrusion-set
name or alias. Substring and fuzzy matching are never used. When more than one
ATT&CK group claims the same alias, the actor is recorded as ambiguous and left
unmapped. Malware and tools come only from explicit STIX "uses" relationships
whose source is the matched intrusion-set and whose target is a malware or tool
object. The STIX commit, collection version and raw SHA-256 are recorded in
attack_mapping.json.

Usage:
  python scripts/enrich_attack.py --stix ../attack-stix-cache/enterprise-attack-20.2.json
  python scripts/enrich_attack.py --stix ... --check
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import unicodedata
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "intel-data.json"
OUT = ROOT / "attack_mapping.json"
SNAPSHOT_DATE = "2026-12-30"
DEFAULT_COMMIT = "1a83e72713353005cd271abcf6a7ff18dae2e80f"
STIX_REL_PATH = "enterprise-attack/enterprise-attack.json"
RAW_BASE = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/"


def nkey(value: object) -> str:
    text = unicodedata.normalize("NFKD", str(value or "")).encode("ascii", "ignore").decode("ascii").lower()
    return re.sub(r"[^a-z0-9]", "", text)


def attack_ref(obj: dict) -> tuple[str, str]:
    for ref in obj.get("external_references") or []:
        if not isinstance(ref, dict):
            continue
        if ref.get("source_name") == "mitre-attack" and str(ref.get("external_id", "")).startswith("G"):
            return str(ref.get("external_id")), str(ref.get("url") or "")
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict) and str(ref.get("external_id", "")).startswith("G"):
            return str(ref.get("external_id")), str(ref.get("url") or "")
    return "", ""


def software_ref(obj: dict) -> str:
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack" and str(ref.get("external_id", "")).startswith("S"):
            return str(ref.get("external_id"))
    return ""


def build(data: list, bundle: dict, commit: str, raw_sha: str, raw_bytes: int) -> dict:
    objects = [o for o in bundle.get("objects") or [] if isinstance(o, dict)]
    by_id = {o.get("id"): o for o in objects if o.get("id")}
    collection = next((o for o in objects if o.get("type") == "x-mitre-collection"), {})
    attack_version = str(collection.get("x_mitre_version") or "")
    collection_modified = str(collection.get("modified") or "")
    spec_version = str(bundle.get("spec_version") or collection.get("spec_version") or "")
    groups = []
    excluded_groups = 0
    for obj in objects:
        if obj.get("type") != "intrusion-set":
            continue
        if obj.get("revoked") or obj.get("x_mitre_deprecated"):
            excluded_groups += 1
            continue
        gid, url = attack_ref(obj)
        if not gid:
            continue
        aliases = [str(a) for a in (obj.get("aliases") or []) if str(a).strip()]
        name = str(obj.get("name") or "").strip()
        if name and name not in aliases:
            aliases = [name] + aliases
        groups.append({
            "attackId": gid,
            "attackName": name,
            "stixId": obj.get("id"),
            "url": (url or ("https://attack.mitre.org/groups/" + gid)).rstrip("/") + "/",
            "aliases": aliases,
            "modified": str(obj.get("modified") or ""),
        })
    alias_to_groups = defaultdict(set)
    for g in groups:
        for label in [g["attackName"]] + g["aliases"]:
            key = nkey(label)
            if key:
                alias_to_groups[key].add(g["attackId"])
    group_by_id = {g["attackId"]: g for g in groups}

    uses = defaultdict(set)
    for obj in objects:
        if obj.get("type") != "relationship" or obj.get("relationship_type") != "uses":
            continue
        target = by_id.get(obj.get("target_ref"))
        if not target or target.get("type") not in ("malware", "tool"):
            continue
        if target.get("revoked") or target.get("x_mitre_deprecated"):
            continue
        uses[obj.get("source_ref")].add(target["id"])

    entries = {}
    ambiguous = []
    used_groups = set()
    for actor in sorted(data, key=lambda a: a.get("id", "")):
        actor_id = actor.get("id")
        name_key = nkey(actor.get("name", ""))
        name_hits = alias_to_groups.get(name_key, set()) if name_key else set()
        matched_group_ids = set(name_hits)
        matched_on = str(actor.get("name", "")) if name_hits else None
        if not name_hits:
            for label in actor.get("aliases") or []:
                key = nkey(label)
                if not key:
                    continue
                hits = alias_to_groups.get(key)
                if hits:
                    matched_group_ids |= hits
                    if matched_on is None:
                        matched_on = str(label)
        if not matched_group_ids:
            continue
        if len(matched_group_ids) > 1:
            ambiguous.append({
                "actorId": actor_id,
                "actorName": actor.get("name", ""),
                "candidates": sorted(matched_group_ids),
            })
            continue
        gid = next(iter(matched_group_ids))
        group = group_by_id[gid]
        used_groups.add(gid)
        software = []
        for target_id in sorted(uses.get(group["stixId"], set())):
            target = by_id.get(target_id) or {}
            software.append({
                "id": software_ref(target),
                "name": str(target.get("name") or ""),
                "type": str(target.get("type")),
            })
        software.sort(key=lambda s: (s["type"], s["id"], s["name"]))
        entries[actor_id] = {
            "attackId": gid,
            "attackName": group["attackName"],
            "url": group["url"],
            "matchedOn": matched_on,
            "aliases": group["aliases"][:16],
            "modified": group["modified"],
            "software": software,
        }
    for actor in data:
        if actor.get("id") not in entries and actor.get("name"):
            # deterministic order for unmatched verification is implicit in summary only
            pass
    software_links = sum(len(v["software"]) for v in entries.values())
    return {
        "schema": 1,
        "snapshot": SNAPSHOT_DATE,
        "source": {
            "repository": "https://github.com/mitre-attack/attack-stix-data",
            "collection": STIX_REL_PATH,
            "commit": commit,
            "url": RAW_BASE + commit + "/" + STIX_REL_PATH,
            "specVersion": spec_version,
            "attackVersion": attack_version,
            "collectionModified": collection_modified,
            "rawSha256": raw_sha,
            "rawBytes": raw_bytes,
        },
        "matchingRule": "Exact equality after Unicode NFKD, ASCII folding, lowercasing and removal of every non-alphanumeric character. Only active intrusion-set names and aliases. Multi-group collisions are recorded as ambiguous and left unmapped. Malware and tools come only from explicit STIX uses relationships.",
        "summary": {
            "actors": len(data),
            "matchedActors": len(entries),
            "unmatchedActors": len(data) - len(entries) - len(ambiguous),
            "ambiguousActors": len(ambiguous),
            "activeAttackGroups": len(groups),
            "excludedRevokedOrDeprecatedGroups": excluded_groups,
            "matchedAttackGroups": len(used_groups),
            "softwareLinks": software_links,
            "malwareLinks": sum(1 for v in entries.values() for s in v["software"] if s["type"] == "malware"),
            "toolLinks": sum(1 for v in entries.values() for s in v["software"] if s["type"] == "tool"),
        },
        "ambiguous": ambiguous,
        "entries": entries,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--stix", required=True, help="local path to the pinned enterprise-attack.json bundle")
    ap.add_argument("--commit", default=DEFAULT_COMMIT, help="git commit of attack-stix-data for the bundle")
    ap.add_argument("--check", action="store_true", help="compare regenerated output with attack_mapping.json")
    args = ap.parse_args()
    raw = Path(args.stix).read_bytes()
    raw_sha = hashlib.sha256(raw).hexdigest()
    bundle = json.loads(raw.decode("utf-8-sig"))
    data = json.loads(DATA.read_text(encoding="utf-8"))
    result = build(data, bundle, args.commit, raw_sha, len(raw))
    text = json.dumps(result, ensure_ascii=False, indent=2) + "\n"
    s = result["summary"]
    print("ATT&CK ENRICH: v%s commit=%s actors=%d matched=%d unmatched=%d ambiguous=%d groups=%d matched_groups=%d software=%d" % (
        result["source"]["attackVersion"], args.commit[:12], s["actors"], s["matchedActors"], s["unmatchedActors"],
        s["ambiguousActors"], s["activeAttackGroups"], s["matchedAttackGroups"], s["softwareLinks"]))
    if args.check:
        if not OUT.exists() or OUT.read_text(encoding="utf-8") != text:
            print("OUT OF DATE: attack_mapping.json")
            return 1
        print("attack_mapping.json matches regenerated output")
        return 0
    OUT.write_text(text, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
