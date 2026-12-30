# -*- coding: utf-8 -*-
"""Run a month-agnostic Threat Actor Intelligence refresh.

Usage (from the project root):
    python tools/monthly_refresh.py --month 2026-12

A month folder lives in tools/months/<YYYY-MM>/ and contains:
  * config.json: paths to new_actors.json, updates_existing.json,
    tracker_evidence.json, the copy file, tracker skip/manual maps and the dead
    URL ledger;
  * copy.json: the page copy with placeholders such as {N}, {INC}, {TYPES},
    {ORIGINS}, {VERIFIED}, {HIGH}, {ACTIVE}, {WITH_SRC}.

The chain is: apply new actors -> merge updates -> refresh tracker counts and
last-seen dates -> prune ledgered dead URLs -> rewrite page copy from the
current figures -> run tools/validate_month.py. The whole chain is executed
twice and fails when the second pass is not byte-identical.
"""
import argparse
import copy
import hashlib
import io
import json
import os
import subprocess
import sys

sys.stdout.reconfigure(encoding="utf-8")
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DATA = "intel-data.json"
PAGE = "index.html"
PIVOT = ("attack.mitre.org/search/", "malpedia.caad.fkie.fraunhofer.de/search")
BULLET_PREFIX = "Public breach tracker records "

sys.path.insert(0, os.path.join(ROOT, "tools"))
from tracker_map import resolve, build_index, seen_score  # noqa: E402


def fmt(n):
    return format(int(n), ",")


def primary_sources(actor):
    return [s for s in (actor.get("sources") or []) if not any(p in s for p in PIVOT)]


def sha(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def block(h, start, end, new, label):
    i = h.find(start)
    if i < 0:
        sys.exit("FATAL: [%s] start marker not found: %s" % (label, start[:60]))
    j = h.find(end, i + len(start))
    if j < 0:
        sys.exit("FATAL: [%s] end marker not found: %s" % (label, end))
    return h[:i + len(start)] + new + h[j:]


def placeholders(actors):
    return {
        "N": fmt(len(actors)),
        "INC": fmt(sum(int(a.get("incidents") or 0) for a in actors)),
        "TYPES": str(len({a.get("type") for a in actors})),
        "ORIGINS": str(len({a.get("origin") for a in actors})),
        "VERIFIED": fmt(sum(1 for a in actors if a.get("lastSeenPrecision") == "verified")),
        "HIGH": fmt(sum(1 for a in actors if a.get("sophistication") == "High")),
        "ACTIVE": fmt(sum(1 for a in actors if a.get("status") in ("Active", "Highly Active"))),
        "WITH_SRC": fmt(sum(1 for a in actors if primary_sources(a))),
        "CITATIONS": fmt(sum(len(a.get("sources") or []) for a in actors)),
        "UNIQUE_URLS": fmt(len({u for a in actors for u in (a.get("sources") or [])})),
    }


def fill(template, vals):
    out = template
    for key, value in vals.items():
        out = out.replace("{" + key + "}", value)
    return out


def apply_round(config):
    os.chdir(ROOT)
    actors = json.load(open(DATA, encoding="utf-8"))
    original = copy.deepcopy(actors)
    original_by_name = {a["name"]: a for a in original}
    by_name = {a["name"]: a for a in actors}
    ids = {a["id"] for a in actors}

    def cfg_path(key):
        value = config.get(key)
        if not value:
            return None
        return value if os.path.isabs(value) else os.path.join(ROOT, value)

    # 1. new actors
    added = 0
    new_path = cfg_path("new_actors")
    if new_path and os.path.exists(new_path):
        for rec in json.load(open(new_path, encoding="utf-8")):
            if rec["name"] in by_name:
                continue
            if rec["id"] in ids:
                sys.exit("FATAL: new actor id collision: %s" % rec["id"])
            if rec["name"] not in rec.get("aliases", []):
                rec["aliases"] = [rec["name"]] + list(rec.get("aliases", []))
            actors.append(rec)
            by_name[rec["name"]] = rec
            ids.add(rec["id"])
            added += 1

    # 2. updates to existing actors
    patched = 0
    upd_path = cfg_path("updates_existing")
    if upd_path and os.path.exists(upd_path):
        updates = json.load(open(upd_path, encoding="utf-8"))
        missing = []
        for name, p in updates.items():
            rec = by_name.get(name)
            if rec is None:
                missing.append(name)
                continue
            before = json.dumps(rec, sort_keys=True, ensure_ascii=False)
            for k in ("summary", "status", "lastSeen", "lastSeenPrecision", "incidents",
                      "targets", "firstSeen", "sophistication", "origin"):
                if k in p:
                    rec[k] = p[k]
            if "setNotable" in p:
                rec["notable"] = list(p["setNotable"])
            if "addNotable" in p:
                for b in p["addNotable"]:
                    if b not in rec.get("notable", []):
                        rec.setdefault("notable", []).append(b)
            if "addAliases" in p:
                low = {x.lower() for x in rec.get("aliases", [])}
                for al in p["addAliases"]:
                    if al.lower() not in low:
                        rec.setdefault("aliases", []).append(al)
                        low.add(al.lower())
            if "addSources" in p:
                for u in p["addSources"]:
                    if u not in rec.get("sources", []):
                        rec.setdefault("sources", []).append(u)
            if json.dumps(rec, sort_keys=True, ensure_ascii=False) != before:
                patched += 1
        if missing:
            sys.exit("FATAL: update target(s) not found: %s" % ", ".join(missing))

    # 3. tracker refresh
    tracker_changed = 0
    ev_path = cfg_path("tracker_evidence")
    if ev_path and os.path.exists(ev_path):
        evidence = json.load(open(ev_path, encoding="utf-8"))
        skip = {str(x).lower() for x in (config.get("tracker_skip") or [])}
        manual = {str(k).lower(): v for k, v in (config.get("tracker_manual") or {}).items()}
        index = build_index(actors)
        resolved, unresolved, claimed = {}, [], {}
        for slug, ev in sorted(evidence.items()):
            if slug.lower() in skip:
                continue
            target = manual.get(slug.lower()) or resolve(slug, ev["name"], index, actors)
            if target not in by_name:
                unresolved.append((slug, ev["name"], target))
                continue
            if target in claimed:
                old_slug, old_ev = resolved[target]
                if int(ev["incidents"]) <= int(old_ev["incidents"]):
                    continue
                del resolved[target]
            claimed[target] = slug
            resolved[target] = (slug, ev)
        if unresolved:
            sys.exit("FATAL: unresolved tracker rows: %s" % unresolved)
        for target, (slug, ev) in resolved.items():
            rec = by_name[target]
            before = json.dumps(rec, sort_keys=True, ensure_ascii=False)
            rec["incidents"] = int(ev["incidents"])
            new_sc = seen_score(ev.get("lastSeen"))
            old_sc = seen_score(rec.get("lastSeen"))
            if new_sc and new_sc >= old_sc:
                rec["lastSeen"] = ev["lastSeen"]
                rec["lastSeenPrecision"] = "verified"
                if rec.get("status") == "Tracked":
                    rec["status"] = "Active" if int(str(ev["lastSeen"]).split()[-1]) >= 2026 else "Dormant"
            bullet = BULLET_PREFIX + format(int(ev["incidents"]), ",") + \
                     " attributed incidents for this operation; last recorded leak-site activity " + \
                     (ev.get("latestRaw") or ev.get("lastSeen")) + "."
            notable = list(rec.get("notable") or [])
            hits = [i for i, b in enumerate(notable) if str(b).startswith(BULLET_PREFIX)]
            if hits:
                notable[hits[0]] = bullet
                for i in reversed(hits[1:]):
                    del notable[i]
            else:
                notable.append(bullet)
            rec["notable"] = notable
            srcs = list(rec.get("sources") or [])
            if ev["source"] not in srcs:
                srcs.append(ev["source"])
            rec["sources"] = srcs
            if json.dumps(rec, sort_keys=True, ensure_ascii=False) != before:
                tracker_changed += 1

    # 4. prune ledgered dead URLs
    pruned = 0
    led_path = cfg_path("prune_ledger")
    if led_path and os.path.exists(led_path):
        blob = json.load(open(led_path, encoding="utf-8"))
        dead = set(blob.get("urls", []) if isinstance(blob, dict) else blob)
        for a in actors:
            src = a.get("sources") or []
            keep = [u for u in src if u not in dead]
            pruned += len(src) - len(keep)
            a["sources"] = keep
            if not primary_sources(a):
                sys.exit("FATAL: %s left without a primary source after pruning" % a["name"])

    with io.open(DATA + ".tmp", "w", encoding="utf-8", newline="") as f:
        json.dump(actors, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.replace(DATA + ".tmp", DATA)

    # 5. page copy
    copy_path = cfg_path("copy")
    if not copy_path or not os.path.exists(copy_path):
        sys.exit("FATAL: copy file not found in config: %s" % copy_path)
    page_copy = json.load(open(copy_path, encoding="utf-8"))
    vals = placeholders(actors)
    html = io.open(PAGE, encoding="utf-8").read()
    html = block(html, '<span class="updated-pill"><span class="dot">●</span> ', '</span>',
                 fill(page_copy.get("status_pill", "Intel refreshed monthly"), vals), 'status pill')
    html = block(html, '<div class="whats-new" id="whatsNewBadge">', '</div>',
                 fill(page_copy["whats_new"], vals), 'whats-new badge')
    html = block(html, '<h3>🛰️ ', '</h3>', fill(page_copy["month_title"], vals), 'hero heading')
    i = html.find('<p>', html.find('</h3>'))
    j = html.find('</p>', i)
    if i < 0 or j < 0:
        sys.exit("FATAL: hero paragraph not found")
    html = html[:i + 3] + fill(page_copy["hero_paragraph"], vals) + html[j:]
    html = block(html, '<div class="hb-badge" id="verifiedBadge">', '</div>',
                 vals["VERIFIED"] + ' verified Last Seen dates', 'verified badge')
    html = block(html, '<div class="hb-badge" id="mergedBadge">', '</div>',
                 vals["WITH_SRC"] + ' profiles with cited sources', 'merged badge')
    for label, start, value in [
        ('meta description', '<meta name="description" content="', page_copy["meta_description"]),
        ('og description', '<meta property="og:description" content="', page_copy["og_description"]),
        ('twitter description', '<meta name="twitter:description" content="', page_copy["twitter_description"]),
    ]:
        html = block(html, start, '"/>', fill(value, vals), label)
    prev_cut = page_copy.get("previous_cutoff_short")
    new_cut = page_copy.get("cutoff_short")
    if prev_cut and new_cut and prev_cut != new_cut:
        html = html.replace("through " + prev_cut, "through " + new_cut)
    # final comma tally for cited sources
    html = html.replace(vals["WITH_SRC"] + " of " + vals["WITH_SRC"] + " actors currently carry cited sources",
                        vals["WITH_SRC"] + " of " + vals["N"] + " actors currently carry cited sources")
    import re
    html = re.sub(r"\d[\d,]* of \d[\d,]* actors currently carry cited sources",
                  vals["WITH_SRC"] + " of " + vals["N"] + " actors currently carry cited sources", html)
    labels = page_copy.get("source_labels") or {}
    if labels:
        for domain, label in labels.items():
            if "'%s':" % domain not in html:
                anchor = "'wikipedia.org': 'Wikipedia'"
                if anchor in html:
                    html = html.replace(anchor, "%s,\n            '%s': '%s'" % (anchor, domain, label), 1)
    with io.open(PAGE + ".tmp", "w", encoding="utf-8", newline="") as f:
        f.write(html)
    os.replace(PAGE + ".tmp", PAGE)

    print("MONTHLY REFRESH %s: added=%d patched=%d tracker_changed=%d pruned=%d" % (
        config.get("month", "?"), added, patched, tracker_changed, pruned))
    print("  records=%d incidents=%s with_sources=%s citations=%s unique_urls=%s" % (
        len(actors), vals["INC"], vals["WITH_SRC"], vals["CITATIONS"], vals["UNIQUE_URLS"]))


def validate(month):
    r = subprocess.run([sys.executable, os.path.join(ROOT, "tools", "validate_month.py"), "--month", month],
                       cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
    sys.stdout.write(r.stdout or "")
    sys.stdout.write(r.stderr or "")
    return r.returncode


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--month", default=None, help="month folder name like 2026-12 (default: tools/current_month.json)")
    ap.add_argument("--once", action="store_true", help="run one pass (default runs twice for idempotence)")
    ap.add_argument("--allow-draft", action="store_true", help="allow a month folder marked draft (dry runs only)")
    args = ap.parse_args()
    month = args.month
    if not month:
        month = json.load(open(os.path.join(ROOT, "tools", "current_month.json"), encoding="utf-8"))["month"]
    cpath = os.path.join(ROOT, "tools", "months", month, "config.json")
    if not os.path.exists(cpath):
        sys.exit("FATAL: missing month config: %s" % cpath)
    config = json.load(open(cpath, encoding="utf-8"))
    if config.get("draft") and not args.allow_draft:
        sys.exit("FATAL: month %s is marked draft; complete the inputs and remove draft, or pass --allow-draft for a dry run" % month)
    config["month"] = month
    print("THREAT ACTOR MONTHLY REFRESH: %s" % month)
    print("=" * 64)
    apply_round(config)
    code = validate(month)
    if code != 0:
        sys.exit(code)
    if args.once:
        return 0
    h1 = (sha(os.path.join(ROOT, DATA)), sha(os.path.join(ROOT, PAGE)))
    apply_round(config)
    code = validate(month)
    if code != 0:
        sys.exit(code)
    h2 = (sha(os.path.join(ROOT, DATA)), sha(os.path.join(ROOT, PAGE)))
    print("second pass byte-identical: data=%s page=%s" % (h1[0] == h2[0], h1[1] == h2[1]))
    return 0 if h1 == h2 else 1


if __name__ == "__main__":
    sys.exit(main())
