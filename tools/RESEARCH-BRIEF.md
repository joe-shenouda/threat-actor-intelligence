# Threat Actor Database — November 2026 enrichment brief

You are enriching ONE slice of a public threat-actor intelligence platform
(shenouda.nl/threat-actor). Today is 27 November 2026.

## Input
Read your slice file: **SLICE_FILE**
It is JSON — an array of records with keys: id, name, aliases, origin, type,
sophistication, incidents, status, firstSeen, targets, summary, notable,
lastSeen, lastSeenPrecision.

Most records in your slice are EMPTY SHELLS: summary is the literal string
"Refer to the open-source research links..." and notable bullets are boilerplate
such as "Financially motivated cybercrime" / "Status: Tracked". Your job is to
replace that with real, specific, viewer-facing intelligence.

## Output
Write ONE file: **OUT_FILE**
A JSON object keyed by the actor's exact 'name' as it appears in the input slice.

~~~json
{
  "Actor Name": {
    "summary": "45-120 word factual profile. Who they are, what they do, what makes them distinctive, what they are known for. No marketing language.",
    "targets": "Primary target sectors, e.g. 'Healthcare, manufacturing, logistics (Fortune 500)'",
    "firstSeen": "Mon YYYY (or null if genuinely unknown)",
    "origin": "Attribution as used by the platform (Russia, China, Iran, North Korea, Ukraine, Belarus, USA, Israel, France, UK, Netherlands, Germany, India, Pakistan, Brazil, Mexico, Turkey, Vietnam, Unknown, Worldwide, Russia/CIS, ...)",
    "status": "Highly Active | Active | Dormant | Defunct | Disrupted | Tracked",
    "lastSeen": "Mon YYYY  (3-letter month: Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec)"
             " - or a plain year with estimated precision when the research
             supports the year and no month. Never an invented month.",
    "lastSeenPrecision": "verified | estimated",
    "incidents": <integer>,
    "notable": ["3-6 short specific bullets: dated campaigns, malware, tactics, notable victims, TTPs"],
    "aliases": ["additional known aliases beyond those already in the record (only genuinely new ones)"],
    "sources": ["2-4 URLs you actually read or that directly support the claims"],
    "reason": "one short sentence: why these values"
  }
}
~~~

## Rules (hard)
1. NO boilerplate survives. Every summary must be specific to that actor. If you
   only know the category, stay honest and concrete. Never write the placeholder
   string and never write "Status: Tracked" as a bullet.
2. NEVER invent. If you cannot verify a date, use lastSeenPrecision "estimated"
   and give the best-supported month. If you truly do not know firstSeen, use null.
   Do not fabricate victim names, CVE ids, campaign names or URLs.
3. lastSeen must be on or before Nov 2026. Never a future date.
   Precision: a month is written only when the research supports it. 153 of the
   740 shipped records have a year and no month in the public record; those keep
   the year and carry estimated precision, and the validator reports the count
   as a warning. Do not derive a month from an unrelated date mentioned in the
   profile - the month must belong to the last observed activity.
4. STATUS DISCIPLINE. "Highly Active" only with 2026 evidence of sustained
   operation. "Defunct" only with evidence the operation ended. "Dormant" for
   operations quiet for 12+ months. Most groups seen in 2026 are "Active".
5. Keep the platform's type unchanged (do not output a type field).
6. Output valid JSON only. No comments, no trailing commas, no markdown fences.
7. Only write the one output file. Do not modify any other file.
8. Work through EVERY record in your slice. A partial result is a failure.

## How to research
- web_search with specific queries, e.g.
  "\"<actor name>\" ransomware 2026", "\"<actor name>\" threat actor report",
  "site:attack.mitre.org \"<actor name>\"", "site:malpedia.caad.fkie.fraunhofer.de \"<actor>\"".
- web_fetch the 1-3 most authoritative results per actor.
- Your own prior knowledge of well-documented groups is valid and encouraged;
  use the web to confirm and to date 2025-2026 activity.
- Batch related actors into one search when they share a vendor report.
- If a search returns nothing useful, fall back to knowledge and mark the date estimated.

## Definition of done
- OUT_FILE exists and is valid JSON.
- It contains an entry for EVERY actor in the slice.
- No summary contains the placeholder string.
- Every entry has non-empty summary, targets, status, lastSeen, lastSeenPrecision,
  notable (>=2 bullets) and sources (>=1 URL).
- Print a short final report: actors processed, count with verified dates, and any
  actors you could not improve.