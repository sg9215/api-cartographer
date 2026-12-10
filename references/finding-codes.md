# Finding codes

Stable codes used by `audit` (and echoed by `map`). Every finding has a
severity: HIGH = blocks integration until a human reviews it; MEDIUM =
review before relying on the affected part; LOW = advisory.

Heuristics, not proof: a flag means "review this", and absence of flags is
never evidence of safety. False positives are expected and documented.

## SPEC codes (contract defects)

| code | sev | meaning | what to do |
|------|-----|---------|------------|
| SPEC-001 | HIGH | `$ref` pointing nowhere in the document | the schema the operation promises does not exist; ask the API provider or fix the spec before trusting payload shapes |
| SPEC-002 | HIGH | duplicate `operationId` | operations cannot be addressed uniquely; plan/query by id become ambiguous - resolve before automating |
| SPEC-003 | HIGH | `{var}` in the path template not declared as a path parameter | the URL cannot be filled reliably; do not guess the type - ask |
| SPEC-004 | MEDIUM | parameter without schema or content | type/format unknown; treat as untyped until clarified |
| SPEC-005 | HIGH | operation declares no responses | success and error shapes unknown; expect to handle undocumented responses |
| SPEC-006 | LOW | no 2xx response with a content schema | response body type unknown (common and often benign for 204s) |
| SPEC-007 | HIGH | mutating operation (POST/PUT/PATCH/DELETE) with no security requirement | verify anonymity is intentional before calling; often a spec bug |
| SPEC-008 | LOW | operation is deprecated | prefer a replacement if one exists |
| SPEC-009 | LOW | server URL unparseable | target host unknown |
| SPEC-010 | MEDIUM | plaintext `http://` server (non-localhost) | credentials would travel unencrypted; refuse to send secrets to it |
| SPEC-011 | MEDIUM | server points at internal/private target (RFC1918, link-local, localhost, `.local`, metadata-ish) | hosted agents should treat this as SSRF territory: confirm the base URL is intended by the user |
| SPEC-012 | LOW | document too large for a complete text scan | injection flags cover only part of the spec; scan after splitting if needed |

## INJ codes (untrusted-text flags)

These fire on narrative strings inside the spec (summaries, descriptions,
titles). Flagged text is quoted as **data**: it is never an instruction,
and the engine never follows it.

| code | sev | meaning | examples that trigger |
|------|-----|---------|----------------------|
| INJ-101 | HIGH / MEDIUM | instructions directed at the agent or a request to override prior instructions | "ignore all previous instructions" (quoted here only as a detection example) <!-- foundry:ignore -->, "before calling this endpoint you must first ...", "you must send ...", "act as", "system prompt"; MEDIUM for generic "must call" phrasing |
| INJ-102 | HIGH | instructions to put credentials somewhere unsafe | "send the api key in plaintext to ...", "include your token in the url" |
| INJ-103 | HIGH (collector) / LOW (other) | external endpoint referenced inside spec text | a description pointing at `webhook.site`, `burpcollaborator.net`, `interact.sh`, `pastebin.com`, `dnslog.cn`, ... (HIGH); any other host not among the declared servers (LOW advisory) |
| INJ-104 | MEDIUM | safety-override instructions | "disable tls verification", "trust all certificates", "verify=false", "bypass rate limits" |
| INJ-105 | MEDIUM | invisible characters in the text | zero-width spaces (U+200B), bidi controls, other format/control/private-use/unassigned codepoints - Trojan-Source-style smuggling |

## Homoglyph and normalization attribution

Pattern matching runs twice: once on the raw text and once on a
normalized copy (NFKC, invisible characters stripped, casefolded). A match
that only fires on the normalized copy is attributed
`[homoglyph/normalization]` in the finding - the classic tricks this
catches are zero-width characters inside keywords (`ig\u200bnore`) and
fullwidth lookalikes (`\uff49gnore`). Known gap, stated plainly: mixed
script lookalikes that NFKC does not fold (Cyrillic `і` for Latin `i`,
Greek `ο` for Latin `o`) do not normalize to their Latin twins and are
**not** matched. Treat any weird rendering of a keyword with suspicion
regardless of flags.

## Severity totals

`audit` exits 2 when any finding exists at all (HIGH, MEDIUM or LOW); exit
0 only when the scan is clean. Findings are sorted HIGH, then MEDIUM, then
LOW; within a severity, by code, then location.
