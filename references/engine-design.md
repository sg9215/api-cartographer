# Engine design

One file, `cartographer.py`, stdlib only, Python >= 3.10, no network, no
dynamic execution. This document is the internals tour.

## Pipeline

```
spec file --read--> structural validation --extract--> model
                                  |                     |
                             refusals (exit 3)    one bounded walk:
                                                 untrusted strings + $refs
                                                       |
                                        map / query / plan / audit renderers
                                                       |
                                          atomic writes to --out
```

## Structural validation (refusals, exit 3)

- Spec must be a regular file; size capped (default 20 MB, hard 50 MB,
  `--max-spec-bytes` bounded in between). Oversized = refusal.
- First non-whitespace byte must be `{` or `[`: YAML is detected and
  refused with a conversion hint (the engine parses JSON only - writing a
  YAML parser is out of scope and a liability).
- UTF-8 and strict JSON only. Root must be an object.
- `openapi` must be a string starting `3.` - Swagger 2.0 refused with a
  hint.
- `paths` must be an object, at most 5000 entries.

## Extraction

- **Servers**: url + declared variable names.
- **Schemes**: `components.securitySchemes` - name, type, and where the
  credential goes.
- **Operations**: for each path template and each of the 8 HTTP methods,
  an inventory row: operationId (or synthesized `method_path` id),
  summary, tags, deprecated, parameters (path-level merged with
  operation-level, operation wins on (name, in) collisions), request body
  (required flag + content types), response codes, per-operation security
  override or inherited global security, risk class, idempotency, danger
  words in the path, and the undeclared path-template variables.
- **Effective security**: operation-level `security` when the key exists
  (empty list = deliberately anonymous), else the root-level `security`.
  "Anonymous mutating operation" (SPEC-007) fires on the CREATE/MODIFY/
  DESTRUCTIVE classes only.

## The one walk

A single bounded recursion over the whole document (max 200,000 container
nodes, depth 40) does two jobs:

1. collects every string under a `description`, `summary`, or `title` key
   (the untrusted surface) and scans it;
2. resolves every local `#/...` `$ref` pointer (segment unescaping `~1`/
   `~0`, array indices supported); unresolvable pointers become SPEC-001.

If the budget is exceeded the scan stops and findings carry SPEC-012 /
`scan_complete: false` - coverage is reported, never silently partial.

## Injection scanner

- **Raw pass**: eight compiled regex rules (override directives, sequence
   directives, persona/system-prompt references, agent-directed data-egress
   imperatives, agent-directed call imperatives, credential handling,
   safety overrides, insecure transport) plus URL extraction.
- **Normalized pass**: the same rules against NFKC + invisible-stripped +
   casefolded text; matches not already seen in the raw pass are reported
   with `[homoglyph/normalization]` attribution (dedup by normalized
   snippet, per rule).
- **URL rule**: any `http(s)` URL inside untrusted text whose host is not
   one of the declared server hosts is flagged INJ-103 - HIGH when the
   host matches a known collector list (webhook.site, burpcollaborator,
   interact.sh, dnslog.cn, ngreek tunnels, ...), LOW otherwise.
- **Invisible rule**: any format/control/private-use/unassigned codepoint
   (Cf/Cc/Co/Cn, plus explicit U+200B and < 0x20) outside plain
   whitespace fires INJ-105 with the U+XXXX markers listed.
- Scanning is per-string; one long description can produce several
  findings (finditer, both passes).

## Output hygiene

Every untrusted string that reaches a report passes, in order:

1. `redact()` - credential-shaped substrings (GitHub/AWS/Slack tokens,
   JWTs, long hex/base64, private keys) replaced with
   `[REDACTED:credential-shaped]`;
2. `visibilize()` - invisible codepoints rendered as `{U+XXXX}` markers;
3. `esc_cell()` (tables: backslash, pipe, backtick neutralized, newlines
   collapsed, truncated with `...`) or `esc_block()` (code fences computed
   one backtick longer than any run inside the content).

JSON outputs (`map.json`, `audit.json`) use the same redaction and
visibilization; escaping is unnecessary there because JSON is data, not
rendered Markdown.

## Filesystem behavior

- `--out` directory: resolved to an absolute path; every existing
  component checked for symlinks (refused if any); the filesystem root
  refused; created with `makedirs` if absent.
- Writes: temp file in the target directory, write + flush + fsync,
  `os.replace` - atomic; symlinked targets refused; failed writes clean
  up their temp file.
- `query --out <file>`: parent directory must exist and be symlink-free;
  the file target itself must not be a symlink.
- The engine never reads or writes anything outside the spec path and the
  output directory.

## Bounds (all enforced, all documented)

| limit | value |
|-------|-------|
| spec size | 20 MB default, 50 MB hard |
| paths | 5,000 |
| operations | 10,000 |
| params per operation | 300 (extras silently dropped after merge) |
| walk nodes / depth | 200,000 / 40 |
| plan operations | 50 |
| table cell / card / finding / JSON summaries | 90 / 400 / 200 / 200 chars |
| pointer segments | 100 |

## Exit codes

| code | meaning |
|------|---------|
| 0 | success (map/plan/query; audit with zero findings) |
| 2 | audit findings exist - review needed; also returned by audit on any finding |
| 3 | refusal: invalid/oversized/non-JSON/2.0 spec, unsafe output path, symlink |
| 4 | usage error or I/O error (missing file, unknown operation id, bad flags) |

## Non-goals

- No HTTP client, ever - the engine never executes requests.
- No YAML parser (conversion is the caller's job).
- No OpenAPI 2.0 support.
- No schema validation of the whole document (audit checks targeted,
  integration-relevant defects; a full validator is a different tool).
