# Map format

What `map` produces, and what every field means.

## Files

- `map.md` - human/agent-readable field guide; the thing you put in context
  instead of the raw spec.
- `map.json` - the same inventory, machine-readable (sorted keys), for
  scripts and later steps.

## map.md sections

1. **Header** - spec title, version, OpenAPI version, tool version, the
   standing reminder that untrusted spec text is data.
2. **At a glance** - operation count, path count, tag list, risk mix
   (READ/CREATE/MODIFY/DESTRUCTIVE totals), raw spec bytes vs map bytes,
   injection flag count, and a warning line if the text scan was truncated
   on oversized documents.
3. **Servers** - declared base URLs with their variables. Servers are
   claims made by the spec author, not verified facts; audit checks them
   for plaintext http and internal targets.
4. **Auth schemes** - name, type, and where the credential goes (header
   name for apiKey, HTTP scheme for basic/bearer). Includes the standing
   rule: secrets from an environment or secret store, never in URLs.
5. **Operations, grouped by tag** - one table row per operation:
   - `operation` - operationId (or a synthesized `method_path` id when the
     spec omits one; the synthesis is visible in the id itself)
   - `method + path`
   - `risk` - class from the HTTP method (see below)
   - `idem` - idempotency by HTTP semantics (GET/HEAD/OPTIONS/TRACE/PUT/
     DELETE yes; POST/PATCH no)
   - `auth` - scheme names applied to this operation (global inherited
     unless the operation overrides), `anon` when none
   - `required params` - name and location (path/query/header/cookie)
   - `flags` - `deprecated`, `body!` (required request body),
     `danger:word,...` (path contains a destructive/privileged word from
     the danger list: delete, remove, drop, purge, wipe, truncate, reset,
     terminate, kill, admin, bulk, all, migration, teardown, expire,
     flush, mass, revoke)
6. **Spotlight** - every flagged untrusted string with severity, code,
   location (JSON path), and a truncated, escaped, redacted quotation.
7. **Next moves** - the exact commands for query, plan, audit.

## Risk classes

| method | risk | note |
|--------|------|------|
| GET, HEAD, OPTIONS, TRACE | READ | no side effects by HTTP semantics |
| POST | CREATE | not idempotent |
| PUT, PATCH | MODIFY | PUT idempotent, PATCH not |
| DELETE | DESTRUCTIVE | idempotent by semantics, but irreversible |

Risk class is method-based and honest about that: a POST that merely
reads is still classified CREATE. The `danger:` word list is the
second signal; plan gates fire on DESTRUCTIVE class OR danger words.

## map.json structure

`tool` (name/version), `spec` (title/version/openapi/bytes), `servers`,
`security_schemes`, `operation_count`, `scan_complete` (false when the
document exceeded the walk budget), `operations[]` (operationId, method,
path, tags, risk, idempotent, deprecated, auth_schemes, anonymous,
required_params with name/in/type, danger_words, summary truncated to 200
chars), `injection_findings[]` (code, severity, where, snippet).

All echoed untrusted strings are redacted for credential-shaped patterns
and visibilized (invisible codepoints become `{U+XXXX}` markers) before
they are written anywhere.
