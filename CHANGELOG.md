# Changelog

All notable changes to api-cartographer are documented here. The format
follows Keep a Changelog; versions follow semver.

## [1.0.0] - 2026-12-10

First public release.

### Added

- `map` subcommand: capability maps (map.md for reading, map.json for
  machines) with servers, auth schemes, operation tables grouped by tag,
  risk classes (READ/CREATE/MODIFY/DESTRUCTIVE), idempotency, danger
  words, deprecated flags, required params, and a Spotlight section for
  flagged untrusted text.
- `query` subcommand: targeted lookup by operationId (full card with
  description as UNTRUSTED DATA) or by --find/--tag/--method/--path
  filters, bounded output, close-id suggestions.
- `plan` subcommand: dry-run call plans with per-step auth shapes, fill-in
  parameters, idempotency warnings, DESTRUCTIVE/state-changing consent
  gates and a pre-flight checklist; never executes anything.
- `audit` subcommand: 12 spec-defect codes (SPEC-001..012) and 5 injection
  code families (INJ-101..105) with severities, stable ordering, and
  exit code 2 when findings exist.
- Injection scanner with raw + NFKC-normalized double pass and
  homoglyph/normalization attribution; collector-endpoint detection;
  invisible-character detection (zero-width, bidi, format, private-use);
  credential-shaped redaction across all outputs; escaping for Markdown
  tables and self-sizing code fences.
- Security hardening: symlink-refusing output validation, atomic writes,
  spec size caps (20 MB default / 50 MB hard), bounded walk with honest
  partial-coverage reporting, no network / no dynamic execution surface.
- Example fixtures: a clean CRM API and a deliberately defective +
  poisoned billing API, with real outputs and a byte-exact replay gate
  (`examples/make-examples.sh`) enforced in CI.
- 124 tests: behavior, adversarial (injection, refusals, filesystem,
  redaction, escaping, bounds, static source scan) and regression suites.
