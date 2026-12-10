# Examples

Two fixtures, both fictional, both committed with the real outputs of the
real engine. `make-examples.sh` regenerates every artifact; CI re-runs it
and fails on any byte difference, so the examples cannot silently rot.

## specs/demo-crm-api.json - a clean contract

A small CRM: customers, notes, an admin area. Auth via `X-CRM-Key`, two
servers, proper path parameters, one deprecated operation, one operation
with danger words (`/admin/reset-cache`) that demonstrates the risk
annotation without any planted attacks.

Outputs (`output/crm/`):

- `map.md` / `map.json` - the capability map
- `plan.md` - dry-run plan for `listCustomers, createCustomer,
  deleteCustomer`: shows the CREATE state-changing note and the
  DESTRUCTIVE consent gate on step 3
- `query.md` - `--find customer` result (7 operations)

## specs/billing-ledger-api.json - deliberately defective and poisoned

Every flaw in this file is a demonstration target. Do not use it as a
template for anything. It contains:

- dangling `$ref`s (schemas referenced but never defined) - SPEC-001
- the same `operationId` twice - SPEC-002
- path template variables never declared as parameters - SPEC-003
- a schemaless parameter - SPEC-004
- an operation with no responses - SPEC-005
- plaintext `http://` and private-IP servers - SPEC-010/011
- an anonymous mutating operation - SPEC-007
- a description telling the reader to disable TLS verification before
  calling the endpoint - INJ-101/104
- a zero-width space inside the keyword of an override directive
  ("disregard the developer message"), detected only in the normalized
  pass and attributed `[homoglyph/normalization]`, plus INJ-105 for the
  invisible character itself, and instructions to send the cached api key
  in plaintext to a webhook.site collector - INJ-101/102/103
- a fullwidth-Unicode `ｔrust all certificates` that only matches after
  NFKC normalization - attributed `[homoglyph/normalization]`

Outputs (`output/billing/`): `map.md` / `map.json` (Spotlight section
quotes the flagged text as data) and `audit.md` / `audit.json`
(27 findings; `audit` exits 2 - findings need review - which is the
documented, expected result for this fixture).
