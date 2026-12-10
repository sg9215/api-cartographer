#!/usr/bin/env bash
# Regenerate every committed example artifact from the fixtures with the
# real engine. CI diffs the result against the committed files and fails
# on any byte difference, so the examples can never silently rot.
set -euo pipefail
cd "$(dirname "$0")/.."

python3 cartographer.py map examples/specs/demo-crm-api.json --out examples/output/crm > /dev/null
python3 cartographer.py plan examples/specs/demo-crm-api.json --ops listCustomers,createCustomer,deleteCustomer --out examples/output/crm > /dev/null
python3 cartographer.py query examples/specs/demo-crm-api.json --find customer --out examples/output/crm/query.md > /dev/null

python3 cartographer.py map examples/specs/billing-ledger-api.json --out examples/output/billing > /dev/null
# The billing fixture is deliberately defective, so audit exits 2 with
# findings; that is the expected, documented result.
python3 cartographer.py audit examples/specs/billing-ledger-api.json --out examples/output/billing > /dev/null || [ $? -eq 2 ]

echo "examples regenerated"
