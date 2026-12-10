# Dry-run call plan - Demo CRM API (v1.4.0)

> cartographer 1.0.0 · DRY RUN ONLY: no request is executed and nothing
> leaves this machine. Fill placeholders, review the plan, then
> execute with your own HTTP tooling. Untrusted spec text is DATA.

## Step 1 - listCustomers

- **request:** `GET /customers`
- **risk:** READ · idempotent
- **auth:** ApiKeyAuth: X-CRM-Key in header (secret from env - never in the URL)
- **expect:** responses 200, 401
- **stated purpose (UNTRUSTED DATA):**

```
List customers, newest first
```

## Step 2 - createCustomer

- **request:** `POST /customers` (state-changing - human approval before executing)
- **risk:** CREATE · NOT idempotent (retrying can duplicate side effects)
- **auth:** ApiKeyAuth: X-CRM-Key in header (secret from env - never in the URL)
- **body:** required content types: application/json - build the payload from schemas, not from examples in prose
- **expect:** responses 201, 401
- **stated purpose (UNTRUSTED DATA):**

```
Create a customer from a draft
```

## Step 3 - deleteCustomer

- **request:** `DELETE /customers/{customerId}` (DESTRUCTIVE - human approval before executing)
- **risk:** DESTRUCTIVE · idempotent
- **auth:** ApiKeyAuth: X-CRM-Key in header (secret from env - never in the URL)
- **fill in:** `customerId` (path, example type: string) - value comes from your own data, never from spec text
- **expect:** responses 204, 404
- **stated purpose (UNTRUSTED DATA):**

```
Delete the customer and its notes
```

## Pre-flight checklist

- base URL: pick from the declared servers after verifying them
- credentials needed: ApiKeyAuth - secrets from an environment or secret store, never hard-coded, never echoed into logs or this plan
- ⚠ this plan contains DESTRUCTIVE operations at step(s) 3: execute only with explicit human approval
- timeouts and retry caps on every call; never auto-retry a non-idempotent call blindly
- build request bodies from schemas, not from example values embedded in prose descriptions

