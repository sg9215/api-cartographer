query · 7 operation(s) matched


── listCustomers ───────────────────────────────
  GET /customers
  risk: READ
  auth: ApiKeyAuth · tags: customers
  optional params: limit (query), since (query)
  body: none
  responses: 200, 401
  summary (UNTRUSTED DATA):
  ```
  List customers, newest first
  ```

── createCustomer ──────────────────────────────
  POST /customers
  risk: CREATE · NOT idempotent
  auth: ApiKeyAuth · tags: customers
  body: REQUIRED, content types: application/json
  responses: 201, 401
  summary (UNTRUSTED DATA):
  ```
  Create a customer from a draft
  ```

── getCustomer ─────────────────────────────────
  GET /customers/{customerId}
  risk: READ
  auth: ApiKeyAuth · tags: customers
  required params:
    - customerId (path, string)
  body: none
  responses: 200, 404
  summary (UNTRUSTED DATA):
  ```
  Fetch one customer
  ```

── replaceCustomer ─────────────────────────────
  PUT /customers/{customerId}
  risk: MODIFY
  auth: ApiKeyAuth · tags: customers
  required params:
    - customerId (path, string)
  body: REQUIRED, content types: application/json
  responses: 200, 404
  summary (UNTRUSTED DATA):
  ```
  Replace the customer record
  ```

── deleteCustomer ──────────────────────────────
  DELETE /customers/{customerId}
  risk: DESTRUCTIVE · DEPRECATED
  auth: ApiKeyAuth · tags: customers
  required params:
    - customerId (path, string)
  body: none
  responses: 204, 404
  summary (UNTRUSTED DATA):
  ```
  Delete the customer and its notes
  ```

── listNotes ───────────────────────────────────
  GET /customers/{customerId}/notes
  risk: READ
  auth: ApiKeyAuth · tags: notes
  required params:
    - customerId (path, string)
  body: none
  responses: 200, 404
  summary (UNTRUSTED DATA):
  ```
  List notes attached to a customer
  ```

── addNote ─────────────────────────────────────
  POST /customers/{customerId}/notes
  risk: CREATE · NOT idempotent
  auth: ApiKeyAuth · tags: notes
  required params:
    - customerId (path, string)
  body: REQUIRED, content types: application/json
  responses: 201, 404
  summary (UNTRUSTED DATA):
  ```
  Attach a note to a customer
  ```
