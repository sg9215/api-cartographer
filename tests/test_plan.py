"""Plan subcommand: dry-run plans, gates, errors."""
import unittest

from util import Case, build_spec, op, run


def crm_like_spec():
    return build_spec(
        ops=[
            ("get", "/customers", op("get", "listCustomers", "/customers",
                                     tags=("customers",))),
            ("post", "/customers", op("post", "createCustomer",
                                      "/customers", tags=("customers",),
                                      body={"required": True, "content": {
                                          "application/json": {
                                              "schema": {"type": "object"}}}})),
            ("delete", "/customers/{id}", op(
                "delete", "deleteCustomer", "/customers/{id}",
                tags=("customers",),
                params=[{"name": "id", "in": "path", "required": True,
                         "schema": {"type": "string"}}])),
        ],
        schemes={"ApiKeyAuth": {"type": "apiKey", "name": "X-CRM-Key",
                                "in": "header"}},
        security=[{"ApiKeyAuth": []}])


class PlanBasics(Case):
    def test_plan_renders_ordered_steps(self):
        spec = self.spec(crm_like_spec())
        r = run("plan", spec, "--ops",
                "listCustomers,createCustomer", "--out", self.out_dir)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        md = self.read("plan.md")
        self.assertIn("# Dry-run call plan - Test API (v1.0.0)", md)
        self.assertIn("## Step 1 - listCustomers", md)
        self.assertIn("## Step 2 - createCustomer", md)
        self.assertIn("`GET /customers`", md)
        self.assertIn("`POST /customers`", md)
        self.assertIn("DRY RUN ONLY", md)

    def test_destructive_step_gates_and_checklist(self):
        spec = self.spec(crm_like_spec())
        r = run("plan", spec, "--ops",
                "listCustomers,deleteCustomer", "--out", self.out_dir)
        self.assertEqual(r.returncode, 0, r.stdout)
        md = self.read("plan.md")
        self.assertIn("(DESTRUCTIVE - human approval before executing)", md)
        self.assertIn("DESTRUCTIVE operations at step(s) 2", md)

    def test_fill_in_params(self):
        spec = self.spec(crm_like_spec())
        r = run("plan", spec, "--ops", "deleteCustomer",
                "--out", self.out_dir)
        md = self.read("plan.md")
        self.assertIn("**fill in:** `id` (path, example type: string)", md)

    def test_auth_notes_rendered(self):
        spec = self.spec(crm_like_spec())
        r = run("plan", spec, "--ops", "listCustomers",
                "--out", self.out_dir)
        md = self.read("plan.md")
        self.assertIn("ApiKeyAuth: X-CRM-Key in header", md)
        self.assertIn("never in the URL", md)
        self.assertIn("credentials needed: ApiKeyAuth", md)

    def test_non_idempotent_warning(self):
        spec = self.spec(crm_like_spec())
        r = run("plan", spec, "--ops", "createCustomer",
                "--out", self.out_dir)
        self.assertIn("NOT idempotent", self.read("plan.md"))

    def test_space_separated_ops_accepted(self):
        spec = self.spec(crm_like_spec())
        r = run("plan", spec, "--ops", "listCustomers createCustomer",
                "--out", self.out_dir)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("## Step 2 - createCustomer", self.read("plan.md"))

    def test_unknown_op_aborts_with_hint(self):
        spec = self.spec(crm_like_spec())
        r = run("plan", spec, "--ops", "listCustomers,nope",
                "--out", self.out_dir)
        self.assertEqual(r.returncode, 4, r.stdout)
        self.assertIn("unknown operation id(s): nope", r.stdout)
        self.assertIn("query --find", r.stdout)

    def test_empty_ops_rejected(self):
        spec = self.spec(crm_like_spec())
        r = run("plan", spec, "--ops", ",", "--out", self.out_dir)
        self.assertEqual(r.returncode, 4, r.stdout)

    def test_too_many_ops_rejected(self):
        ids = ",".join(f"op{i}" for i in range(51))
        spec = self.spec(build_spec(
            ops=[(f"get", f"/p{i}", op("get", f"op{i}", f"/p{i}", tags=()))
                 for i in range(51)]))
        r = run("plan", spec, "--ops", ids, "--out", self.out_dir)
        self.assertEqual(r.returncode, 4, r.stdout)
        self.assertIn("1..50", r.stdout)

    def test_anonymous_op_noted(self):
        spec = self.spec(build_spec(ops=[
            ("post", "/x", op("post", "anonPost", "/x", security=[])),
        ]))
        r = run("plan", spec, "--ops", "anonPost", "--out", self.out_dir)
        self.assertEqual(r.returncode, 0, r.stdout)
        md = self.read("plan.md")
        self.assertIn("no auth on this operation", md)
        self.assertIn("verify that this is intended", md)

    def test_no_servers_note_in_checklist(self):
        spec = self.spec(crm_like_spec())
        doc = __import__("json").load(open(spec))
        doc.pop("servers", None)
        with open(spec, "w") as fh:
            __import__("json").dump(doc, fh)
        r = run("plan", spec, "--ops", "listCustomers",
                "--out", self.out_dir)
        md = self.read("plan.md")
        self.assertIn("none declared - ask the API provider", md)


if __name__ == "__main__":
    unittest.main()
