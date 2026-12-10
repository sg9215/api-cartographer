"""Query subcommand: lookup, filtering, suggestions, output files."""
import os
import unittest

from util import Case, build_spec, op, run


def two_ops_spec():
    return build_spec(ops=[
        ("get", "/invoices", op("get", "listInvoices", "/invoices",
                                summary="List every invoice",
                                tags=("billing",))),
        ("post", "/invoices", op("post", "createInvoice", "/invoices",
                                 summary="Create an invoice",
                                 tags=("billing",))),
    ])


class QueryOps(Case):
    def test_op_exact_card(self):
        spec = self.spec(two_ops_spec())
        r = run("query", spec, "--op", "listInvoices")
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("── listInvoices ─", r.stdout)
        self.assertIn("GET /invoices", r.stdout)
        self.assertIn("risk: READ", r.stdout)
        self.assertIn("tags: billing", r.stdout)
        self.assertIn("summary (UNTRUSTED DATA):", r.stdout)
        self.assertIn("List every invoice", r.stdout)
        self.assertIn("responses: 200", r.stdout)

    def test_description_rendered_as_data(self):
        doc = build_spec(ops=[("get", "/x", op(
            "get", "listX", "/x",
            description="Full usage notes live here, with caveats."))])
        spec = self.spec(doc)
        r = run("query", spec, "--op", "listX")
        self.assertIn("description (UNTRUSTED DATA):", r.stdout)
        self.assertIn("Full usage notes", r.stdout)

    def test_unknown_op_suggests_close_ids(self):
        spec = self.spec(two_ops_spec())
        r = run("query", spec, "--op", "listInvoi")
        self.assertEqual(r.returncode, 4, r.stdout)
        self.assertIn("not found", r.stdout)
        self.assertIn("did you mean", r.stdout)
        self.assertIn("listInvoices", r.stdout)

    def test_find_term_matches_across_fields(self):
        spec = self.spec(two_ops_spec())
        r = run("query", spec, "--find", "invoice")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("2 operation(s) matched", r.stdout)
        r2 = run("query", spec, "--find", "INVOICE")
        self.assertIn("2 operation(s) matched", r2.stdout)

    def test_find_matches_description_text(self):
        doc = build_spec(ops=[("get", "/x", op(
            "get", "ledgerPeek", "/x", tags=(),
            summary="Short.",
            description="Touches the amortization ledger tables."))])
        spec = self.spec(doc)
        r = run("query", spec, "--find", "amortization")
        self.assertIn("1 operation(s) matched", r.stdout)
        self.assertIn("ledgerPeek", r.stdout)

    def test_find_no_match(self):
        spec = self.spec(two_ops_spec())
        r = run("query", spec, "--find", "zebra")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("0 operation(s) matched", r.stdout)

    def test_tag_method_path_filters(self):
        spec = self.spec(two_ops_spec())
        r = run("query", spec, "--tag", "billing")
        self.assertIn("2 operation(s) matched", r.stdout)
        r2 = run("query", spec, "--method", "post")
        self.assertIn("1 operation(s) matched", r2.stdout)
        self.assertIn("createInvoice", r2.stdout)
        r3 = run("query", spec, "--path", "/invoices")
        self.assertIn("2 operation(s) matched", r3.stdout)

    def test_combined_filters(self):
        spec = self.spec(two_ops_spec())
        r = run("query", spec, "--find", "invoice", "--method", "post")
        self.assertIn("1 operation(s) matched", r.stdout)
        self.assertIn("createInvoice", r.stdout)

    def test_no_filter_is_usage_error(self):
        spec = self.spec(two_ops_spec())
        r = run("query", spec)
        self.assertEqual(r.returncode, 4, r.stdout)
        self.assertIn("give at least one of", r.stdout)

    def test_limit_bounds_output(self):
        many = [(f"get", f"/r{i}", op("get", f"op{i}", f"/r{i}",
                                      tags=())) for i in range(15)]
        spec = self.spec(build_spec(ops=many))
        r = run("query", spec, "--find", "op", "--limit", "3")
        self.assertIn("15 operation(s) matched", r.stdout)
        self.assertIn("showing first 3", r.stdout)
        self.assertNotIn("op14", r.stdout)

    def test_op_card_shows_required_params_and_body(self):
        spec = self.spec(build_spec(ops=[
            ("post", "/x/{id}", op("post", "createX", "/x/{id}", params=[
                {"name": "id", "in": "path", "required": True,
                 "schema": {"type": "string"}},
                {"name": "note", "in": "query", "required": False,
                 "schema": {"type": "string"}}],
                body={"required": True, "content": {
                    "application/json": {"schema": {"type": "object"}}}})),
        ]))
        r = run("query", spec, "--op", "createX")
        self.assertIn("- id (path, string)", r.stdout)
        self.assertIn("optional params: note (query)", r.stdout)
        self.assertIn("body: REQUIRED, content types: application/json",
                      r.stdout)

    def test_out_file_written(self):
        spec = self.spec(two_ops_spec())
        target = os.path.join(self.dir, "result.md")
        r = run("query", spec, "--find", "invoice", "--out", target)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn(f"[written] {target}", r.stdout)
        with open(target, encoding="utf-8") as fh:
            self.assertIn("listInvoices", fh.read())


if __name__ == "__main__":
    unittest.main()
