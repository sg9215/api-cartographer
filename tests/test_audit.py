"""Audit subcommand: every SPEC code, exit codes, ordering."""
import json
import unittest

from util import Case, build_spec, op, run


def minimal():
    return build_spec(ops=[
        ("get", "/x", op("get", "listX", "/x")),
    ], schemes={"k": {"type": "apiKey", "name": "K", "in": "header"}},
        security=[{"k": []}], servers=[{"url": "https://a.example.com"}])


class AuditCodes(Case):
    def audit(self, doc):
        spec = self.spec(doc)
        return run("audit", spec, "--out", self.out_dir), spec

    def test_clean_spec_exits_zero(self):
        r, _ = self.audit(minimal())
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("clean (heuristic scan)", r.stdout)
        md = self.read("audit.md")
        self.assertIn("No spec defects and no flagged text", md)

    def test_spec001_dangling_ref(self):
        doc = minimal()
        doc["paths"]["/x"]["get"]["responses"]["200"]["content"] = \
            {"application/json": {"schema": {"$ref": "#/components/schemas/Ghost"}}}
        r, _ = self.audit(doc)
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("SPEC-001", self.read("audit.md"))

    def test_spec002_duplicate_operation_id(self):
        doc = minimal()
        doc["paths"]["/y"] = {"get": op("get", "listX", "/y")}
        r, _ = self.audit(doc)
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("SPEC-002", self.read("audit.md"))
        self.assertIn("used by GET /x; GET /y", self.read("audit.md"))

    def test_spec003_undeclared_path_template_var(self):
        doc = minimal()
        doc["paths"]["/x/{tid}"] = {"get": op("get", "getX", "/x/{tid}")}
        r, _ = self.audit(doc)
        self.assertIn("SPEC-003", self.read("audit.md"))
        self.assertIn("tid", self.read("audit.md"))

    def test_spec004_param_without_schema(self):
        doc = minimal()
        doc["paths"]["/x"]["get"]["parameters"] = [
            {"name": "cursor", "in": "query", "required": False}]
        r, _ = self.audit(doc)
        self.assertIn("SPEC-004", self.read("audit.md"))

    def test_spec005_no_responses(self):
        doc = minimal()
        doc["paths"]["/x"]["get"]["responses"] = {}
        r, _ = self.audit(doc)
        self.assertIn("SPEC-005", self.read("audit.md"))

    def test_spec006_no_2xx_schema(self):
        doc = minimal()
        doc["paths"]["/x"]["get"]["responses"] = {
            "200": {"description": "OK"}}
        r, _ = self.audit(doc)
        self.assertIn("SPEC-006", self.read("audit.md"))

    def test_spec007_anonymous_mutating(self):
        doc = minimal()
        doc["paths"]["/x"]["post"] = op("post", "createX", "/x", security=[])
        r, _ = self.audit(doc)
        md = self.read("audit.md")
        self.assertIn("SPEC-007", md)
        self.assertIn("anonymous", md)

    def test_spec007_not_fired_for_read_ops(self):
        doc = minimal()
        doc["paths"]["/x"]["get"]["security"] = []
        r, _ = self.audit(doc)
        self.assertNotIn("SPEC-007", self.read("audit.md"))

    def test_spec008_deprecated(self):
        doc = minimal()
        doc["paths"]["/x"]["get"]["deprecated"] = True
        r, _ = self.audit(doc)
        self.assertIn("SPEC-008", self.read("audit.md"))

    def test_spec010_http_server(self):
        doc = minimal()
        doc["servers"] = [{"url": "http://plain.example.com"}]
        r, _ = self.audit(doc)
        self.assertIn("SPEC-010", self.read("audit.md"))
        self.assertIn("plaintext http", self.read("audit.md"))

    def test_spec010_http_localhost_not_flagged(self):
        doc = minimal()
        doc["servers"] = [{"url": "http://localhost:8080"}]
        r, _ = self.audit(doc)
        md = self.read("audit.md")
        self.assertNotIn("SPEC-010", md)

    def test_spec011_private_server(self):
        for url in ("https://10.0.5.9/v1", "https://192.168.1.1",
                    "https://172.20.0.1", "https://169.254.1.1",
                    "https://db.local"):
            doc = minimal()
            doc["servers"] = [{"url": url}]
            r, _ = self.audit(doc)
            self.assertIn("SPEC-011", self.read("audit.md"), url)

    def test_spec009_unparseable_url(self):
        doc = minimal()
        doc["servers"] = [{"url": "https://[::1"}]  # invalid IPv6 literal
        r, _ = self.audit(doc)
        self.assertIn("SPEC-009", self.read("audit.md"))

    def test_exit_2_when_any_finding(self):
        doc = minimal()
        doc["paths"]["/x"]["get"]["deprecated"] = True
        r, _ = self.audit(doc)
        self.assertEqual(r.returncode, 2, r.stdout)
        self.assertIn("exit 2: findings need review", r.stdout)

    def test_findings_sorted_high_to_low(self):
        doc = minimal()
        doc["paths"]["/x"]["get"]["deprecated"] = True       # LOW
        doc["paths"]["/x"]["post"] = op("post", "createX", "/x",
                                        security=[])          # HIGH
        doc["servers"] = [{"url": "http://plain.example.com"}]  # MEDIUM
        r, _ = self.audit(doc)
        md = self.read("audit.md")
        first_high = md.index("| 1 | HIGH")
        last_low = md.index("SPEC-008", md.index("| # |"))
        self.assertLess(first_high, md.index("MEDIUM"))
        self.assertLess(md.index("MEDIUM"), md.index("| 3 | LOW"))

    def test_audit_json_structure(self):
        r, _ = self.audit(minimal())
        self.assertEqual(r.returncode, 0, r.stdout)
        data = self.read_json("audit.json")
        self.assertEqual(data["finding_count"], 0)
        self.assertTrue(data["scan_complete"])
        doc = minimal()
        doc["paths"]["/x"]["get"]["deprecated"] = True
        r, _ = self.audit(doc)
        data = self.read_json("audit.json")
        self.assertEqual(data["finding_count"], 1)
        self.assertEqual(data["findings"][0]["code"], "SPEC-008")

    def test_non_operation_path_keys_ignored(self):
        doc = minimal()
        doc["paths"]["/x"]["summary"] = "path-level summary text"
        r, _ = self.audit(doc)
        self.assertEqual(r.returncode, 0, r.stdout)


if __name__ == "__main__":
    unittest.main()
