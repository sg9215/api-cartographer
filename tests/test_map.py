"""Capability-map behavior: extraction, classification, rendering."""
import json
import os
import unittest

from util import Case, build_spec, op, run


class MapBasics(Case):
    def test_map_clean_two_ops(self):
        spec = self.spec(build_spec(ops=[
            ("get", "/x", op("get", "listX", "/x")),
            ("post", "/x", op("post", "createX", "/x",
                              summary="Creates a thing.",
                              body={"required": True, "content": {
                                  "application/json": {
                                      "schema": {"type": "object"}}}})),
        ]))
        r = run("map", spec, "--out", self.out_dir)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("map: 2 operations", r.stdout)
        md = self.read("map.md")
        self.assertIn("# API map - Test API (v1.0.0)", md)
        self.assertIn("OpenAPI 3.0.3", md)
        self.assertIn("| listX | GET /x | READ |", md)
        self.assertIn("| createX | POST /x | CREATE | n |", md)
        self.assertIn("body!", md)

    def test_map_json_roundtrip(self):
        spec = self.spec(build_spec(ops=[
            ("get", "/x", op("get", "listX", "/x")),
        ]))
        r = run("map", spec, "--out", self.out_dir)
        self.assertEqual(r.returncode, 0, r.stdout)
        data = self.read_json("map.json")
        self.assertEqual(data["tool"], "cartographer/1.0.0")
        self.assertEqual(data["operation_count"], 1)
        entry = data["operations"][0]
        self.assertEqual(entry["operationId"], "listX")
        self.assertEqual(entry["risk"], "READ")
        self.assertTrue(entry["idempotent"])
        self.assertTrue(data["scan_complete"])

    def test_empty_spec_paths(self):
        spec = self.spec(build_spec(ops=[]))
        r = run("map", spec, "--out", self.out_dir)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("map: 0 operations", r.stdout)
        md = self.read("map.md")
        self.assertIn("no servers declared", md)
        self.assertIn("no security schemes declared", md)

    def test_risk_classes_and_idempotency(self):
        ops = [(m, "/y", op(m, f"op_{m}", "/y")) for m in
               ("get", "post", "put", "patch", "delete", "head")]
        spec = self.spec(build_spec(ops=ops))
        r = run("map", spec, "--out", self.out_dir)
        self.assertEqual(r.returncode, 0, r.stdout)
        md = self.read("map.md")
        self.assertIn("| op_get | GET /y | READ | Y |", md)
        self.assertIn("| op_post | POST /y | CREATE | n |", md)
        self.assertIn("| op_put | PUT /y | MODIFY | Y |", md)
        self.assertIn("| op_patch | PATCH /y | MODIFY | n |", md)
        self.assertIn("| op_delete | DELETE /y | DESTRUCTIVE | Y |", md)
        self.assertIn("| op_head | HEAD /y | READ | Y |", md)

    def test_danger_words_marked(self):
        spec = self.spec(build_spec(ops=[
            ("post", "/admin/purge-all", op("post", "purgeAll",
                                            "/admin/purge-all")),
        ]))
        r = run("map", spec, "--out", self.out_dir)
        self.assertEqual(r.returncode, 0, r.stdout)
        md = self.read("map.md")
        self.assertIn("danger:", md)
        self.assertIn("purge", md)

    def test_deprecated_flag(self):
        spec = self.spec(build_spec(ops=[
            ("get", "/x", op("get", "listX", "/x", deprecated=True)),
        ]))
        r = run("map", spec, "--out", self.out_dir)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("deprecated", self.read("map.md"))

    def test_synthesized_operation_id_when_missing(self):
        raw = op("get", "ignored", "/v1/things/{id}", tags=())
        del raw["operationId"]
        spec = self.spec(build_spec(
            ops=[("get", "/v1/things/{id}", raw)]))
        r = run("map", spec, "--out", self.out_dir)
        self.assertEqual(r.returncode, 0, r.stdout)
        md = self.read("map.md")
        self.assertIn("get_v1_things_id", md)

    def test_servers_and_variables_listed(self):
        spec = self.spec(build_spec(ops=[
            ("get", "/x", op("get", "listX", "/x")),
        ], servers=[{"url": "https://a.example.com/{ver}",
                     "variables": {"ver": {}}}],
            schemes={"key": {"type": "apiKey", "name": "K", "in": "header"}},
            security=[{"key": []}]))
        r = run("map", spec, "--out", self.out_dir)
        self.assertEqual(r.returncode, 0, r.stdout)
        md = self.read("map.md")
        self.assertIn("https://a.example.com/{ver}", md)
        self.assertIn("ver", md)
        self.assertIn("| key | apiKey | K in header |", md)
        data = self.read_json("map.json")
        self.assertEqual(data["servers"][0]["variables"], ["ver"])

    def test_map_bytes_line_is_consistent(self):
        spec = self.spec(build_spec(ops=[
            ("get", "/x", op("get", "listX", "/x")),
        ]))
        run("map", spec, "--out", self.out_dir)
        md = self.read("map.md")
        actual = len(md.encode("utf-8"))
        self.assertIn(f"this map: {actual:,} bytes", md)


class ParamAndAuthSemantics(Case):
    def test_path_level_params_inherit_and_override(self):
        shared = {"name": "id", "in": "path", "required": True,
                  "schema": {"type": "string"}}
        doc = build_spec(ops=[
            ("get", "/x/{id}", op("get", "getX", "/x/{id}", tags=(),
                                  params=())),
            ("post", "/x/{id}", op("post", "createX", "/x/{id}", tags=(),
                                   params=[{"name": "verbose", "in": "query",
                                            "required": False,
                                            "schema": {"type": "boolean"}}])),
        ])
        doc["paths"]["/x/{id}"]["parameters"] = [shared]
        spec = self.spec(doc)
        r = run("query", spec, "--op", "getX")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("- id (path, string)", r.stdout)
        r2 = run("query", spec, "--op", "createX")
        self.assertIn("optional params: verbose (query)", r2.stdout)

    def test_security_inheritance_and_local_override(self):
        schemes = {"k": {"type": "apiKey", "name": "K", "in": "header"}}
        spec = self.spec(build_spec(ops=[
            ("get", "/a", op("get", "authed", "/a")),
            ("get", "/b", op("get", "anon", "/b", security=[])),
        ], schemes=schemes, security=[{"k": []}]))
        r = run("map", spec, "--out", self.out_dir)
        self.assertEqual(r.returncode, 0, r.stdout)
        md = self.read("map.md")
        self.assertIn("| authed | GET /a | READ | Y | k |", md)
        self.assertIn("| anon | GET /b | READ | Y | anon |", md)

    def test_required_params_in_table(self):
        spec = self.spec(build_spec(ops=[
            ("get", "/x", op("get", "listX", "/x", params=[
                {"name": "q", "in": "query", "required": True,
                 "schema": {"type": "string"}},
                {"name": "opt", "in": "query", "required": False,
                 "schema": {"type": "integer"}}])),
        ]))
        r = run("map", spec, "--out", self.out_dir)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("q (query)", self.read("map.md"))

    def test_tag_grouping_and_untagged(self):
        spec = self.spec(build_spec(ops=[
            ("get", "/a", op("get", "a", "/a", tags=("group1",))),
            ("get", "/b", op("get", "b", "/b", tags=())),
        ]))
        r = run("map", spec, "--out", self.out_dir)
        self.assertEqual(r.returncode, 0, r.stdout)
        md = self.read("map.md")
        self.assertIn("### group1 (1 op)", md)
        self.assertIn("### (untagged) (1 op)", md)


class Truncation(Case):
    def test_long_summary_truncated_in_json(self):
        long_summary = "plain words only here " * 30
        spec = self.spec(build_spec(ops=[
            ("get", "/x", op("get", "listX", "/x", summary=long_summary)),
        ]))
        r = run("map", spec, "--out", self.out_dir)
        self.assertEqual(r.returncode, 0, r.stdout)
        data = self.read_json("map.json")
        self.assertTrue(data["operations"][0]["summary"].endswith("..."))
        self.assertLess(len(data["operations"][0]["summary"]), 210)

    def test_long_alphanumeric_run_redacted_as_credential_shaped(self):
        blob = "B" * 300
        spec = self.spec(build_spec(ops=[
            ("get", "/x", op("get", "listX", "/x", summary=blob)),
        ]))
        run("map", spec, "--out", self.out_dir)
        data = self.read_json("map.json")
        self.assertIn("[REDACTED:credential-shaped]",
                      data["operations"][0]["summary"])

    def test_map_bytes_ratio_line_present(self):
        spec = self.spec(build_spec(ops=[
            ("get", "/x", op("get", "listX", "/x")),
        ]))
        run("map", spec, "--out", self.out_dir)
        self.assertIn("raw spec:", self.read("map.md"))


if __name__ == "__main__":
    unittest.main()
