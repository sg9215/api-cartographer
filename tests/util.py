"""Shared helpers for the api-cartographer test suite (black-box CLI)."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ENGINE = os.path.join(REPO, "cartographer.py")
PY = sys.executable


def run(*args, timeout=60):
    cmd = [PY, ENGINE] + [str(a) for a in args]
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)


def write_spec(directory, spec, name="spec.json"):
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(spec, fh)
    return path


class Case(unittest.TestCase):
    """A temp workspace with the repo fixtures copied in."""

    def setUp(self):
        self.dir = tempfile.mkdtemp(prefix="carto-test-")
        self.addCleanup(shutil.rmtree, self.dir, ignore_errors=True)
        self.out_dir = os.path.join(self.dir, "out")

    def spec(self, doc, name="spec.json"):
        return write_spec(self.dir, doc, name)

    def read(self, *rel):
        with open(os.path.join(self.out_dir, *rel), encoding="utf-8") as fh:
            return fh.read()

    def read_json(self, *rel):
        with open(os.path.join(self.out_dir, *rel), encoding="utf-8") as fh:
            return json.load(fh)


def op(method="get", oid="doThing", path=None, summary="Does the thing.",
       tags=("things",), params=(), responses=None, security=None,
       deprecated=False, body=None, description=None):
    """Build one OpenAPI operation object (dict)."""
    out_op = {"operationId": oid, "summary": summary,
              "tags": list(tags), "parameters": list(params)}
    if description is not None:
        out_op["description"] = description
    if deprecated:
        out_op["deprecated"] = True
    if body is not None:
        out_op["requestBody"] = body
    if security is not None:
        out_op["security"] = security
    out_op["responses"] = responses if responses is not None else {
        "200": {"description": "OK", "content": {
            "application/json": {"schema": {"type": "object"}}}}}
    return out_op


def build_spec(ops=(), openapi="3.0.3", title="Test API", version="1.0.0",
               servers=None, schemes=None, security=None, info_extra=None,
               description=None):
    """Assemble a minimal OpenAPI 3 doc from (method, path, opdict) tuples."""
    doc = {"openapi": openapi,
           "info": {"title": title, "version": version},
           "paths": {}}
    if description is not None:
        doc["info"]["description"] = description
    if info_extra:
        doc["info"].update(info_extra)
    if servers is not None:
        doc["servers"] = servers
    if security is not None:
        doc["security"] = security
    components = {}
    if schemes:
        components["securitySchemes"] = schemes
    if components:
        doc["components"] = components
    for method, path, opobj in ops:
        doc["paths"].setdefault(path, {})[method] = opobj
    return doc
