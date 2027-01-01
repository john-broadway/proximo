"""The OpenAPI document of the REST door, over the six tools.

The document is built from the definitions of the tools (`proximo.core.tools.TOOLS`). One POST
path for each tool; the request schema is the schema of the tool for the estate.
"""
from __future__ import annotations

import json

import proximo
from proximo.core import tools
from proximo.doors.rest import build_openapi
from proximo.operator import sites


def _doc():
    return build_openapi(sites.at_start())


def test_one_post_path_per_tool():
    doc = _doc()
    assert list(doc["paths"]) == [f"/tools/{t.name}" for t in tools.TOOLS]
    assert len(doc["paths"]) == 6
    for path in doc["paths"].values():
        assert set(path) == {"post"}


def test_operation_id_and_schema_come_from_the_tool():
    estate = sites.at_start()
    doc = build_openapi(estate)
    by_name = {t.name: t for t in tools.TOOLS}
    for path, spec in doc["paths"].items():
        name = path.removeprefix("/tools/")
        op = spec["post"]
        assert op["operationId"] == name and op["description"] == by_name[name].description
        assert op["requestBody"]["content"]["application/json"]["schema"] == by_name[name].schema(estate)
        assert op["requestBody"]["required"] is bool(by_name[name].schema(estate).get("required"))


def test_the_document_is_for_the_estate_that_it_is_given(estate):
    """With one remote in the sites file, no tool takes `remote`. With more, plan, read and call do."""
    one = {"lab": {"pve": dict(estate.tables["lab"]["pve"])}}

    def takes(tables):
        estate.write(tables)
        body = build_openapi(sites.at_start())["paths"]["/tools/proximo_read"]["post"]["requestBody"]
        return sorted(body["content"]["application/json"]["schema"]["properties"])
    assert "remote" not in takes(one)
    assert "remote" in takes({"lab": {"pve": one["lab"]["pve"], "pve2": one["lab"]["pve"]}})


def test_version_matches_package():
    assert _doc()["info"]["version"] == proximo.__version__


def test_the_document_declares_the_bearer_scheme():
    doc = _doc()
    assert doc["components"]["securitySchemes"]["bearerAuth"]["scheme"] == "bearer"
    assert doc["security"] == [{"bearerAuth": []}]


def test_doc_is_json_serializable():
    json.dumps(_doc())
