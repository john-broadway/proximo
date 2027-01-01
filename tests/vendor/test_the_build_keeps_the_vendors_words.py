"""The build shows a parameter's words as the vendor published them for that call, and no others.

Proximo does not change the words of the vendor. The vendor stage (`scripts/build_governance_table.py`)
keeps each parameter's words under the vendor's own keys, and `planner.plan` shows them. Every expected
word below is a literal copied from Proxmox's published API document, never from the code under test. That
document is pve-apidoc.js, the cache the vendor stage builds from.
"""
from __future__ import annotations

import gzip
import importlib.util
import json
import pathlib
from dataclasses import dataclass

import pytest

from proximo.core import engine, planner
from proximo.vendor import wire

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent


@pytest.fixture(scope="module")
def bgt():
    spec = importlib.util.spec_from_file_location("bgt_words", ROOT / "scripts" / "build_governance_table.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture
def config(tmp_path):
    @dataclass(frozen=True)
    class _Config(wire.Remote):
        ledger_log_path: str = ""
        ledger_key_path: str | None = None

    return _Config("pve", "https://unreachable.invalid:8006/api2/json", "/dev/null",
                ledger_log_path=str(tmp_path / "audit.log"))


def _build(bgt, monkeypatch, tmp_path, tree):
    """The vendor stage, run over `tree` as the one product it reads."""
    (tmp_path / "pve-apidoc.js").write_text("const apiSchema = " + json.dumps(tree) + ";")
    monkeypatch.setattr(bgt.api_tree, "PRODUCTS", ("pve",))
    monkeypatch.setattr(bgt, "gates", lambda: {})
    return bgt.build(tmp_path)


def _row(rows, method, path):
    return next(r for r in rows if (r["method"], r["path"]) == (method, path))


# --- the vendor's words for the parameters of POST /nodes/{node}/qemu, as the document publishes them ---

QEMU = "/nodes/{node}/qemu"
SHARES = ("Amount of memory shares for auto-ballooning. The larger the number is, the more memory this VM gets. "
          "Number is relative to weights of all other running VMs. Using zero disables auto-ballooning. "
          "Auto-ballooning is done by pvestatd.")
EXPECTED = {
    "shares": {"type": "integer", "optional": True, "description": SHARES, "default": 1000, "minimum": 0,
               "maximum": 50000},
    "bios": {"type": "string", "optional": True, "description": "Select BIOS implementation.",
             "default": "seabios", "enum": ["seabios", "ovmf"]},
    "force": {"type": "boolean", "optional": True, "description": "Allow to overwrite existing VM.",
              "requires": "archive"},
    "vmid": {"type": "integer", "optional": False, "description": "The (unique) ID of the VM.",
             "minimum": 100, "maximum": 999999999},
}


def test_the_shipped_vendor_table_carries_exactly_the_words_the_vendor_published():
    """The tracked `records/vendor.json.gz`, the table the one JSON is built from, holds the vendor's words."""
    rows = json.loads(gzip.decompress((ROOT / "records" / "vendor.json.gz").read_bytes()))
    got = next(r for r in rows if (r["product"], r["method"], r["path"]) == ("pve", "POST", QEMU))["params"]
    for name, words in EXPECTED.items():
        assert got[name] == words, name


def test_a_built_row_carries_the_words_of_a_document_written_as_the_vendor_wrote_it(bgt, monkeypatch, tmp_path):
    """The same words, from a document written here, so a checkout without the cache still holds the build."""
    spec = {
        "shares": {"default": 1000, "description": SHARES, "maximum": 50000, "minimum": 0, "optional": 1,
                   "type": "integer", "typetext": "<integer> (0 - 50000)"},
        "bios": {"default": "seabios", "description": "Select BIOS implementation.", "enum": ["seabios", "ovmf"],
                 "optional": 1, "type": "string"},
        "force": {"description": "Allow to overwrite existing VM.", "optional": 1, "requires": "archive",
                  "type": "boolean", "typetext": "<boolean>"},
        "vmid": {"description": "The (unique) ID of the VM.", "format": "pve-vmid", "maximum": 999999999,
                 "minimum": 100, "type": "integer", "typetext": "<integer> (100 - 999999999)"},
    }
    node = {"path": QEMU, "text": "qemu", "info": {"POST": {"permissions": {"user": "all"},
                                                           "parameters": {"properties": spec}}}}
    got = _row(_build(bgt, monkeypatch, tmp_path, [node]), "POST", QEMU)["params"]
    for name, words in EXPECTED.items():
        assert got[name] == words, name


# --- a union: a word is the parameter's only where every variant that carries the parameter says it ----

HA = "/cluster/ha/rules"
SAME_SAY = ("Describes whether the HA resources are supposed to be kept on the same node ('positive'), "
            "or are supposed to be kept on separate nodes ('negative').")


def _affinity_variants(node_says, same_says):
    return {"allOf": [
        {"additionalProperties": 0, "properties": {}},
        {"type-property": "type", "type-property-schema": {"type": "string", "enum": ["node-affinity",
                                                                                       "resource-affinity"]},
         "oneOf": [
             {"properties": {"affinity": {"default": "positive", "description": node_says,
                                          "enum": ["positive", "negative"], "optional": 1, "type": "string"}}},
             {"properties": {"affinity": {"description": same_says, "enum": ["positive", "negative"],
                                          "optional": 0, "type": "string"}}},
         ]}]}


def test_a_word_the_variants_do_not_agree_on_is_not_shown_for_the_parameter(bgt, monkeypatch, tmp_path):
    """The document gives `affinity` a default for the node-affinity rule only, and a different sentence
    for each rule. A word kept from the first variant would show a resource-affinity rule a default the
    vendor did not publish for it."""
    node_says = ("Describes whether the HA resources are supposed to be placed on the given nodes ('positive'), "
                 "or are supposed to be placed on any but the given nodes ('negative').")
    node = {"path": HA, "text": "rules", "info": {"POST": {
        "permissions": {"user": "all"}, "parameters": _affinity_variants(node_says, SAME_SAY)}}}
    got = _row(_build(bgt, monkeypatch, tmp_path, [node]), "POST", HA)["params"]["affinity"]
    assert got == {"type": "string", "optional": True, "description": "", "enum": ["positive", "negative"]}


def test_the_shipped_table_shows_no_affinity_default_for_either_ha_rule_path():
    for method, path in (("POST", HA), ("PUT", "/cluster/ha/rules/{rule}")):
        got = engine.resolve("pve", method, path).params["affinity"]
        assert got["enum"] == ["positive", "negative"], (method, path)
        assert "default" not in got and got["description"] == "", (method, path)


# --- a path placeholder is not an omitted parameter, even when the vendor publishes it as one ----------

def test_a_path_bound_parameters_default_is_not_listed_as_one_the_call_applies(config):
    """POST /nodes/{node}/ceph/fs/{name} publishes `name` as a parameter with the default 'cephfs'. Here the
    path names the filesystem, so the plan lists the defaults of `add-storage` and `pg_num` only."""
    path = "/nodes/pve1/ceph/fs/myfs"
    out = planner.plan(engine.resolve("pve", "POST", path), {}, path, config=config, ledger_config=config)
    assert out["published"]["defaults"] == {"add-storage": 0, "pg_num": 128}

