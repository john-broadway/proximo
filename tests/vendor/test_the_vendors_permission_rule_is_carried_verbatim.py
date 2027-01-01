"""The vendor's permission rule, carried verbatim.

Each api-viewer publishes, per call, the rule Proxmox enforces. The rule is one of these:

- a privilege on a path (PVE's list form, PBS and PDM's dict form, either under an `or`/`and`);
- a role (PMG);
- `user: all|world`.

It has a description where the vendor says more in words. `records/vendor.json.gz` and the shipped JSON carry
it, so a refusal of the vendor that names no grant can say the rule. The build refuses a rule
whose shape it does not know, with its words.
"""
from __future__ import annotations

import gzip
import json
import pathlib

import pytest

from proximo.vendor import api_tree

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent


def _vendor() -> list[dict]:
    return json.loads(gzip.decompress((ROOT / "records" / "vendor.json.gz").read_bytes()))


def test_every_vendor_row_carries_the_rule_column():
    rows = _vendor()
    assert rows and all("permissions" in r for r in rows)


def test_the_rule_is_published_on_1831_of_1888_calls():
    """The counts, for each product, are those of the four api-viewers: (calls, calls with a rule)."""
    have: dict[str, list[int]] = {}
    for r in _vendor():
        have.setdefault(r["product"], [0, 0])
        have[r["product"]][0] += 1
        have[r["product"]][1] += bool(r["permissions"])
    assert have == {"pve": [716, 701], "pbs": [374, 353], "pmg": [425, 404], "pdm": [373, 373]}


def test_every_rule_carried_has_a_shape_the_build_knows():
    for r in _vendor():
        assert api_tree.rule_problem(r["permissions"], r["product"]) is None, (r["product"], r["method"], r["path"])


def test_the_shipped_json_carries_the_same_rule():
    shipped = json.loads(gzip.decompress(
        (ROOT / "src" / "proximo" / "vendor" / "proximo.json.gz").read_bytes()))
    by = {(r["product"], r["method"], r["path"]): r.get("permissions", "MISSING") for r in shipped["rows"]}
    for r in _vendor():
        assert by[(r["product"], r["method"], r["path"])] == r["permissions"]


_PERM = ["perm", "/", ["Sys.Audit"]]
_DICT = {"path": [], "privs": ["Sys.Audit"], "partial": False}


# ONE DEFECT PER CASE: in a case with two defects, the second guard hides a fault of the first.
# Each case is a known-good rule with exactly one thing wrong.
@pytest.mark.parametrize("rule, product, says", [
    ("all", "pve", "a mapping"),
    ({}, "pve", "empty"),
    ({"check": _PERM, "surprise": 1}, "pve", "surprise"),
    ({"user": "everyone"}, "pve", "user"),
    ({"description": 7, "user": "all"}, "pve", "description"),
    ({"user": "all"}, "pxx", "no rule grammar"),
    # the product split: each product writes its own form
    ({"check": _DICT}, "pve", "writes a list"),
    ({"check": _PERM}, "pbs", "writes {path"),
    ({"check": ["admin"]}, "pve", "head the map does not know"),
    ({"check": ["new-pve-head", "/vms/{vmid}"]}, "pve", "head the map does not know"),
    ({"check": _PERM}, "pmg", "PMG roles"),
    ({"check": ["admin", "superuser"]}, "pmg", "PMG roles"),
    ({"check": []}, "pmg", "PMG roles"),
    ({"or": [{"check": _DICT}]}, "pve", "unknown key"),
    # PVE perm, one defect each
    ({"check": ["perm", "/"]}, "pve", "perm is not"),
    ({"check": ["perm", "/", []]}, "pve", "perm is not"),
    ({"check": ["perm", "/", [7]]}, "pve", "perm is not"),
    ({"check": ["perm", "", ["Sys.Audit"]]}, "pve", "perm is not"),
    ({"check": ["perm", 7, ["Sys.Audit"]]}, "pve", "perm is not"),
    ({"check": ["perm", "/", ["Sys.Audit"], "any", 0]}, "pve", "option the map does not know"),
    ({"check": ["perm", "/", ["Sys.Audit"], "bogus", None, {}]}, "pve", "option the map does not know"),
    # PVE or / and, one defect each
    ({"check": ["or"]}, "pve", "does not hold checks"),
    ({"check": ["or", _PERM, "x"]}, "pve", "does not hold checks"),
    ({"check": ["or", ["perm", 7, ["A"]], _PERM]}, "pve", "or: perm is not"),
    ({"check": ["and", ["or", ["perm", "/", []], _PERM], _PERM]}, "pve", "and: or: perm is not"),
    ({"check": ["or", ["admin"], _PERM]}, "pve", "or: has a head"),
    # PVE's other heads, one defect each
    ({"check": ["userid-param"]}, "pve", "userid-param is not"),
    ({"check": ["userid-param", 7]}, "pve", "userid-param is not"),
    ({"check": ["userid-group", "x"]}, "pve", "userid-group is not"),
    ({"check": ["userid-group", ["User.Modify"], "groups_param", "delete"]}, "pve", "option the map does not know"),
    ({"check": ["perm-modify", 7]}, "pve", "perm-modify is not"),
    ({"check": ["perm-modify"]}, "pve", "perm-modify is not"),
    # PBS / PDM dict, one defect each
    ({"check": {**_DICT, "privs": []}}, "pbs", "privs"),
    ({"check": {**_DICT, "path": 7}}, "pbs", "path"),
    ({"check": {**_DICT, "path": ["x", ""]}}, "pbs", "path"),
    ({"check": {**_DICT, "partial": "no"}}, "pbs", "partial"),
    ({"check": {"path": [], "privs": ["Sys.Audit"]}}, "pdm", "exactly"),
    ({"check": {**_DICT, "x": 1}}, "pdm", "exactly"),
    ({"check": {}}, "pdm", "exactly"),
    # PBS / PDM top-level or / and, one defect each
    ({"or": []}, "pbs", "or is not a list"),
    ({"and": "x"}, "pbs", "and is not a list"),
    ({"or": [{"user": "nobody"}, {"userParam": "userid"}]}, "pbs", "or: a part"),
    ({"or": [{"check": _DICT, "userParam": "userid"}, {"userParam": "userid"}]}, "pbs", "or: a part"),
    ({"and": [{"check": _DICT}, {"user": "all"}]}, "pdm", "and: a part"),
    ({"or": [{"check": _DICT}, {"userParam": 5}]}, "pbs", "or: userParam"),
    ({"or": [{"check": _DICT}, {"userParam": ""}]}, "pbs", "or: userParam"),
    ({"or": [{"check": {**_DICT, "privs": []}}, {"userParam": "userid"}]}, "pdm", "or: check privs"),
    # the grammar is exactly the data: a near form of each rule
    ({"check": ["perm", "/", ["Sys.Audit"], "require_param", ""]}, "pve", "option the map does not know"),
    ({"check": ["perm", "/", ["Sys.Audit"], "any", True]}, "pve", "option the map does not know"),
    ({"check": ["perm", "/", ["Sys.Audit"], "any", 1.0]}, "pve", "option the map does not know"),
    ({"check": ["perm", "/", [""]]}, "pve", "perm is not"),
    ({"check": ["admin", "admin"]}, "pmg", "PMG roles"),
    ({"check": ["or", _PERM]}, "pve", "does not hold checks"),                # data: or/and hold 2+
    ({"description": "words alone"}, "pve", "description alone"),
    ({"description": "", "user": "all"}, "pve", "description"),
    ({"check": ["admin"], "user": "all"}, "pmg", "check and user"),            # only PVE pairs them
    ({"check": _DICT, "user": "all"}, "pbs", "check and user"),
    ({"or": [{"check": _DICT}, {"userParam": "userid"}], "user": "all"}, "pbs", "stands alone"),
    ({"or": [{"check": _DICT}, {"userParam": "userid"}], "and": [{"check": _DICT}, {"check": _DICT}]}, "pdm",
     "stands alone"),
    ({"or": [{"check": _DICT}]}, "pbs", "or is one check and one userParam"),
    ({"or": [{"check": _DICT}, {"check": _DICT}]}, "pbs", "or is one check and one userParam"),
    ({"or": [{"userParam": "userid"}, {"userParam": "userid"}]}, "pbs", "or is one check and one userParam"),
    ({"and": [{"check": _DICT}, {"userParam": "userid"}]}, "pdm", "and: a part"),
    # an extra part, an empty name or a wrong type in an operand
    ({"or": [{"check": _DICT}, {"check": _DICT}, {"userParam": "userid"}]}, "pbs", "or is one check and one userParam"),
    ({"check": ["userid-group", [7]]}, "pve", "userid-group is not"),
    ({"check": ["userid-group", [""]]}, "pve", "userid-group is not"),
    ({"check": ["perm-modify", ""]}, "pve", "perm-modify is not"),
    ({"check": ["userid-param", ""]}, "pve", "userid-param is not"),
    ({"check": ["userid-param", "self", "x"]}, "pve", "userid-param is not"),
])
def test_a_rule_of_an_unknown_shape_is_refused_with_its_words(rule, product, says):
    problem = api_tree.rule_problem(rule, product)
    assert problem and says in problem, problem


@pytest.mark.parametrize("rule, product", [
    (None, "pve"),
    ({"user": "all"}, "pbs"),
    ({"user": "world"}, "pmg"),
    ({"description": "Only list VMs where you have VM.Audit permissions on /vms/<vmid>.", "user": "all"}, "pve"),
    ({"check": _PERM}, "pve"),
    ({"description": "A token does not count as its owning user.",          # PBS and PDM write this from 2026-12
      "or": [{"check": _DICT}, {"userParam": "userid"}]}, "pbs"),
    ({"check": _PERM, "user": "all"}, "pve"),
    ({"check": ["perm", "/storage/{storage}", ["Datastore.Allocate"], "any", 1]}, "pve"),
    ({"check": ["perm", "/pool/{pool}", ["Pool.Allocate"], "require_param", "pool"]}, "pve"),
    ({"check": ["or", _PERM, ["userid-param", "self"]]}, "pve"),
    ({"check": ["and", ["perm", "/vms/{vmid}", ["VM.Audit"]], ["or", _PERM, ["userid-param", "self"]]]}, "pve"),
    ({"check": ["userid-param", "Realm.AllocateUser"]}, "pve"),
    ({"check": ["userid-group", ["User.Modify"]]}, "pve"),
    ({"check": ["userid-group", ["User.Modify"], "groups_param", "update"]}, "pve"),
    ({"check": ["perm-modify", "{path}"]}, "pve"),
    ({"check": ["admin", "qmanager", "audit", "quser"]}, "pmg"),
    ({"check": _DICT}, "pbs"),                                                  # path [] = the root
    ({"check": {"path": ["datastore", "{store}"], "privs": ["Datastore.Audit"], "partial": True}}, "pdm"),
    ({"or": [{"check": _DICT}, {"userParam": "userid"}]}, "pbs"),
    ({"and": [{"check": _DICT}, {"check": _DICT}]}, "pdm"),
])
def test_every_known_shape_passes(rule, product):
    assert api_tree.rule_problem(rule, product) is None


def test_the_shipped_build_refuses_a_vendor_stage_with_a_bad_rule():
    """The build itself refuses the rule, not only `rule_problem`."""
    from proximo.errors import ProximoError
    from test_a_record_that_does_not_parse_refuses_the_build import bj

    vendor = _vendor()
    vendor[0] = {**vendor[0], "permissions": {"check": "Sys.Audit"}}
    with pytest.raises(ProximoError, match=rf"vendor.json.gz: the rule on {vendor[0]['product']}:"):
        bj.build(vendor, {})                       # the rule is checked before any authored record is read


def test_the_vendor_stage_build_refuses_an_api_viewer_with_a_bad_rule(tmp_path, monkeypatch):
    import importlib.util
    spec = importlib.util.spec_from_file_location("bgt", ROOT / "scripts" / "build_governance_table.py")
    bgt = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bgt)
    tree = [{"path": "/version", "text": "version", "info": {"GET": {"permissions": {"user": "nobody"}}}}]
    for product in api_tree.PRODUCTS:
        (tmp_path / f"{product}-apidoc.js").write_text("const apiSchema = " + json.dumps(tree) + ";")
    monkeypatch.setattr(bgt, "gates", lambda: {})
    with pytest.raises(SystemExit, match=r"GET /version: the vendor's permission rule: user"):
        bgt.build(tmp_path)


def test_an_empty_rule_from_the_vendor_is_refused_not_read_as_none(tmp_path, monkeypatch):
    """A build with `permissions or None` would turn a published {} into "no rule", a guess."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("bgt2", ROOT / "scripts" / "build_governance_table.py")
    bgt = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bgt)
    tree = [{"path": "/version", "text": "version", "info": {"GET": {"permissions": {}}}}]
    for product in api_tree.PRODUCTS:
        (tmp_path / f"{product}-apidoc.js").write_text("const apiSchema = " + json.dumps(tree) + ";")
    monkeypatch.setattr(bgt, "gates", lambda: {})
    with pytest.raises(SystemExit, match="empty rule"):
        bgt.build(tmp_path)


@pytest.mark.parametrize("product, rule", [
    (None, {"check": "Sys.Audit"}),                      # a shape no product writes
    ("pbs", {"check": ["perm", "/", ["Sys.Audit"]]}),     # a real PVE rule on a PBS row
    ("pve", {}),                                          # `permissions or None` would load it
])
def test_the_loader_refuses_a_shipped_rule_of_an_unknown_shape(monkeypatch, product, rule):
    """The rule is checked twice at build (vendor stage, shipped table) and once more on load, like
    every column: a damaged shipped file refuses every path, never a half-read rule."""
    from proximo.errors import ProximoError

    doc = json.loads(gzip.decompress((ROOT / "src" / "proximo" / "vendor" / "proximo.json.gz").read_bytes()))
    i = next(i for i, r in enumerate(doc["rows"]) if product is None or r["product"] == product)
    doc["rows"][i]["permissions"] = rule
    blob = gzip.compress(json.dumps(doc).encode())

    class _Files:
        def joinpath(self, name):
            return self

        def read_bytes(self):
            return blob
    monkeypatch.setattr(api_tree.resources, "files", lambda pkg: _Files())
    with pytest.raises(ProximoError, match="not the shape the engine governs"):
        api_tree.published.__wrapped__()        # the loader itself: published() is cached across the suite


def test_the_pmg_roles_are_exactly_the_four_pmg_publishes():
    """PMG's api-viewer names four roles. A role added here (say "root") would pass a rule that PMG does
    not publish."""
    assert api_tree._PMG_ROLES == frozenset({"admin", "audit", "qmanager", "quser"})


def test_a_rule_nested_past_any_real_depth_is_refused_not_a_recursion_error():
    """A tampered file can nest a PVE `or` 2,000 deep, which would overflow the stack (RecursionError, not
    the loader's refusal). The data nests 2 deep; the grammar stops at 8."""
    c = _PERM
    for _ in range(2_000):
        c = ["or", c, _PERM]
    problem = api_tree.rule_problem({"check": c}, "pve")
    assert problem and "deeper" in problem, problem


def test_a_shell_lane_row_carries_no_rule_or_the_loader_refuses(monkeypatch):
    """The rows of the shell lane are Proximo's, not the vendor's, so none can carry a rule of the vendor."""
    from proximo.errors import ProximoError

    doc = json.loads(gzip.decompress((ROOT / "src" / "proximo" / "vendor" / "proximo.json.gz").read_bytes()))
    i = next(i for i, r in enumerate(doc["rows"]) if r["wire"] == "ssh")
    doc["rows"][i]["permissions"] = {"user": "all"}
    blob = gzip.compress(json.dumps(doc).encode())

    class _Files:
        def joinpath(self, name):
            return self

        def read_bytes(self):
            return blob
    monkeypatch.setattr(api_tree.resources, "files", lambda pkg: _Files())
    with pytest.raises(ProximoError, match="not the shape the engine governs"):
        api_tree.published.__wrapped__()


def _nested(levels):
    c = _PERM
    for _ in range(levels):
        c = ["or", c, _PERM]
    return {"check": c}


def test_the_depth_cap_is_eight_exactly():
    """The 2,000-deep case alone passes with a cap of 2, of 100, or with `>=`. The innermost check of n
    nested ors sits at depth n."""
    assert api_tree.rule_problem(_nested(8), "pve") is None
    problem = api_tree.rule_problem(_nested(9), "pve")
    assert problem and "deeper than 8" in problem, problem


def _serve_package_file(monkeypatch, blob):
    class _Files:
        def joinpath(self, name):
            return self

        def read_bytes(self):
            return blob
    monkeypatch.setattr(api_tree.resources, "files", lambda pkg: _Files())


def test_a_shipped_file_nested_past_the_parsers_stack_is_refused_not_a_traceback(monkeypatch):
    """`json.loads` itself can raise RecursionError on a very deep value, before any column is read. The
    loader catches it with the other errors of a file that cannot be read.

    Where the parser gives up is the machine's, not ours: Python 3.14 bounds recursion by the real
    stack, so a 100,000-deep file overflows an 8 MiB stack and PARSES on a 16 MiB one. So the test
    raises the overflow itself: whatever the stack, a RecursionError out of the parser is the
    loader's sentence."""
    from proximo.errors import ProximoError

    _serve_package_file(monkeypatch, gzip.compress(b"{}"))

    def _overflow(_text):
        raise RecursionError("maximum recursion depth exceeded")
    monkeypatch.setattr(api_tree.json, "loads", _overflow)
    with pytest.raises(ProximoError, match=r"cannot be read \(RecursionError\)"):
        api_tree.published.__wrapped__()


def test_a_shipped_file_100000_deep_is_refused_by_a_sentence_on_any_stack(monkeypatch):
    """The real file, the real parser. A small stack overflows in the parser; a large one parses
    a list a hundred thousand deep, which is not the schema. Either way it is the loader's own
    refusal, never a traceback and never a served path."""
    from proximo.errors import ProximoError

    _serve_package_file(monkeypatch, gzip.compress(b"[" * 100_000 + b"]" * 100_000))
    with pytest.raises(ProximoError, match=r"cannot be read \(RecursionError\)|is not schema \d+ with rows") as refused:
        api_tree.published.__wrapped__()
    assert "every path is refused" in str(refused.value)
