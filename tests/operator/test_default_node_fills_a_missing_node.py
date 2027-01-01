"""`default_node` of a remote fills `{node}` when the caller leaves it out.

A caller (a small model, a person at a terminal) knows one node and writes the published spelling,
`/nodes/{node}/status`. The field `default_node` of the remote in the sites file fills it. The plan
says so, because a plan that hides where its node comes from would be the engine guessing.

The law this keeps:

- A remote with no `default_node` is inert.
- Once set, it fills only the slot the caller left as the placeholder.
- It fills only on that one pve remote. A different remote has its own field, and PBS, PMG and
  PDM name their nodes their own way.
- A value that is not a node name is refused and does not reach a path.
"""
from __future__ import annotations

import dataclasses
import json
import os

import pytest

from proximo.core import arguments, engine, governance, planner
from proximo.errors import ProximoError
from proximo.operator import sites

TEMPLATE, CONCRETE = "/nodes/{node}/status", "/nodes/pve1/status"
START_T, START_C = "/nodes/{node}/qemu/100/status/start", "/nodes/pve1/qemu/100/status/start"


class Wire:
    def __init__(self):
        self.calls: list[tuple[str, str, dict]] = []

    def call(self, method, path, params=None):
        self.calls.append((method, path, dict(params or {})))
        return {"status": "stopped"} if method == "GET" else None


def _rows() -> list[dict]:
    log = os.environ["PROXIMO_LEDGER_LOG"]
    if not os.path.exists(log):
        return []
    with open(log, encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


@pytest.fixture
def w(monkeypatch):
    w = Wire()
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    return w


def _with(config, node):
    """The same remote with `default_node`. The sites file refuses a value that is not a node
    name when it builds the remote. So the value is put on the Remote directly, to drive the
    engine's own checks."""
    return dataclasses.replace(config, default_node=node)


# --- inert unset ---------------------------------------------------------------------------

def test_unset_a_template_read_is_refused_at_the_wire(armed_remote, w):
    with pytest.raises(ProximoError, match=r"needs real values for node"):
        engine.execute(engine.resolve("pve", "GET", "/nodes/{node}/status"), {}, config=armed_remote,
                       path=TEMPLATE)
    assert w.calls == []


@pytest.mark.parametrize("value", [None, "", "   "])
def test_unset_or_blank_the_plan_is_exactly_the_plan_without_the_field(armed_remote, w, monkeypatch, value):
    row = engine.resolve("pve", "POST", START_T)
    assert armed_remote.default_node is None
    before = planner.plan(row, {}, START_T, config=armed_remote)
    after = planner.plan(row, {}, START_T, config=_with(armed_remote, value))
    assert after == before and "default_node" not in after
    assert w.calls == []                                           # a template path reads nothing


def test_set_but_the_caller_named_a_node_nothing_changes(armed_remote, w, monkeypatch):
    config = _with(armed_remote, "pve2")
    row = engine.resolve("pve", "GET", "/nodes/{node}/status")
    out = engine.execute(row, {}, config=config, path=CONCRETE)
    assert w.calls == [("GET", CONCRETE, {})] and "default_node" not in out
    assert "default_node" not in planner.plan(engine.resolve("pve", "POST", START_T), {}, START_C, config=config)


# --- set: filled, and said -----------------------------------------------------------------

def test_set_a_template_read_goes_to_the_configured_node(armed_remote, w, monkeypatch):
    config = _with(armed_remote, "pve1")
    out = engine.execute(engine.resolve("pve", "GET", "/nodes/{node}/status"), {}, config=config, path=TEMPLATE)
    assert w.calls == [("GET", CONCRETE, {})]
    assert out["default_node"] == {"node": "pve1", "from": "default_node"}
    row = [r for r in _rows() if r["action"] == "execute"][-1]
    assert row.get("path", "") == CONCRETE and row["detail"]["default_node"] == "pve1"       # the receipt says it too


def test_set_the_plan_says_the_node_came_from_the_field_of_the_remote(armed_remote, w, monkeypatch):
    config = _with(armed_remote, "pve1")
    row = engine.resolve("pve", "POST", START_T)
    out = planner.plan(row, {}, START_T, config=config)
    assert out["default_node"] == {"node": "pve1", "from": "default_node", "path": START_C}
    assert out["allowed"] is True
    assert w.calls and all(c[1].startswith("/nodes/pve1/") for c in w.calls)  # the live read went there too
    # the grant the operator places is for the call as it runs: the same id as the concrete spelling
    concrete = planner.plan(row, {}, START_C, config=config)
    assert out["consent_id"] == concrete["consent_id"]


def test_set_a_template_mutation_runs_on_the_configured_node_and_the_receipt_says_so(
        armed_remote, w, monkeypatch):
    config = _with(armed_remote, "pve1")
    row = engine.resolve("pve", "POST", START_T)
    engine.execute(row, {}, config=config, path=START_T)
    assert [c for c in w.calls if c[0] == "POST"] == [("POST", START_C, {})]
    executing = [r for r in _rows() if r["action"] == "execute" and r["outcome"] == "executing"]
    assert executing[-1].get("path", "") == START_C and executing[-1]["detail"]["default_node"] == "pve1"


def test_set_a_node_given_in_the_arguments_is_the_caller_naming_it_not_a_fill(armed_remote, w, monkeypatch):
    """The caller left the placeholder in the path and gave a node in the arguments. The field does not
    pick a side: the call is refused, and it goes to neither node."""
    config = _with(armed_remote, "pve1")
    row = engine.resolve("pve", "GET", "/nodes/{node}/status")
    with pytest.raises(ProximoError, match="needs real values for node"):
        engine.execute(row, {"node": "pve2"}, config=config, path=TEMPLATE)
    assert w.calls == []
    assert [(r["action"], r["path"]) for r in _rows()] == [("refuse", TEMPLATE)]


@pytest.mark.parametrize("method,path", [("GET", TEMPLATE), ("POST", START_T)])
def test_a_call_of_a_template_path_is_refused_with_a_row(armed_remote, w, method, path):
    """No node anywhere: the refusal is in the ledger, as each refusal is."""
    row = engine.resolve("pve", method, path)
    with pytest.raises(ProximoError):
        engine.execute(row, {}, config=armed_remote, path=path)
    assert w.calls == [] and [r["action"] for r in _rows()] == ["refuse"]


# --- the boundaries ---------------------------------------------------------------------------

def test_the_default_node_of_one_remote_is_not_the_node_of_a_different_one(w, estate):
    """`lab/pve` has `default_node`. `lab/east`, a second pve remote of the same file, has none:
    its template path is not filled."""
    estate.change("pve", default_node="pve1")
    tables = {s: dict(i) for s, i in estate.tables.items()}
    tables["lab"]["east"] = estate.fields("pve", base_url="https://east.invalid:8006/api2/json")
    estate.write(tables)
    row = engine.resolve("pve", "GET", "/nodes/{node}/status")
    # the control
    assert arguments.default_node(row, TEMPLATE, {}, sites.remote("lab", "pve")) == (CONCRETE, "pve1")
    east = sites.remote("lab", "east")
    with pytest.raises(ProximoError, match=r"needs real values for node"):
        engine.execute(row, {}, config=east, path=TEMPLATE)
    assert w.calls == []
    assert "default_node" not in planner.plan(row, {}, TEMPLATE, config=east)


@pytest.mark.parametrize("product", ["pbs", "pmg", "pdm"])
def test_the_other_products_name_their_nodes_their_own_way(w, estate, product):
    """The sites file refuses `default_node` on a table that is not pve. The engine has its own check:
    an Remote of a different product that carries the field is still not filled."""
    config = _with(estate.remote(product), "pve1")
    row = engine.resolve(product, "GET", "/nodes/{node}/status")
    out = planner.plan(row, {}, TEMPLATE, config=config)
    assert "default_node" not in out
    assert arguments.default_node(row, TEMPLATE, {}, config) == (TEMPLATE, None)


@pytest.mark.parametrize("bad", ["pve1/../x", "a b", "pve1?x=1", "{node}", "-pve1", "../pve1", "é1"])
def test_the_sites_file_refuses_a_default_node_that_is_not_a_node_name(estate, bad):
    """The first check: the remote cannot be built, so no call reaches the engine with the value."""
    estate.change("pve", default_node=bad)
    with pytest.raises(ProximoError, match="`default_node` must be a valid PVE node name"):
        sites.remote("lab", "pve")


@pytest.mark.parametrize("bad", ["pve1/../x", "a b", "pve1?x=1", "{node}", "pve1\n", "-pve1", "../pve1", "é1"])
def test_a_value_that_is_not_a_node_name_refuses_and_is_receipted(armed_remote, w, monkeypatch, bad):
    config = _with(armed_remote, bad)
    row = engine.resolve("pve", "GET", "/nodes/{node}/status")
    with pytest.raises(ProximoError, match="`default_node` is not a node name"):
        engine.execute(row, {}, config=config, path=TEMPLATE)
    assert w.calls == []
    refused = [r for r in _rows() if r["action"] == "refuse"]
    assert refused and refused[-1]["detail"]["needs"] == "config"
    plan = planner.plan(engine.resolve("pve", "POST", START_T), {}, START_T, config=config)
    assert plan["allowed"] is False and plan["needs"] == "config"
    assert "`default_node` is not a node name" in plan["reason"]


def test_a_path_with_no_node_slot_is_left_alone(armed_remote, w, monkeypatch):
    config = _with(armed_remote, "pve1")
    out = engine.execute(engine.resolve("pve", "GET", "/version"), {}, config=config, path="/version")
    assert w.calls == [("GET", "/version", {})] and "default_node" not in out


# --- where the fill may go: the slot of the remote's own node, and no other (cluster membership) ---

def test_no_row_is_filled_that_does_not_begin_at_nodes_node(armed_remote):
    config = _with(armed_remote, "pve1")
    filled, left = [], []
    for row in governance.table().values():
        if "{node}" not in row.path or row.product != "pve":
            continue
        path, node = arguments.default_node(row, row.path, {}, config)
        (filled if node else left).append(row.path)
        assert (node is not None) == (row.path.startswith("/nodes/{node}"))
    assert any(p.startswith("/nodes/{node}") for p in filled) and left
    assert "/cluster/config/nodes/{node}" in left
    assert all(p.startswith("/nodes/{node}") for p in filled)


@pytest.mark.parametrize("method", ["POST", "DELETE"])
def test_the_cluster_membership_rows_are_not_filled_in_a_read_or_a_plan(armed_remote, w, monkeypatch, method):
    config = _with(armed_remote, "pve1")
    path = "/cluster/config/nodes/{node}"
    key = ("pve", method, path)
    if key not in governance.table():
        pytest.skip("not published")
    out = planner.plan(governance.table()[key], {}, path, config=config)
    assert "default_node" not in out
    with pytest.raises(ProximoError, match="needs real values for node|is held"):
        engine.execute(governance.table()[key], {}, config=config, path=path)


def test_each_reason_not_to_fill_is_its_own_reason(armed_remote, estate):
    """One unit per clause of the guard, so none of them can be dropped unseen."""
    config = _with(armed_remote, "pve1")
    row = engine.resolve("pve", "GET", "/nodes/{node}/status")
    asked = "/nodes/{node}/status"
    assert arguments.default_node(row, asked, {}, config) == ("/nodes/pve1/status", "pve1")
    assert arguments.default_node(row, None, {}, config) == (None, None)                        # no path
    assert arguments.default_node(row, asked, {"node": "x"}, config) == (asked, None)           # the caller named it
    assert arguments.default_node(row, asked, {}, armed_remote) == (asked, None)        # the field is not set
    pbs = _with(estate.remote("pbs"), "pve1")
    assert arguments.default_node(engine.resolve("pbs", "GET", "/nodes/{node}/status"), asked, {}, pbs) == (asked, None)
    assert arguments.default_node(row, asked, {}, _with(armed_remote, "  ")) == (asked, None)  # blank is unset


@pytest.mark.parametrize("odd", ["/nodes/{node}/status/extra", "/nodes/{node}", "/nodes//status",
                                 "/nodes/{node}/status/{node}"])
def test_a_path_that_is_not_the_rows_own_shape_is_left_alone_not_zipped(armed_remote, odd):
    config = _with(armed_remote, "pve1")
    row = engine.resolve("pve", "GET", "/nodes/{node}/status")
    assert arguments.default_node(row, TEMPLATE, {}, config) == (CONCRETE, "pve1")              # the control
    assert arguments.default_node(row, odd, {}, config) == (odd, None)


def test_the_mutation_answer_says_the_node_came_from_the_field_of_the_remote(armed_remote, w, monkeypatch):
    config = _with(armed_remote, "pve1")
    out = engine.execute(engine.resolve("pve", "POST", START_T), {}, config=config, path=START_T)
    assert out["default_node"] == {"node": "pve1", "from": "default_node"}
    plain = engine.execute(engine.resolve("pve", "POST", START_C), {}, config=config, path=START_C)
    assert "default_node" not in plain
