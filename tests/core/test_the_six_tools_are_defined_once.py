"""The six tools are defined once, in the core (`proximo.core.tools.TOOLS`), and `tools.run` checks a call.

Two things are held here. The definitions equal what the MCP server publishes, byte for byte, for each
shape of estate: a tool offers `site`, `remote` and `product` only where the sites file gives a
choice. And `run` is strict: it converts nothing, drops nothing and repeats no value.
"""
from __future__ import annotations

import asyncio
import dataclasses
import inspect
import json
from pathlib import Path

import pytest

from conftest import mcp_tools
from proximo.core import tools

ROOT = Path(__file__).resolve().parent.parent.parent

#: The shapes of estate that change what a tool offers, as `{site: {remote: product}}`.
ESTATES = {
    # one remote: a call names nothing
    "one": {"lab": {"pve": "pve"}},
    # one site with one remote of each product (the default estate of the tests)
    "one-site": {"lab": {"pve": "pve", "pbs": "pbs", "pmg": "pmg", "pdm": "pdm"}},
    # two sites; `edge` has one remote, so `remote` is offered and not required
    "two-sites": {"home": {"main": "pve", "lab": "pve", "backup": "pbs"}, "edge": {"main": "pve"}},
    # the sites file of `docs/door-contract.json` (`scripts/generate_door_contract.py`, SAMPLE_SITES)
    "contract": {"home": {"main": "pve", "backup": "pbs", "mail": "pmg"}, "edge": {"main": "pve", "dc": "pdm"}},
}

_PLAN = '"method":{"type":"string"},"path":{"type":"string"},"args":{"type":"object"},"fields":{"type":"string"}'
_READ = ('"path":{"type":"string"},"args":{"type":"object"},"fields":{"type":"string"},"since":{"type":"string"},'
         '"wait":{"type":"integer"},"diagnose":{"default":false,"type":"boolean"}')
_CALL = ('"method":{"type":"string"},"path":{"type":"string"},"args":{"type":"object"},'
         '"confirm":{"default":false,"type":"boolean"},"wait":{"type":"integer"}')
_SITE, _REMOTE = '"site":{"type":"string"},', '"remote":{"type":"string"},'
_ENTRIES = ('{"properties":{"limit":{"default":20,"type":"integer"},"path":{"type":"string"},"part":{"type":"string"},'
            '"action":{"type":"string"},"changes_only":{"default":false,"type":"boolean"}},"type":"object"}')
_VERIFY = '{"properties":{"expected_head":{"type":"string"},"archive":{"type":"string"}},"type":"object"}'


def _find(products: str) -> str:
    product = f'"product":{{"enum":[{products}],"type":"string"}},' if products else ""
    return ('{"properties":{"query":{"type":"string"},' + product
            + '"limit":{"default":5,"type":"integer"}},"required":["query"],"type":"object"}')


def _on(lead: str, body: str, required: str) -> str:
    return '{"properties":{' + lead + body + '},"required":[' + required + '],"type":"object"}'


# What each tool publishes for each estate: its name, whether it is read-only, and its argument schema.
# This is fixed data. It is not read from a running door, so it still holds a door that is built from the
# definitions. Plan, read and call take no product, because a remote has one product.
PUBLISHED = {
    "one": [
        ("proximo_find", True, _find("")),
        ("proximo_plan", True, _on("", _PLAN, '"method","path"')),
        ("proximo_read", True, _on("", _READ, '"path"')),
        ("proximo_call", False, _on("", _CALL, '"method","path"')),
    ],
    "one-site": [
        ("proximo_find", True, _find('"pve","pbs","pmg","pdm"')),
        ("proximo_plan", True, _on(_REMOTE, _PLAN, '"remote","method","path"')),
        ("proximo_read", True, _on(_REMOTE, _READ, '"remote","path"')),
        ("proximo_call", False, _on(_REMOTE, _CALL, '"remote","method","path"')),
    ],
    "two-sites": [
        ("proximo_find", True, _find('"pve","pbs"')),
        ("proximo_plan", True, _on(_SITE + _REMOTE, _PLAN, '"site","method","path"')),
        ("proximo_read", True, _on(_SITE + _REMOTE, _READ, '"site","path"')),
        ("proximo_call", False, _on(_SITE + _REMOTE, _CALL, '"site","method","path"')),
    ],
    "contract": [
        ("proximo_find", True, _find('"pve","pbs","pmg","pdm"')),
        ("proximo_plan", True, _on(_SITE + _REMOTE, _PLAN, '"site","remote","method","path"')),
        ("proximo_read", True, _on(_SITE + _REMOTE, _READ, '"site","remote","path"')),
        ("proximo_call", False, _on(_SITE + _REMOTE, _CALL, '"site","remote","method","path"')),
    ],
}
for _rows in PUBLISHED.values():
    _rows += [("proximo_ledger_entries", True, _ENTRIES), ("proximo_ledger_verify", True, _VERIFY)]


@pytest.mark.parametrize("shape", list(ESTATES))
def test_the_definitions_are_what_was_published(shape):
    ours = [(t.name, t.read_only, json.dumps(t.schema(ESTATES[shape]), separators=(",", ":"))) for t in tools.TOOLS]
    assert ours == PUBLISHED[shape]


def test_each_definition_matches_the_function_it_runs():
    """`run` hands the checked arguments to the function by name. A definition can name an argument the
    function does not take, or give it another default. This test catches that, not a caller's first use.
    `config` is the Remote that `run` gives a tool on a remote. `estate` is what `run` gives find."""
    for tool in tools.TOOLS:
        params = dict(inspect.signature(tool.fn).parameters)
        assert tool.on_remote == ("config" in params), tool.name
        params.pop("config", None)
        if tool.name == "proximo_find":
            assert params.pop("estate").kind is inspect.Parameter.KEYWORD_ONLY
        assert [a.name for a in tool.args] == list(params), tool.name
        for arg in tool.args:
            default = params[arg.name].default
            assert arg.required == (default is inspect.Parameter.empty), (tool.name, arg.name)
            if not arg.required:
                assert arg.default == default and type(arg.default) is type(default), (tool.name, arg.name)


def _write(estate, shape: str) -> None:
    """Make the sites file of the test the estate `shape`: each remote can be built."""
    estate.write({site: {name: estate.fields(product) for name, product in remotes.items()}
                  for site, remotes in ESTATES[shape].items()})


def _published(estate, shape: str) -> list[dict]:
    pytest.importorskip("mcp", reason="the [mcp-stdio] extra is not installed")
    from proximo.operator import sites
    _write(estate, shape)
    assert sites.estate() == ESTATES[shape]                        # the control: the door reads this estate
    return [{"name": t["name"], "description": t["description"], "schema": t["inputSchema"],
             "read_only": t["annotations"]["readOnlyHint"]} for t in asyncio.run(mcp_tools())]


@pytest.mark.parametrize("shape", list(ESTATES))
def test_the_definitions_are_what_the_mcp_server_publishes(estate, shape):
    ours = [{"name": t.name, "description": t.description, "schema": t.schema(ESTATES[shape]),
             "read_only": t.read_only} for t in tools.TOOLS]
    theirs = _published(estate, shape)
    assert ours == theirs
    # the same bytes, key order included, in the body that the MCP door writes over HTTP. The client of the
    # SDK puts the keys that it reads in its own order, so this reads the body
    assert json.dumps([o["schema"] for o in ours]) == json.dumps([t["inputSchema"] for t in _listed_over_http()])


def _listed_over_http() -> list[dict]:
    """The `tools` of the `tools/list` body of the MCP door on HTTP, parsed with the order of its keys."""
    import httpx

    from conftest import DOOR_BEARER, DOOR_TOKEN
    from proximo.doors.mcp import http as mcphttp
    app = mcphttp.build_app(token=DOOR_TOKEN)
    head = {**DOOR_BEARER, "Accept": "application/json, text/event-stream", "Content-Type": "application/json",
            "mcp-protocol-version": "2025-06-18"}

    async def ask() -> str:
        async with app.router.lifespan_context(app), httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://localhost", headers=head) as hx:
            return (await hx.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"})).text
    text = asyncio.run(ask())
    frames = [json.loads(line[5:]) for line in text.splitlines() if line.startswith("data:")] or [json.loads(text)]
    return next(frame for frame in frames if frame.get("id") == 1)["result"]["tools"]


def test_the_definitions_are_what_the_door_contract_records():
    """The contract is built for a sites file that gives each choice, so it records each argument."""
    recorded = json.loads((ROOT / "docs" / "door-contract.json").read_text(encoding="utf-8"))["tools"]
    assert [(t.name, t.description, t.schema(ESTATES["contract"])) for t in tools.TOOLS] == \
           [(r["name"], r["description"], r["inputSchema"]) for r in recorded]
    assert [t.read_only for t in tools.TOOLS] == [r.get("readOnlyHint") is True for r in recorded]


def test_only_a_tool_that_runs_on_one_remote_takes_its_names_and_only_where_there_is_a_choice():
    on = {t.name for t in tools.TOOLS if t.on_remote}
    assert on == {"proximo_plan", "proximo_read", "proximo_call"}
    for t in tools.TOOLS:
        for shape, (site, remote) in {"one": (False, False), "one-site": (False, True),
                                            "two-sites": (True, True), "contract": (True, True)}.items():
            named = [a.name for a in t.arguments(ESTATES[shape])]
            assert ("site" in named) == (t.on_remote and site), (t.name, shape)
            assert ("remote" in named) == (t.on_remote and remote), (t.name, shape)
            assert "plane" not in named, (t.name, shape)
        if t.on_remote:
            assert [a.name for a in t.arguments(ESTATES["one"])] == [a.name for a in t.args]


def test_the_names_of_the_estate_are_not_in_a_definition():
    """A caller that gives a wrong name does not learn the names that exist: no schema lists them."""
    text = json.dumps([t.schema(ESTATES["two-sites"]) for t in tools.TOOLS])
    assert not any(name in text for name in ("home", "edge", "main", "backup", '"lab"'))


ONE, SITE, TWO = ESTATES["one"], ESTATES["one-site"], ESTATES["two-sites"]


@pytest.fixture
def ran(monkeypatch):
    """Every tool replaced by one that records what it was handed, so a refused call is seen to run nothing."""
    calls: list[tuple[str, dict]] = []

    def spy(name):
        def fn(**kw):
            calls.append((name, kw))
            return {"ok": True}
        return fn
    monkeypatch.setattr(tools, "TOOLS", tuple(dataclasses.replace(t, fn=spy(t.name)) for t in tools.TOOLS))
    return calls


CALL = {"method": "POST", "path": "/nodes/n1/qemu/101/status/stop"}

# a check that is not strict converts each of these and runs the call
LOOSE = [
    ("proximo_find", {"query": "list nodes", "limit": "5"}, "limit must be a whole number, not a string"),
    ("proximo_find", {"query": "list nodes", "limit": 5.0}, "limit must be a whole number, not a decimal number"),
    ("proximo_find", {"query": "list nodes", "limit": True}, "limit must be a whole number, not a boolean"),
    ("proximo_ledger_entries", {"changes_only": "true"}, "changes_only must be true or false, not a string"),
    ("proximo_ledger_entries", {"changes_only": 1}, "changes_only must be true or false, not a number"),
    ("proximo_ledger_entries", {"changes_only": "yes"}, "changes_only must be true or false, not a string"),
    ("proximo_call", {**CALL, "confirm": "yes"}, "confirm must be true or false, not a string"),
    ("proximo_call", {**CALL, "confirm": 1}, "confirm must be true or false, not a number"),
    ("proximo_call", {**CALL, "confirm": "true"}, "confirm must be true or false, not a string"),
]


@pytest.mark.parametrize("name,arguments,says", LOOSE)
def test_a_value_of_the_wrong_json_type_is_refused_and_nothing_is_converted(ran, name, arguments, says):
    with pytest.raises(tools.ToolRefusal, match=says) as e:
        tools.run(name, arguments, estate=ONE)
    assert e.value.kind == "invalid" and ran == []


@pytest.mark.parametrize("name,arguments,says", [
    ("proximo_find", {"query": 5}, "query must be a string, not a number"),
    ("proximo_read", {"path": "/nodes", "args": [1]}, "args must be an object, not an array"),
    ("proximo_read", {}, "proximo_read needs: path"),
    ("proximo_read", {"path": None}, "proximo_read needs: path"),
    ("proximo_call", {"confirm": True}, "proximo_call needs: method, path"),
    ("proximo_find", ["list nodes"], "the arguments must be a JSON object"),
    ("proximo_find", None, "the arguments must be a JSON object"),
])
def test_a_wrong_call_is_refused_in_a_sentence_that_names_the_argument(ran, name, arguments, says):
    with pytest.raises(tools.ToolRefusal, match=says) as e:
        tools.run(name, arguments, estate=ONE)
    assert e.value.kind == "invalid" and ran == []


@pytest.mark.parametrize("estate_,name,arguments,says", [
    (SITE, "proximo_read", {"path": "/nodes"}, "proximo_read needs: remote"),
    (SITE, "proximo_read", {"remote": None, "path": "/nodes"}, "proximo_read needs: remote"),
    (SITE, "proximo_read", {"remote": 5, "path": "/nodes"}, "remote must be a string, not a number"),
    (TWO, "proximo_call", {**CALL, "confirm": True}, "proximo_call needs: site"),
    (TWO, "proximo_call", {**CALL, "confirm": True, "remote": "main"}, "proximo_call needs: site"),
    (TWO, "proximo_read", {"site": ["home"], "path": "/nodes"}, "site must be a string, not an array"),
    (SITE, "proximo_find", {"query": "x", "product": "default"}, "product must be one of: pve, pbs, pmg, pdm"),
    (TWO, "proximo_find", {"query": "x", "product": "pmg"}, "product must be one of: pve, pbs"),
])
def test_a_name_that_the_estate_makes_necessary_is_checked_before_a_tool_runs(ran, estate_, name, arguments, says):
    """Where the sites file gives a choice, the call names its site or its remote. `run` never
    chooses one, and the tool does not run."""
    with pytest.raises(tools.ToolRefusal, match=says) as e:
        tools.run(name, arguments, estate=estate_)
    assert e.value.kind == "invalid" and ran == []


def test_a_refusal_does_not_repeat_the_value_it_refused(ran):
    with pytest.raises(tools.ToolRefusal, match="limit must be a whole number") as e:
        tools.run("proximo_find", {"query": "list nodes", "limit": "hunter2-ternmark"}, estate=ONE)
    assert "ternmark" not in str(e.value)
    with pytest.raises(tools.ToolRefusal, match="product must be one of") as e:
        tools.run("proximo_find", {"query": "list nodes", "product": "ternmark"}, estate=SITE)
    assert "ternmark" not in str(e.value)


@pytest.mark.parametrize("estate_,takes", [(ONE, "query, limit"), (SITE, "query, product, limit")])
def test_an_argument_the_tool_does_not_declare_is_refused_and_never_dropped(ran, estate_, takes):
    says = f"proximo_find takes no argument named 'wiat'; it takes: {takes}"
    with pytest.raises(tools.ToolRefusal, match=says):
        tools.run("proximo_find", {"query": "x", "wiat": 1}, estate=estate_)
    assert ran == []


@pytest.mark.parametrize("estate_,extra", [
    (ONE, {"site": "edge"}), (ONE, {"remote": "pbs"}), (SITE, {"site": "edge", "remote": "pve"}),
    (ONE, {"plane": "pve"}), (SITE, {"remote": "pve", "plane": "pve"}),
    (TWO, {"site": "home", "remote": "main", "target": "lab"}),
    (TWO, {"site": "home", "instalation": "main"}),
])
def test_a_name_where_the_estate_gives_no_choice_is_refused_and_the_call_does_not_run(ran, estate_, extra):
    """The wrong-remote case: a dropped `site` or `remote` would run a confirmed call on the one
    remote that the estate has. The caller named a different one. `plane` and `target` are
    not arguments, and they are refused the same way."""
    (undeclared,) = [k for k in extra if k not in {a.name for a in tools.TOOLS[3].arguments(estate_)}][:1]
    with pytest.raises(tools.ToolRefusal, match=f"proximo_call takes no argument named '{undeclared}'"):
        tools.run("proximo_call", {**CALL, "confirm": True, **extra}, estate=estate_)
    assert ran == []


def test_the_names_give_the_remote_that_the_tool_runs_on(ran, monkeypatch):
    asked: list[tuple] = []
    remote = object()
    monkeypatch.setattr(tools.sites, "estate", lambda: TWO)
    monkeypatch.setattr(tools.sites, "remote", lambda site, name: asked.append((site, name)) or remote)
    tools.run("proximo_call", {**CALL, "confirm": True, "site": "home", "remote": "lab"}, estate=TWO)
    tools.run("proximo_read", {"site": "edge", "path": "/version"}, estate=TWO)
    tools.run("proximo_read", {"site": "edge", "remote": None, "path": "/version"}, estate=TWO)
    assert asked == [("home", "lab"), ("edge", None), ("edge", None)]
    assert ran[0] == ("proximo_call", {**CALL, "confirm": True, "config": remote})
    assert ran[1] == ("proximo_read", {"path": "/version", "config": remote})
    # a tool that runs on no remote is handed none
    tools.run("proximo_find", {"query": "x"}, estate=TWO)
    assert ran[-1] == ("proximo_find", {"query": "x"})


def test_a_sites_file_that_changed_after_the_door_started_is_refused_and_the_tool_does_not_run(ran, monkeypatch):
    monkeypatch.setattr(tools.sites, "estate", lambda: TWO)
    with pytest.raises(tools.ProximoError, match="the sites file changed after this door started"):
        tools.run("proximo_call", {**CALL, "confirm": True}, estate=ONE)
    assert ran == []


def test_an_optional_argument_sent_as_null_is_left_out(ran, estate):
    estate.one("pve")
    tools.run("proximo_read", {"path": "/nodes", "args": None, "wait": None, "diagnose": None}, estate=ONE)
    assert ran == [("proximo_read", {"path": "/nodes", "config": estate.remote("pve")})]


def test_a_right_call_is_handed_to_the_tool_as_it_was_sent(ran, estate):
    estate.one("pve")
    sent = {"path": "/nodes", "args": {"limit": "5"}, "wait": 0, "diagnose": False}
    assert tools.run("proximo_read", sent, estate=ONE) == {"ok": True}
    assert ran == [("proximo_read", {**sent, "config": estate.remote("pve")})]


@pytest.mark.parametrize("name,kind,says", [
    ("proximo_nope", "unknown", "unknown tool 'proximo_nope'; the tools are: proximo_find, proximo_plan"),
    ("undo", "unknown", "unknown tool 'undo'"),                       # a function of the module, not a tool
    ("run", "unknown", "unknown tool 'run'"),
    (["proximo_find"], "invalid", "the tool name must be a string"),
    (None, "invalid", "the tool name must be a string"),
])
def test_a_name_no_tool_has_is_refused(ran, name, kind, says):
    with pytest.raises(tools.ToolRefusal, match=says) as e:
        tools.run(name, {}, estate=ONE)
    assert e.value.kind == kind and ran == []


def test_a_long_or_hidden_name_is_not_handed_back(ran):
    with pytest.raises(tools.ToolRefusal) as e:
        tools.run("x" * 60_000, {}, estate=ONE)
    assert len(str(e.value)) < 200 and e.value.kind == "unknown"
    with pytest.raises(tools.ToolRefusal) as e:
        tools.run("proximo_find", {"query": "x", "y" * 60_000: 1}, estate=ONE)
    assert len(str(e.value)) < 200 and e.value.kind == "invalid"
    with pytest.raises(tools.ToolRefusal) as e:
        tools.run("proximo_find", {"query": "x", "a\u202eb": 1}, estate=ONE)
    assert "\u202e" not in str(e.value) and "\\u202e" in str(e.value)


def test_run_finds_a_path_through_the_real_tool():
    out = tools.run("proximo_find", {"query": "stop vm", "product": "pve"}, estate=SITE)
    assert out["matches"][0]["published_path"] == "/nodes/{node}/qemu/{vmid}/status/stop"


def test_an_answer_no_door_can_write_is_refused_by_run(monkeypatch):
    from proximo.core import unwritable
    unread = {unwritable.UNREAD: "the vendor's answer is nested too deep to read"}
    assert unwritable.why(unread, frames=False) is not None          # the real check, on a real mark
    monkeypatch.setattr(tools, "TOOLS", tuple(dataclasses.replace(t, fn=lambda **kw: unread) for t in tools.TOOLS))
    with pytest.raises(unwritable.AnswerUnwritable):
        tools.run("proximo_ledger_verify", {}, estate=ONE)
