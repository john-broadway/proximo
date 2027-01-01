"""The MCP door: six tools over the engine, called through an MCP client session in this process
(`conftest.mcp_call`), and one time over the real stdio wire.

Each refusal must reach the client as text that it can act on: the sentence of Proximo, in a result
that is marked as an error. `test_a_refusal_reaches_the_client_as_its_own_words` is the control.
"""
from __future__ import annotations

import asyncio
import json
import os
import sys

import pytest

from conftest import DOOR_WAIT_SECONDS, McpRefused, mcp_call, mcp_tools, on_wire
from proximo.doors.mcp import stdio
from proximo.vendor import wire

mcp_sdk = pytest.importorskip("mcp", reason="the [mcp-stdio] extra is not installed")

from proximo.core import engine  # noqa: E402
from proximo.core import tools as core_tools  # noqa: E402
from proximo.core.ledger import LedgerConfig  # noqa: E402
from proximo.core.ledger_open import open_ledger  # noqa: E402
from proximo.doors.mcp import server as door  # noqa: E402
from proximo.errors import ProximoError  # noqa: E402


def _call(server, name, args):
    """One `tools/call` as a client gets it: the answer, or `McpRefused` with the text of the refusal."""
    return asyncio.run(mcp_call(name, args, server=server))


def _properties(server):
    return {tool["name"]: set(tool["inputSchema"]["properties"]) for tool in asyncio.run(mcp_tools(server))}


@pytest.fixture
def server(monkeypatch, tmp_path, estate):
    """The door of a Proximo with one remote, `lab/pve`, that has no arm pair. A call names no
    remote: with one possible value, no tool offers the argument."""
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES"):   # the pins stay
            monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    estate.one("pve")
    return door.build_server()


def test_the_six_tools_and_their_hints(server):
    """readOnlyHint is what a client's permission policy reads: five True, and proximo_call is
    the ONE tool that can mutate (a restore is a call of it with method=undo)."""
    tools = {tool["name"]: tool for tool in asyncio.run(mcp_tools(server))}
    assert sorted(tools) == ["proximo_call", "proximo_find", "proximo_ledger_entries",
                             "proximo_ledger_verify", "proximo_plan", "proximo_read"]
    hints = {n: t["annotations"]["readOnlyHint"] for n, t in tools.items()}
    assert hints == {"proximo_ledger_entries": True, "proximo_ledger_verify": True, "proximo_call": False,
                     "proximo_find": True, "proximo_plan": True, "proximo_read": True}


def test_the_input_schemas_are_pinned(server, estate):
    """A client builds its calls from these names. A drift here is a breaking change and must be
    a deliberate edit of this table. With one remote no tool has a selector. With one site
    that has a remote of each product, three tools take `remote` and find takes `product`."""
    want = {
        "proximo_find": {"query", "limit"},
        "proximo_plan": {"method", "path", "args", "fields"},
        "proximo_read": {"path", "args", "fields", "since", "wait", "diagnose"},
        "proximo_call": {"method", "path", "args", "confirm", "wait"},
        "proximo_ledger_entries": {"limit", "path", "part", "action", "changes_only"},
        "proximo_ledger_verify": {"expected_head", "archive"},
    }
    assert _properties(server) == want
    estate.default()
    for name in ("proximo_plan", "proximo_read", "proximo_call"):
        want[name] = want[name] | {"remote"}
    want["proximo_find"] = want["proximo_find"] | {"product"}
    assert _properties(door.build_server()) == want


def test_plan_answers_on_a_host_that_holds_no_credential(server):
    out = _call(server, "proximo_plan", {"method": "DELETE", "path": "/nodes/x/qemu/1"})
    assert out["allowed"] is False and out["needs"] == "arm" and out["access"] == "mutate"
    assert "purge" not in out["published_parameters"] and out["parameters_more"] >= 1
    full = _call(server, "proximo_plan", {"method": "DELETE", "path": "/nodes/x/qemu/1",
                                          "fields": "purge"})
    assert "purge" in full["published_parameters"]
    out = _call(server, "proximo_plan", {"method": "GET", "path": "/nodes/x/status"})
    assert out["allowed"] is True and out["access"] == "read"


def test_find_matches_every_term_and_says_when_it_truncates(server, estate):
    estate.default()                      # a product of each kind: find then takes `product`
    server = door.build_server()
    out = _call(server, "proximo_find", {"query": "qemu snapshot", "product": "pve", "limit": 3})
    assert out["total"] > 3 and out["truncated"] is True and len(out["matches"]) == 3
    for m in out["matches"]:
        hay = f"{m['published_path']} {' '.join(m['params'])}"
        assert "qemu" in hay and "snapshot" in hay, m
    out = _call(server, "proximo_find", {"query": "no-such-thing-anywhere"})
    assert out["matches"] == [] and "note" in out


def test_a_refusal_reaches_the_client_as_its_own_words(server, estate):
    """A remote that cannot be used (its table lost `base_url`): proximo_read must say so in the
    door's words, never a traceback and never a bare name of a tool."""
    estate.write({"lab": {"pve": {k: v for k, v in estate.fields("pve").items() if k != "base_url"}}})
    with pytest.raises(McpRefused) as e:
        _call(server, "proximo_read", {"path": "/nodes/x/status"})
    text = str(e.value)
    assert text.startswith("tool 'proximo_read' failed: ") and "remote lab/pve lacks base_url" in text, text


def test_call_refuses_a_read_and_an_unarmed_mutation_and_receipts_the_latter(server, tmp_path):
    read = {"method": "GET", "path": "/nodes/x/status"}
    mutate = {"method": "DELETE", "path": "/nodes/x/qemu/1", "confirm": True}
    with pytest.raises(McpRefused, match="is a read"):
        _call(server, "proximo_call", read)
    with pytest.raises(McpRefused, match="not armed"):
        _call(server, "proximo_call", mutate)
    # PLAN BY DEFAULT: the same call without confirm is the plan, touches nothing, refuses nothing.
    plan = _call(server, "proximo_call", {k: v for k, v in mutate.items() if k != "confirm"})
    assert plan["status"] == "plan" and plan["allowed"] is False and plan["needs"] == "arm"
    rows = [json.loads(line) for line in (tmp_path / "audit.log").read_text().splitlines()]
    refused = [r for r in rows if r["action"] == "refuse"]
    assert refused[-1].get("path", "") == "/nodes/x/qemu/1" and refused[-1]["detail"]["needs"] == "arm"
    assert not [r for r in rows if r["outcome"] == "executing"]


def test_the_doors_receipt_and_a_direct_ledger_row_verify_as_one_chain(server, tmp_path):
    """A row that `open_ledger` writes and a row that this door's refusal writes are one keyed chain,
    and no archive appears."""
    config = LedgerConfig(ledger_log_path=str(tmp_path / "audit.log"))
    open_ledger(config).record("mcp.row", path="/x", change=False, outcome="ok", detail={})
    mutate = {"method": "DELETE", "path": "/nodes/x/qemu/1", "confirm": True}
    with pytest.raises(McpRefused, match="not armed"):
        _call(server, "proximo_call", mutate)
    v = open_ledger(config).verify()
    assert v.ok and v.entries == 2, v
    assert not list(tmp_path.glob("audit.log.unkeyed-*"))
    out = _call(server, "proximo_ledger_verify", {})
    assert out["ok"] is True and out["entries"] == 2 and out["keyed"] is True


def test_the_unknown_tool_pointer_names_the_doors_own_tools(server):
    with pytest.raises(McpRefused, match="unknown tool 'pve_vm_start'; the tools are: proximo_find, proximo_plan"):
        _call(server, "pve_vm_start", {})


def test_the_door_over_the_real_stdio_wire(tmp_path, estate):
    """A subprocess of `python -m proximo.doors.mcp.stdio`, one remote with no arm pair at a host
    that does not resolve: tools/list carries the hints, proximo_plan answers, and a mutation plan says
    what would change the answer."""
    estate.one("pve")
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    env = {k: v for k, v in os.environ.items()
           if not k.startswith("PROXIMO_") or k in ("PROXIMO_ENV_FILE", "PROXIMO_SITES")}
    env["PROXIMO_LEDGER_LOG"] = str(tmp_path / "audit.log")
    params = StdioServerParameters(command=sys.executable, args=["-m", "proximo.doors.mcp.stdio"], env=env)

    async def drive():
        async with stdio_client(params) as (r, w), ClientSession(r, w) as s:
            init = await asyncio.wait_for(s.initialize(), timeout=DOOR_WAIT_SECONDS)
            assert on_wire(init)["serverInfo"]["name"] == "proximo"
            tools = await asyncio.wait_for(s.list_tools(), timeout=DOOR_WAIT_SECONDS)
            hints = {t["name"]: t["annotations"]["readOnlyHint"] for t in on_wire(tools)["tools"]}
            assert hints["proximo_call"] is False and hints["proximo_read"] is True
            # proximo_plan declares no `confirm`, and an undeclared argument is refused (`stray` below), so
            # this call has the plan's own arguments only.
            mutate = {"method": "DELETE", "path": "/nodes/x/qemu/1"}
            res = await asyncio.wait_for(s.call_tool("proximo_plan", mutate), timeout=DOOR_WAIT_SECONDS)
            assert not on_wire(res)["isError"]
            stray = await asyncio.wait_for(s.call_tool("proximo_plan", {**mutate, "confirm": True}),
                                           timeout=DOOR_WAIT_SECONDS)
            assert on_wire(stray)["isError"] and stray.content[0].text.startswith(
                "proximo_plan takes no argument named 'confirm'; it takes: ")
            body = json.loads(res.content[0].text)
            assert body["allowed"] is False and body["needs"] == "arm"
            read = {"path": "/nodes/x/status"}
            res = await asyncio.wait_for(s.call_tool("proximo_read", read), timeout=DOOR_WAIT_SECONDS)
            assert on_wire(res)["isError"] and "the vendor is unreachable" in res.content[0].text, res

    asyncio.run(drive())


def test_the_door_without_the_sdk_says_which_extra(monkeypatch):
    """A missing SDK is one line naming what to install, never a traceback."""
    import proximo.doors.mcp
    monkeypatch.setitem(sys.modules, "mcp", None)                      # the SDK is not installed
    monkeypatch.delitem(sys.modules, "proximo.doors.mcp.sdk", raising=False)
    monkeypatch.delattr(proximo.doors.mcp, "sdk", raising=False)
    said = r"needs the \[mcp-stdio\] extra: pip install 'proximo-proxmox\[mcp-stdio\]'"
    with pytest.raises(ProximoError, match=said):
        door.build_server()


def test_the_engine_is_what_the_door_calls(estate):
    """No second engine: the door's plan is engine.resolve + governance.govern, nothing else."""
    row = engine.resolve("pve", "GET", "/nodes/x/status")
    assert core_tools.plan(estate.remote("pve"), "GET", "/nodes/x/status")["published_path"] == row.path


# --- a vendor error, and the two ledger tools ------------------------------------------------

def test_a_vendor_error_reaches_the_client_without_the_estates_path(server, monkeypatch, tmp_path, estate):
    """httpx names host, port and path in its message. The client gets the door's words, without them."""
    tok = tmp_path / "tok"
    tok.write_text("user@pam!t=s\n")
    tok.chmod(0o600)
    estate.one("pve", base_url="https://estate.invalid:8006/api2/json", token_path=str(tok))
    import httpx

    def forbidden(request):
        return httpx.Response(403, json={"errors": {"perm": "denied"}})
    real = wire.Client.__init__

    def patched(self, config):
        real(self, config)
        self._client = httpx.Client(base_url=config.base_url, transport=httpx.MockTransport(forbidden))
    monkeypatch.setattr(wire.Client, "__init__", patched)
    with pytest.raises(McpRefused) as e:
        _call(server, "proximo_read", {"path": "/nodes/x/status"})
    text = str(e.value)
    assert "403" in text and "vendor" in text, text
    assert "estate.invalid" not in text and "8006" not in text and "/nodes/x/status" not in text, text


def test_ledger_verify_is_a_read_and_mints_no_key(server, tmp_path):
    """`open_ledger` is for a writer, and it creates the HMAC key on first use. A tool that
    advertises readOnlyHint must not create the key of the ledger as a side effect."""
    before = sorted(os.listdir(tmp_path))
    out = _call(server, "proximo_ledger_verify", {})
    assert out["entries"] == 0 and "note" in out
    assert sorted(os.listdir(tmp_path)) == before, "proximo_ledger_verify created files"
    # and on a real keyed ledger it verifies with the key that exists, still creating nothing
    config = LedgerConfig(ledger_log_path=str(tmp_path / "audit.log"))
    open_ledger(config).record("row", path="/x", change=False, outcome="ok", detail={})
    after = sorted(os.listdir(tmp_path))
    out = _call(server, "proximo_ledger_verify", {})
    assert out["ok"] is True and out["entries"] == 1 and out["keyed"] is True
    assert sorted(os.listdir(tmp_path)) == after


def test_the_env_pin_is_a_row_the_chain_must_still_hold(server, tmp_path, monkeypatch):
    """PROXIMO_LEDGER_EXPECTED_HEAD is a static value and the head moves on every row, so an exact
    match fails on the first legitimate row after it. The env pin is a row the chain must
    still HOLD: later rows are fine; a cut below it, or a replaced file, is not. The argument stays
    exact: a caller passing a fresh off-box head is asking about the tail."""
    log = tmp_path / "audit.log"
    config = LedgerConfig(ledger_log_path=str(log))
    led = open_ledger(config)
    led.record("row", path="/x", change=False, outcome="ok", detail={})
    pinned = led.head()
    monkeypatch.setenv("PROXIMO_LEDGER_EXPECTED_HEAD", f" {pinned.upper()} ")   # spaces and upper case are accepted
    led.record("row", path="/y", change=False, outcome="ok", detail={})     # ordinary activity
    out = _call(server, "proximo_ledger_verify", {})
    assert out["ok"] is True and out["pinned"] == "env", out
    assert out["tail_verified"] is False          # a held row says nothing about a row forged after it
    exact = _call(server, "proximo_ledger_verify", {"expected_head": pinned})              # the argument: the tail
    assert exact["ok"] is False and "head mismatch" in exact["reason"] and exact["pinned"] == "argument"
    assert _call(server, "proximo_ledger_verify", {"expected_head": led.head()})["tail_verified"] is True
    log.write_text("")                                                            # wiped below the pin
    out = _call(server, "proximo_ledger_verify", {})
    assert out["ok"] is False and "pinned row" in out["reason"], out
    other = tmp_path / "other"
    other.mkdir()
    fresh = open_ledger(LedgerConfig(ledger_log_path=str(other / "audit.log")))
    fresh.record("row", path="/x", change=False, outcome="ok", detail={})
    log.write_text((other / "audit.log").read_text())                             # a replaced file
    (tmp_path / "audit.key").write_bytes((other / "audit.key").read_bytes())
    assert _call(server, "proximo_ledger_verify", {})["ok"] is False
    monkeypatch.setenv("PROXIMO_LEDGER_EXPECTED_HEAD", "not-a-head")
    with pytest.raises(McpRefused, match="PROXIMO_LEDGER_EXPECTED_HEAD") as e:
        _call(server, "proximo_ledger_verify", {})
    assert "not-a-head" not in str(e.value)                                       # the env value is not echoed
    with pytest.raises(McpRefused, match="expected_head"):
        _call(server, "proximo_ledger_verify", {"expected_head": "zz"})


def test_find_refuses_a_negative_limit(server):
    with pytest.raises(McpRefused, match="0 or more"):
        _call(server, "proximo_find", {"query": "qemu", "limit": -1})


# --- the stdio door's own main, run by the test --------------------

def _rows(path):
    import json  # noqa: PLC0415
    return [json.loads(x) for x in path.read_text().splitlines() if x.strip()] if path.exists() else []


@pytest.fixture
def clean_env(monkeypatch):
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES"):   # the pins stay
            monkeypatch.delenv(var)


def test_the_stdio_door_stamps_both_session_rows_even_when_serving_crashes(clean_env, tmp_path, monkeypatch):
    """`main` writes door_start before it serves and door_end in a finally. A `main` that
    keeps the words and loses the calls (`if False: record(...)`) fails here."""
    log = tmp_path / "audit.log"
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(log))

    from proximo.doors.mcp import sdk

    def boom(server):
        raise RuntimeError("stdin closed")
    monkeypatch.setattr(sdk, "run_stdio", boom)
    with pytest.raises(RuntimeError, match="stdin closed"):
        stdio.main([])
    kinds = [(r["action"], r["part"]) for r in _rows(log) if r["action"].startswith("door_")]
    assert kinds == [("door_start", "door/mcp-stdio"), ("door_end", "door/mcp-stdio")]


@pytest.mark.parametrize("switch", ["PROXIMO_SURFACES", "PROXIMO_SCOPE_PATH", "PROXIMO_ARM_TTL",
                                    "PROXIMO_CALLER_KEYS_DIR", "PROXIMO_A2A_SIGNING_KEY_FILE"])
def test_the_stdio_door_refuses_a_retired_switch_before_it_builds(clean_env, switch, monkeypatch, capsys):
    """Each variable names a check that Proximo does not have. The stdio door refuses to start with one set:
    the operator is told, and is never served with fewer checks than expected."""
    monkeypatch.setenv(switch, "/vms/100" if switch != "PROXIMO_ARM_TTL" else "900")
    monkeypatch.setattr(stdio, "build_server", lambda *a, **k: (_ for _ in ()).throw(AssertionError("built")))
    assert stdio.main([]) == 3
    assert switch in capsys.readouterr().err
