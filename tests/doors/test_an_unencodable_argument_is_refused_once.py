"""Text that cannot be encoded as UTF-8 (a lone surrogate) can never reach the vendor. So the core refuses it where
it takes a call, for a plan and for a call. The core does this before it builds, records or sends anything. One
sentence, Proximo's own, naming the argument by its name and never the value, wherever the core is the first to see
it: the MCP tool (the call the stdio door serves) and REST.

Elsewhere something earlier refuses it, and these tests hold that too, with nothing sent and nothing written:

- The shell checks its argv first (exit 3, its own sentence).
- MCP over HTTP and A2A parse the frame in their SDK, which refuses the escape.
"""
from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
from typing import Any

import httpx
import pytest

import test_safety_holds_at_every_door as seam
from conftest import McpRefused, mcp_call
from proximo.core import engine
from proximo.vendor import arm

LONE = "a\ud800b"
CONFIG = "/nodes/pve1/qemu/101/config"
STATUS = "/nodes/pve1/status"


class _Vendor:
    def __init__(self):
        self.requests: list[tuple[str, str]] = []

    def call(self, method, path, params=None):
        self.requests.append((method, path))
        return {"description": "old"}


@pytest.fixture
def vendor(monkeypatch, tmp_path, estate):
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES"):
            monkeypatch.delenv(var)
    token = tmp_path / "token"
    token.write_text("test@pam!t=00000000-0000-0000-0000-000000000000")
    token.chmod(0o600)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    estate.change("pve", base_url="https://pve.invalid:8006/api2/json", token_path=str(token))
    monkeypatch.setattr(arm, "arm_state", lambda config: arm.ArmGateState(True, True, "armed"))
    v = _Vendor()
    monkeypatch.setattr(engine, "_client", lambda product, c=None: v)
    return v


def _ledger_rows() -> list[str]:
    path = os.environ["PROXIMO_LEDGER_LOG"]
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [line for line in f if line.strip()]


#: (tool arguments, shell argv, the sentence): each place a call carries the caller's text
CASES = {
    "plan, a value": ({"tool": "proximo_plan", "remote": "pve", "method": "PUT", "path": CONFIG,
                       "args": {"description": LONE}},
                      ["PUT", CONFIG, f"description={LONE}", "--plan", "--remote", "pve"],
                      "the argument 'description' cannot be encoded as UTF-8"),
    "call, a value": ({"tool": "proximo_call", "remote": "pve", "method": "PUT", "path": CONFIG,
                       "args": {"description": LONE}, "confirm": True, "wait": 0},
                      ["PUT", CONFIG, f"description={LONE}", "--confirm", "--wait", "0", "--remote", "pve"],
                      "the argument 'description' cannot be encoded as UTF-8"),
    "call, a nested value": ({"tool": "proximo_call", "remote": "pve", "method": "PUT", "path": CONFIG,
                              "args": {"description": {"k": ["x", LONE]}}, "confirm": True, "wait": 0},
                             None,
                             "the argument 'description' cannot be encoded as UTF-8"),
    "plan, a name": ({"tool": "proximo_plan", "remote": "pve", "method": "PUT", "path": CONFIG,
                      "args": {f"de{LONE}": "x"}},
                     ["PUT", CONFIG, f"de{LONE}=x", "--plan", "--remote", "pve"],
                     "the argument 'dea\\ud800b' cannot be encoded as UTF-8"),
    "read, a query value": ({"tool": "proximo_read", "remote": "pve", "path": STATUS, "args": {"type": LONE}},
                            ["GET", STATUS, f"type={LONE}", "--remote", "pve"],
                            "the argument 'type' cannot be encoded as UTF-8"),
    "read, the path": ({"tool": "proximo_read", "remote": "pve", "path": f"/nodes/pv{LONE}e1/status"},
                       ["GET", f"/nodes/pv{LONE}e1/status", "--remote", "pve"],
                       "the path cannot be encoded as UTF-8"),
    "read, fields": ({"tool": "proximo_read", "remote": "pve", "path": STATUS, "fields": f"cpu,{LONE}"},
                     ["GET", STATUS, "--fields", f"cpu,{LONE}", "--remote", "pve"],
                     "the fields cannot be encoded as UTF-8"),
    "read, since": ({"tool": "proximo_read", "remote": "pve", "path": STATUS, "since": LONE},
                    ["GET", STATUS, "--since", LONE, "--remote", "pve"],
                    "the since cannot be encoded as UTF-8"),
}


def _tool(case: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    args = dict(case)
    return args.pop("tool"), args


def _assert_refused_once(text: str, sentence: str, vendor: _Vendor) -> None:
    assert sentence in text, text[:400]
    assert "PydanticSerializationError" not in text and "\ud800" not in text, text[:400]
    assert vendor.requests == []
    assert _ledger_rows() == []


#: the shell's arguments are flat k=v strings: a nested value cannot be typed there
TYPED = [case for case in CASES if CASES[case][1] is not None]


@pytest.mark.parametrize("case", TYPED, ids=TYPED)
def test_the_shell_refuses_it_first_exit_3_in_its_own_sentence(vendor, case):
    """The shell checks its argv before the core is reached (before the reach grant is written): its sentence is
    the codec's, naming the character as its escape and its place."""
    _, argv, _ = CASES[case]
    assert argv is not None
    from proximo.doors import shell as shell
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        got = shell.main(argv)
    assert got == shell.EXIT_USAGE, err.getvalue()[:400]
    said = err.getvalue()
    assert said.startswith("usage: 'utf-8' codec can't encode character '\\ud800'") and said.count("\n") == 1, said
    assert out.getvalue() == "" and "\ud800" not in said
    assert vendor.requests == [] and _ledger_rows() == []


@pytest.mark.parametrize("case", CASES, ids=CASES)
def test_the_mcp_tool_refuses_with_the_sentence(vendor, case):
    pytest.importorskip("mcp", reason="the [mcp-stdio] extra is not installed")
    tool, args = _tool(CASES[case][0])
    if case == "plan, a name":      # the client of the SDK cannot write this name: the call does not leave it
        with pytest.raises(BaseException) as unsent:
            asyncio.run(mcp_call(tool, args))
        assert "UnicodeEncodeError" in repr(getattr(unsent.value, "exceptions", [unsent.value]))
        assert vendor.requests == [] and _ledger_rows() == []
        return
    with pytest.raises(McpRefused) as e:
        asyncio.run(mcp_call(tool, args))
    assert str(e.value) == f"tool {tool!r} failed: {CASES[case][2]}"
    _assert_refused_once(str(e.value), CASES[case][2], vendor)


@pytest.mark.parametrize("case", CASES, ids=CASES)
def test_rest_refuses_with_the_sentence(vendor, case):
    pytest.importorskip("starlette", reason="the [rest] extra is not installed")
    from proximo.doors import rest as http
    tool, args = _tool(CASES[case][0])
    status, text = asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER), f"/tools/{tool}", args))
    assert status == 502
    said = json.loads(text)["error"]
    assert said == f"tool {tool!r} failed: {CASES[case][2]}"
    _assert_refused_once(said, CASES[case][2], vendor)


async def _mcp_raw_call(tool: str, args: dict[str, Any]) -> httpx.Response:
    """A `tools/call` sent to the MCP door over HTTP as ASCII JSON, after the handshake. The SDK's own client cannot
    send a lone surrogate (it encodes its request as UTF-8 first); a client in another language can, as `\\ud800`."""
    from proximo.doors.mcp import http as mcphttp
    app = mcphttp.build_app(token=seam.NET_BEARER)
    head = {**seam.BEARER, "Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    async with app.router.lifespan_context(app), httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url=seam.BASE, headers=head, timeout=30) as hx:
        hello = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}
        r = await hx.post("/mcp", content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                                       "params": hello}))
        assert r.status_code == 200, r.text[:300]
        more = {"mcp-protocol-version": "2025-06-18"}
        if r.headers.get("mcp-session-id"):
            more["mcp-session-id"] = r.headers["mcp-session-id"]
        ready = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        await hx.post("/mcp", headers=more, content=json.dumps(ready))
        return await hx.post("/mcp", headers=more, content=json.dumps(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": args}}))


@pytest.mark.parametrize("case", CASES, ids=CASES)
def test_mcp_over_http_refuses_it_before_the_core_with_nothing_sent_and_nothing_written(vendor, case):
    """What the MCP SDK truly does with the escape of a lone surrogate: it parses the frame (pydantic's JSON)
    before our tool runs and refuses it. The answer is JSON-RPC's own `Parse error`, and the core's sentence never
    runs. Nothing is sent and nothing is written."""
    pytest.importorskip("starlette", reason="the [mcp-http] extra is not installed")
    tool, args = _tool(CASES[case][0])
    r = asyncio.run(_mcp_raw_call(tool, args))
    assert r.status_code == 400 and r.json()["error"]["code"] == -32700, r.text[:400]
    assert "\ud800" not in r.text and vendor.requests == [] and _ledger_rows() == []


def _a2a_body(tool: str, args: dict[str, Any]) -> bytes:
    """The JSON-RPC request the official client sends, as ASCII JSON: a lone surrogate travels as its `\\u`
    escape, which is how a client in any language can send one."""
    return json.dumps({"method": "SendMessage", "id": "call", "jsonrpc": "2.0",
                       "params": {"message": {"messageId": "m-call", "role": "ROLE_USER",
                                              "parts": [{"data": {"skill": tool, "params": args}}]},
                                  "configuration": {}}}).encode()


@pytest.mark.parametrize("case", CASES, ids=CASES)
def test_a2a_refuses_it_before_the_core_with_nothing_sent_and_nothing_written(vendor, case):
    """The A2A SDK turns the message into protobuf before our executor runs, and protobuf refuses a string that
    is not UTF-8: the answer is the SDK's JSON-RPC `Invalid params`, and the core's sentence never runs here."""
    pytest.importorskip("a2a", reason="the [a2a] extra is not installed")
    from proximo.doors import a2a as a2a
    tool, args = _tool(CASES[case][0])
    app = a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER)

    async def post() -> httpx.Response:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=seam.BASE,
                                     headers={**seam.BEARER, "A2A-Version": "1.0"}) as hx:
            return await hx.post("/", content=_a2a_body(tool, args), headers={"Content-Type": "application/json"})
    r = asyncio.run(post())
    error = r.json()["error"]
    assert error["code"] == -32602 and error["message"] == "Invalid params", r.text[:400]
    assert "\ud800" not in r.text and vendor.requests == [] and _ledger_rows() == []
