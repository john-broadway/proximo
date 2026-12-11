"""Text that cannot be encoded as UTF-8 (a lone surrogate) can never reach the vendor, so the core refuses it where
it takes a call, for a plan and a call alike, before anything is built, ledgered or sent. One sentence, Proximo's
own, naming the argument by its name and never the value, wherever the core is the first to see it: the MCP tool
(the call the stdio door serves), REST, and MCP over HTTP on the SDK's major 1. Elsewhere something earlier refuses
it, and these tests hold that too, with nothing sent and nothing written: the shell checks its argv first (exit 3,
its own sentence); MCP over HTTP on major 2 and A2A parse the frame in their SDK, which refuses the escape.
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
from proximo.core.engine import engine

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
def vendor(monkeypatch, tmp_path):
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var != "PROXIMO_ENV_FILE":
            monkeypatch.delenv(var)
    token = tmp_path / "token"
    token.write_text("test@pam!t=00000000-0000-0000-0000-000000000000")
    token.chmod(0o600)
    monkeypatch.setenv("PROXIMO_AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setenv("PROXIMO_API_BASE_URL", "https://pve.invalid:8006/api2/json")
    monkeypatch.setenv("PROXIMO_TOKEN_PATH", str(token))
    monkeypatch.setattr(engine.arm, "arm_state", lambda cfg=None: engine.arm.ArmGateState(True, True, "armed"))
    v = _Vendor()
    monkeypatch.setattr(engine, "_client", lambda product, c=None: v)
    return v


def _ledger_rows() -> list[str]:
    path = os.environ["PROXIMO_AUDIT_LOG"]
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [line for line in f if line.strip()]


#: (tool arguments, shell argv, the sentence): each place a call carries the caller's text
CASES = {
    "plan, a value": ({"tool": "proximo_plan", "plane": "pve", "method": "PUT", "path": CONFIG,
                       "args": {"description": LONE}},
                      ["pve", "PUT", CONFIG, f"description={LONE}", "--plan"],
                      "the argument 'description' cannot be encoded as UTF-8"),
    "call, a value": ({"tool": "proximo_call", "plane": "pve", "method": "PUT", "path": CONFIG,
                       "args": {"description": LONE}, "confirm": True, "wait": 0},
                      ["pve", "PUT", CONFIG, f"description={LONE}", "--confirm", "--wait", "0"],
                      "the argument 'description' cannot be encoded as UTF-8"),
    "call, a nested value": ({"tool": "proximo_call", "plane": "pve", "method": "PUT", "path": CONFIG,
                              "args": {"description": {"k": ["x", LONE]}}, "confirm": True, "wait": 0},
                             None,
                             "the argument 'description' cannot be encoded as UTF-8"),
    "plan, a name": ({"tool": "proximo_plan", "plane": "pve", "method": "PUT", "path": CONFIG,
                      "args": {f"de{LONE}": "x"}},
                     ["pve", "PUT", CONFIG, f"de{LONE}=x", "--plan"],
                     "the argument 'dea\\ud800b' cannot be encoded as UTF-8"),
    "read, a query value": ({"tool": "proximo_read", "plane": "pve", "path": STATUS, "args": {"type": LONE}},
                            ["pve", "GET", STATUS, f"type={LONE}"],
                            "the argument 'type' cannot be encoded as UTF-8"),
    "read, the path": ({"tool": "proximo_read", "plane": "pve", "path": f"/nodes/pv{LONE}e1/status"},
                       ["pve", "GET", f"/nodes/pv{LONE}e1/status"],
                       "the path cannot be encoded as UTF-8"),
    "read, fields": ({"tool": "proximo_read", "plane": "pve", "path": STATUS, "fields": f"cpu,{LONE}"},
                     ["pve", "GET", STATUS, "--fields", f"cpu,{LONE}"],
                     "the fields cannot be encoded as UTF-8"),
    "read, since": ({"tool": "proximo_read", "plane": "pve", "path": STATUS, "since": LONE},
                    ["pve", "GET", STATUS, "--since", LONE],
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
    the one it has said since 3fedd26d, the codec's, naming the character as its escape and its place."""
    _, argv, _ = CASES[case]
    assert argv is not None
    from proximo.core.doors import cli
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        got = cli.main(argv)
    assert got == cli.EXIT_USAGE, err.getvalue()[:400]
    said = err.getvalue()
    assert said.startswith("usage: 'utf-8' codec can't encode character '\\ud800'") and said.count("\n") == 1, said
    assert out.getvalue() == "" and "\ud800" not in said
    assert vendor.requests == [] and _ledger_rows() == []


@pytest.mark.parametrize("case", CASES, ids=CASES)
def test_the_mcp_tool_refuses_with_the_sentence(vendor, case):
    pytest.importorskip("mcp", reason="the [mcp] extra is not installed")
    from proximo.core.doors.mcpcompat import ToolError
    tool, args = _tool(CASES[case][0])
    with pytest.raises((ToolError, Exception)) as e:
        asyncio.run(seam.door.build_server().call_tool(tool, args))
    assert str(e.value) == f"Error executing tool {tool}: {CASES[case][2]}"
    _assert_refused_once(str(e.value), CASES[case][2], vendor)


@pytest.mark.parametrize("case", CASES, ids=CASES)
def test_rest_refuses_with_the_sentence(vendor, case):
    pytest.importorskip("starlette", reason="the [http] extra is not installed")
    from proximo.core.doors import http
    tool, args = _tool(CASES[case][0])
    status, text = asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER), f"/tools/{tool}", args))
    assert status == 502
    said = json.loads(text)["error"]
    assert said == f"tool {tool!r} failed: {CASES[case][2]}"
    _assert_refused_once(said, CASES[case][2], vendor)


async def _mcp_raw_call(tool: str, args: dict[str, Any]) -> httpx.Response:
    """A `tools/call` sent to the MCP door over HTTP as ASCII JSON, after the handshake. The SDK's own client cannot
    send a lone surrogate (it encodes its request as UTF-8 first); a client in another language can, as `\\ud800`."""
    from proximo.core.doors import mcphttp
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
    """What each major of the MCP SDK truly does with the escape of a lone surrogate. Major 2 parses the frame
    (pydantic's JSON) before our tool runs and refuses it: the answer is JSON-RPC's own `Parse error`, and the
    core's sentence never runs. Major 1 hands a value to the tool, and the core refuses it with its own sentence, as
    a tool error; an argument NAME holding one it refuses itself, with JSON-RPC's `Invalid params`. Either way
    nothing is sent and nothing is written."""
    pytest.importorskip("starlette", reason="the [mcp-http] extra is not installed")
    from proximo.core.doors import mcpcompat
    tool, args = _tool(CASES[case][0])
    r = asyncio.run(_mcp_raw_call(tool, args))
    if mcpcompat.MCP_MAJOR == 2:
        assert r.status_code == 400 and r.json()["error"]["code"] == -32700, r.text[:400]
    else:
        (line,) = [x for x in r.text.splitlines() if x.startswith("data: ")] or [f"data: {r.text}"]
        frame = json.loads(line[len("data: "):])
        assert r.status_code == 200, r.text[:400]
        if case == "plan, a name":
            assert frame["error"]["code"] == -32602, r.text[:400]
        else:
            assert frame["result"]["isError"] is True, r.text[:400]
            assert "cannot be encoded as UTF-8" in frame["result"]["content"][0]["text"], r.text[:400]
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
    from proximo.core.doors.a2a import door as a2a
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
