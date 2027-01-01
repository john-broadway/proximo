"""The safety controls hold at every door.

These tests prove each safety control at each door's own entry. So no change to one door can leave a
control in place at only some of the doors. A local in-process client drives each door through its real
entry point. No test opens a socket to anything else, and none calls a live vendor: `engine._client` is a
stand-in that answers what the test installs. The five doors:

    shell       `proximo-shell`: `shell.main(argv)`
    mcp-stdio   the server that the stdio door serves, an MCP client session in this process
    mcp-http    the streamable-HTTP app, an MCP client over an ASGI transport
    rest        the REST app, called as an ASGI app (no URL parser in front of it)
    a2a         the A2A app, the official A2A client over an ASGI transport

The four controls, each proven at each door:

    fence       a read of an untrusted path, the fence on, arrives fenced with its `source`
    withhold    a read of a path `records/secrets.toml` names arrives with the field absent and
                named in `withheld`, and the planted value is in none of the door's bytes
    ledger      `proximo_ledger_entries` carries no `path` and no `source` (where the ledger lives)
    ledgered    a plan's secret-named argument arrives as a fingerprint, the planted value in none
                of the door's bytes

and the two input checks that a refusal quoting its input whole depends on:

    a tool name is refused by its length before any refusal quotes it
    `proximo_ledger_entries`' `limit` is the shell's 1 to 1000
"""
from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
from dataclasses import dataclass
from typing import Any

import httpx
import pytest

from conftest import mcp_result, on_wire
from proximo.core import engine, principal
from proximo.core.ledger import LedgerConfig, read_entries
from proximo.core.ledger_open import open_ledger
from proximo.doors import shell as shell

BASE = "http://localhost"
NET_BEARER = "t0k"
BEARER = {"Authorization": f"Bearer {NET_BEARER}"}

DOORS = ["shell", "mcp-stdio", "mcp-http", "rest", "a2a"]
TOOL_DOORS = [d for d in DOORS if d != "shell"]   # the four that run `build_server()`'s tools

#: values planted in what the vendor answers and in what a caller sends: neither may be in any byte
#: a door hands back
PLANTED_KEY = "PLANTED-subscription-key-3b8e1f"
PLANTED_CREDENTIAL = "PLANTED-password-7f3a9c2d"

QEMU_LIST = "/nodes/pve1/qemu"               # records/taint.toml: guest-authored names
SUBSCRIPTION = "/nodes/pve1/subscription"    # records/secrets.toml: drop = ["key"]
USERS = "/access/users"                      # a create with a `password` parameter

#: what the stand-in vendor answers, by called path
ANSWERS: dict[str, Any] = {
    QEMU_LIST: [{"vmid": 100, "name": "guest-one"}],
    SUBSCRIPTION: {"key": PLANTED_KEY, "status": "active"},
}


@dataclass
class Out:
    """What a door handed back: every byte as the caller reads it, and the answer as an object
    when the door gave one (None when it refused)."""
    text: str
    answer: dict[str, Any] | None
    refused: bool


class _Estate:
    def call(self, method, path, params=None):
        return json.loads(json.dumps(ANSWERS.get(path, [])))


@pytest.fixture
def env(monkeypatch, tmp_path, estate):
    """The remote `lab/pve` of the default estate (a 0600 token, a ledger under tmp), the
    fence on, a stand-in for the wire. A call names it with `remote="pve"`."""
    for var in list(os.environ):
        # the pin on the real env file stays, and the sites file of the test
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES"):
            monkeypatch.delenv(var)
    token = tmp_path / "token"
    token.write_text("seam5@pam!t=00000000-0000-0000-0000-000000000000")
    token.chmod(0o600)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    estate.change("pve", base_url="https://pve.invalid:8006/api2/json", token_path=str(token))
    monkeypatch.setenv("PROXIMO_TAINT_FENCE", "1")
    monkeypatch.setattr(engine, "_client", lambda product, c: _Estate())
    yield tmp_path
    principal.set_serving_door("mcp-stdio")


def _a_ledger_exists() -> None:
    """A row in the ledger, so a read of it has a path and a source to give."""
    open_ledger(LedgerConfig.from_environment()).record("refuse", path="pve:GET /x", outcome="refused",
                                                detail={"reason": "seam 5"})


# --- each door's entry --------------------------------------------------------------------------------

def _shell_argv(tool: str, args: dict[str, Any]) -> list[str]:
    which = [x for name in ("site", "remote") if name in args for x in (f"--{name}", args[name])]
    if tool == "proximo_read":
        return ["GET", args["path"], *which]
    if tool == "proximo_plan":
        return [args["method"], args["path"], *(f"{k}={v}" for k, v in args["args"].items()), "--plan", *which]
    assert tool == "proximo_ledger_entries"
    return ["ledger", "entries", *(["--limit", str(args["limit"])] if "limit" in args else [])]


def _parsed(text: str) -> dict[str, Any] | None:
    try:
        value = json.loads(text)
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def _shell(tool: str, args: dict[str, Any]) -> Out:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        shell.main(_shell_argv(tool, args))
    answer = _parsed(out.getvalue())
    return Out(out.getvalue() + err.getvalue(), answer, answer is None)



def _mcp_stdio(tool: str, args: dict[str, Any]) -> Out:
    pytest.importorskip("mcp", reason="the [mcp-stdio] extra is not installed")
    result = asyncio.run(mcp_result(tool, args))
    texts = [block["text"] for block in result["content"]]
    if result["isError"]:                   # a refusal: its text is what a caller reads
        return Out("\n".join(texts), None, True)
    text = "\n".join([*texts, json.dumps(result["structuredContent"], default=str)])
    return Out(text, _parsed(text.splitlines()[0]), False)


async def _http_session(call):
    pytest.importorskip("starlette", reason="the [mcp-http] extra is not installed")
    from mcp import ClientSession
    from mcp.client.streamable_http import streamable_http_client

    from proximo.doors.mcp import http as mcphttp
    app = mcphttp.build_app(token=NET_BEARER)
    hx = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE, headers=BEARER, timeout=30)
    async with app.router.lifespan_context(app):
        async with streamable_http_client(f"{BASE}/mcp", http_client=hx) as streams:
            async with ClientSession(streams[0], streams[1]) as session:
                await session.initialize()
                return await call(session)


def _mcp_http(tool: str, args: dict[str, Any]) -> Out:
    async def call(session):
        return on_wire(await session.call_tool(tool, args))
    result = asyncio.run(_http_session(call))
    text = "\n".join(block["text"] for block in result["content"])
    refused = result["isError"]
    return Out(text, None if refused else _parsed(text), refused)


async def _asgi_post(app: Any, path: str, body: dict[str, Any]) -> tuple[int, str]:
    """One POST made straight to an ASGI app, with no URL parser in front of it: an HTTP client
    refuses a 90,000-character path before it is sent, and the app has no such limit of its own."""
    payload = json.dumps(body).encode()
    scope = {"type": "http", "asgi": {"version": "3.0"}, "http_version": "1.1", "method": "POST", "scheme": "http",
             "path": path, "raw_path": path.encode(), "query_string": b"", "root_path": "",
             "headers": [(b"host", b"localhost"), (b"authorization", f"Bearer {NET_BEARER}".encode()),
                         (b"content-type", b"application/json"), (b"content-length", str(len(payload)).encode())],
             "client": ("127.0.0.1", 50000), "server": ("localhost", 80)}
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": payload, "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    await app(scope, receive, send)
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    return status, b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body").decode()


def _rest(tool: str, args: dict[str, Any]) -> Out:
    from proximo.doors import rest as http
    status, text = asyncio.run(_asgi_post(http.build_app(token=NET_BEARER), f"/tools/{tool}", args))
    answer = _parsed(text) if status == 200 else None
    return Out(text, answer, status != 200)


async def _a2a_call(tool: str, args: dict[str, Any]) -> Out:
    from a2a.client import A2ACardResolver, ClientConfig, ClientFactory
    from a2a.helpers.proto_helpers import get_data_parts, new_data_message
    from a2a.types.a2a_pb2 import SendMessageRequest, TaskState

    from proximo.doors import a2a as a2a
    app = a2a.build_app(f"{BASE}/", token=NET_BEARER)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE, headers=BEARER,
                                 timeout=30) as hx:
        card = await A2ACardResolver(hx, BASE).get_agent_card()
        client = ClientFactory(ClientConfig(httpx_client=hx, streaming=False, polling=False)).create(card)
        request = SendMessageRequest(message=new_data_message({"skill": tool, "params": args}))
        # What the door answers: the artifacts and the status. The task of the door has no history.
        seen: list[str] = []
        artifacts: list[Any] = []
        state = None
        async for resp in client.send_message(request):
            if resp.HasField("task"):
                artifacts += list(resp.task.artifacts)
                state = resp.task.status.state
                seen.append(str(resp.task.status))
            if resp.HasField("artifact_update"):
                artifacts.append(resp.artifact_update.artifact)
            if resp.HasField("status_update"):
                state = resp.status_update.status.state
                seen.append(str(resp.status_update.status))
        seen += [str(a) for a in artifacts]
    result = next((a for a in artifacts if a.name == "result"), None)
    parts = get_data_parts(result.parts) if result is not None else []
    answered = state == TaskState.TASK_STATE_COMPLETED and parts and isinstance(parts[0], dict)
    return Out("\n".join(seen), parts[0] if answered else None, not answered)


def _a2a(tool: str, args: dict[str, Any]) -> Out:
    pytest.importorskip("a2a", reason="the [a2a] extra is not installed")
    return asyncio.run(_a2a_call(tool, args))


_DRIVERS = {"shell": _shell, "mcp-stdio": _mcp_stdio, "mcp-http": _mcp_http, "rest": _rest, "a2a": _a2a}


def drive(which: str, tool: str, args: dict[str, Any]) -> Out:
    """The tool call `args` as a caller of door `which` makes it, answered as that door answers."""
    return _DRIVERS[which](tool, args)


# --- the four safety controls, at every door ---------------------------------------------------------

@pytest.mark.parametrize("which", DOORS)
def test_an_untrusted_read_arrives_fenced_with_its_source(env, which):
    out = drive(which, "proximo_read", {"remote": "pve", "path": QEMU_LIST})
    assert out.answer is not None, out.text
    fenced = out.answer["data"]
    assert fenced["proximo_untrusted"] is True and fenced["proximo_untrusted_end"] is True
    assert fenced["source"] == "pve:GET /nodes/{node}/qemu"
    assert isinstance(fenced["data"], str) and "guest-one" in fenced["data"]   # the rows ride inside it, as one string
    assert out.answer["untrusted"] is True


def test_the_control_with_the_fence_off_the_same_read_is_not_fenced(env, monkeypatch):
    """The fence is what the test above sees: with `PROXIMO_TAINT_FENCE` unset the rows arrive bare."""
    monkeypatch.delenv("PROXIMO_TAINT_FENCE")
    out = drive("mcp-stdio", "proximo_read", {"remote": "pve", "path": QEMU_LIST})
    assert out.answer is not None and out.answer["data"] == ANSWERS[QEMU_LIST]


@pytest.mark.parametrize("which", DOORS)
def test_a_credential_the_record_names_never_arrives_and_is_named(env, which):
    out = drive(which, "proximo_read", {"remote": "pve", "path": SUBSCRIPTION})
    assert out.answer is not None, out.text
    assert out.answer["data"] == {"status": "active"}                  # the `key` field is absent
    assert out.answer["withheld"] == ["key"]                           # and the answer says so
    assert PLANTED_KEY not in out.text


@pytest.mark.parametrize("which", DOORS)
def test_the_ledgers_location_is_not_handed_back(env, which):
    _a_ledger_exists()
    assert {"file", "source"} <= set(read_entries())                   # the control: the ledger's own read has both
    out = drive(which, "proximo_ledger_entries", {})
    assert out.answer is not None, out.text
    assert out.answer["entries"]                                       # it read the ledger, and
    assert "path" not in out.answer and "source" not in out.answer     # handed back neither key
    assert str(env / "audit.log") not in out.text                      # nor the location in any byte


@pytest.mark.parametrize("which", DOORS)
def test_a_secret_named_argument_arrives_as_a_fingerprint(env, which):
    args = {"userid": "seam5@pve", "password": PLANTED_CREDENTIAL}
    out = drive(which, "proximo_plan", {"remote": "pve", "method": "POST", "path": USERS, "args": args})
    assert out.answer is not None, out.text
    shown = out.answer["arguments"]
    assert shown["userid"] == "seam5@pve"
    assert shown["password"].startswith("[redacted sha256:")
    assert shown["password"].endswith(f"len:{len(PLANTED_CREDENTIAL)}]")
    assert PLANTED_CREDENTIAL not in out.text


# --- the two input checks ----------------------------------------------------------------------------

LONG_NAME = "z" * 90_000


@pytest.mark.parametrize("which", TOOL_DOORS)
def test_a_90000_character_tool_name_is_refused_by_its_length_and_never_quoted(env, which):
    out = drive(which, LONG_NAME, {})
    assert out.refused, out.text[:300]
    assert "90000 characters" in out.text                              # refused by its length
    assert "z" * 41 not in out.text                                    # and no stretch of the name is in the refusal


@pytest.mark.parametrize("which", DOORS)
@pytest.mark.parametrize("limit", [0, -1, 1001, 10**9])
def test_ledger_entries_refuses_a_limit_outside_one_to_a_thousand(env, which, limit):
    _a_ledger_exists()
    out = drive(which, "proximo_ledger_entries", {"limit": limit})
    assert out.refused, out.text[:300]
    assert "\"entries\"" not in out.text                               # no row was built, let alone sent


@pytest.mark.parametrize("which", DOORS)
@pytest.mark.parametrize("limit", [1, 1000])
def test_ledger_entries_takes_the_two_ends_of_its_bound(env, which, limit):
    _a_ledger_exists()
    out = drive(which, "proximo_ledger_entries", {"limit": limit})
    assert out.answer is not None and out.answer["entries"], out.text[:300]
