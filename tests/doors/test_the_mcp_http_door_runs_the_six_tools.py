"""The MCP door over the network: the six tools, the ONE perimeter, and who asked on the row.

The topology this exists for: Proximo in its own container holding the credentials, agents given
the endpoint and nothing else. The stdio door cannot be that (it runs where the agent runs, beside
the token); this door can. It mounts the checks that every network door mounts
(`proximo.doors.perimeter`). So there is no second copy of the host guard, the CSRF guard or the
bearer check to drift.

The official MCP client drives it in process (httpx ASGITransport, lifespan run by hand).
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import httpx
import pytest

from conftest import DOOR_WAIT_SECONDS, answers_http, give_door_tokens, wait_for_door

pytest.importorskip("mcp", reason="the [mcp-stdio] extra is not installed")
pytest.importorskip("starlette", reason="the [mcp-http] extra is not installed")

from mcp import ClientSession  # noqa: E402
from mcp.client.streamable_http import streamable_http_client  # noqa: E402

from conftest import on_wire  # noqa: E402
from proximo.core import principal  # noqa: E402
from proximo.core import tools as door  # noqa: E402
from proximo.doors.mcp import http as http_door  # noqa: E402
from proximo.operator import instructions

BASE = "http://localhost"
SIX = ["proximo_call", "proximo_find", "proximo_ledger_entries", "proximo_ledger_verify", "proximo_plan",
       "proximo_read"]
#: The arguments of a door call: the default estate has four remotes, so the call names one.
MUTATE = {"remote": "pve", "method": "DELETE", "path": "/nodes/x/qemu/1", "confirm": True}


def _mutate(estate):
    """The same call through the core, on the same remote."""
    return door.call(estate.remote("pve"), "DELETE", "/nodes/x/qemu/1", confirm=True)


@pytest.fixture
def env(monkeypatch, tmp_path):
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES"):   # the two pins stay
            monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    give_door_tokens(monkeypatch, tmp_path)          # a network door does not start without a token
    yield tmp_path
    principal.set_serving_door("mcp-stdio")


def _rows(tmp_path):
    log = tmp_path / "audit.log"
    return [json.loads(x) for x in log.read_text().splitlines() if x.strip()] if log.exists() else []


async def _session(app, headers=None):
    hx = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                           headers=headers, timeout=30)
    async with app.router.lifespan_context(app):
        async with streamable_http_client(f"{BASE}/mcp", http_client=hx) as streams:
            async with ClientSession(streams[0], streams[1]) as session:
                await session.initialize()
                tools = sorted(t.name for t in (await session.list_tools()).tools)
                prompts = sorted(p.name for p in (await session.list_prompts()).prompts)
                refused = on_wire(await session.call_tool("proximo_call", MUTATE))
                return tools, prompts, refused


# --- who asked ------------------------------------------------------------------------------

def test_a_core_row_carries_the_name_tag_the_operator_declared(env, monkeypatch, estate):
    """A row that the core writes carries PROXIMO_PRINCIPAL, so the ledger says who asked, with a door or
    without one."""
    monkeypatch.setenv("PROXIMO_PRINCIPAL", "agent-a")
    with pytest.raises(Exception, match="not armed"):
        _mutate(estate)
    row = _rows(env)[-1]
    assert row["action"] == "refuse"
    assert row["principal"] == {"id": "agent-a", "via": "spawn"}      # the engine alone: no door ran this call


def test_no_name_tag_means_no_principal_key(env, estate):
    """With no door and no PROXIMO_PRINCIPAL, the row has no `principal` key."""
    with pytest.raises(Exception, match="not armed"):
        _mutate(estate)
    assert "principal" not in _rows(env)[-1]


# --- the door -------------------------------------------------------------------------------

async def test_the_network_door_serves_the_six_core_tools_and_governs(env, monkeypatch):
    monkeypatch.setenv("PROXIMO_PRINCIPAL", "agent-a")
    principal.set_serving_door(http_door.DOOR)
    tools, prompts, refused = await _session(http_door.build_app(token="t0k"), {"Authorization": "Bearer t0k"})
    assert tools == SIX
    # Proximo has no runbook of its own, and this door read no folder of the operator: no prompt.
    assert prompts == []
    assert refused["isError"] is True and "not armed" in refused["content"][0]["text"]
    row = _rows(env)[-1]
    assert row["action"] == "refuse" and row["principal"]["door"] == "mcp-http"
    assert row["detail"]["needs"] == "arm" and (row["site"], row["remote"]) == ("lab", "pve")


async def test_the_operators_instructions_ride_the_network_initialize(env, monkeypatch):
    """The words of the operator are the `instructions` of the MCP-HTTP handshake."""
    rules = env / "rules.md"
    rules.write_text("Every call names a target.\n")
    monkeypatch.setenv("PROXIMO_INSTRUCTIONS", str(rules))
    app = http_door.build_app(token="t0k")
    hx = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                           headers={"Authorization": "Bearer t0k"}, timeout=30)
    async with app.router.lifespan_context(app):
        async with streamable_http_client(f"{BASE}/mcp", http_client=hx) as streams:
            async with ClientSession(streams[0], streams[1]) as session:
                init = await session.initialize()
    assert init.instructions == instructions.served("Every call names a target.\n")


async def test_the_bearer_is_the_shared_perimeter(env):
    app = http_door.build_app(token="t0k")
    async with app.router.lifespan_context(app):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as hx:
            body = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
            hdr = {"Accept": "application/json, text/event-stream"}
            wrong = await hx.post("/mcp", json=body, headers={**hdr, "Authorization": "Bearer nope"})
            none = await hx.post("/mcp", json=body, headers=hdr)
            health = await hx.get("/healthz")
    assert (wrong.status_code, none.status_code, health.status_code) == (401, 401, 200)
    assert [m.cls.__name__ for m in app.user_middleware] == [
        "TrustedHostMiddleware", "CrossOriginGuardMiddleware", "BearerAuthMiddleware"]


@pytest.mark.parametrize("host", ["0.0.0.0", "127.0.0.1", "::1", "localhost", ""])  # noqa: S104 -- the refusal
@pytest.mark.parametrize("held", [None, "", "   \n"])
def test_a_door_with_no_token_never_starts_on_any_host(env, monkeypatch, capsys, host, held):
    """No token variable, or a token file that is empty or only spaces: the door does not start, on
    a loopback host also. Nothing is served and no `door_start` row is written."""
    import uvicorn
    ran = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: ran.append(1))
    monkeypatch.setenv("PROXIMO_MCP_HTTP_HOST", host)
    if held is None:
        monkeypatch.delenv("PROXIMO_MCP_HTTP_TOKEN_FILE")
    else:
        (env / "blank.token").write_text(held)
        (env / "blank.token").chmod(0o600)
        monkeypatch.setenv("PROXIMO_MCP_HTTP_TOKEN_FILE", str(env / "blank.token"))
    assert http_door.main([]) == 3
    said = capsys.readouterr().err
    assert ran == [] and ("does not start without a token, on any host" in said or "is empty" in said), said
    assert "PROXIMO_MCP_HTTP_TOKEN_FILE" in said
    assert not [r for r in _rows(env) if r["action"] == "door_start"]


def test_a_door_with_a_token_starts_on_loopback(env, monkeypatch):
    """The control of the test before: the same start with the token file of the fixture."""
    import uvicorn
    ran = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: ran.append(1))
    assert http_door.main([]) == 0
    assert ran == [1] and [r["action"] for r in _rows(env) if r["action"].startswith("door_")] == [
        "door_start", "door_end"]


def test_session_rows_land_even_when_serving_crashes(env, monkeypatch):
    import uvicorn

    def boom(*a, **k):
        raise RuntimeError("bind failed")

    monkeypatch.setattr(uvicorn, "run", boom)
    with pytest.raises(RuntimeError, match="bind failed"):
        http_door.main([])
    kinds = [(r["action"], r["detail"].get("door")) for r in _rows(env) if r["action"].startswith("door_")]
    assert kinds == [("door_start", "mcp-http"), ("door_end", "mcp-http")]


def test_an_unknown_argument_refuses(env, capsys):
    assert http_door.main(["--port", "1"]) == 3


# --- a stop is an exit, on every network door -----------------------------------------------

DOORS = [("proximo-mcp-http", "MCP_HTTP", ["door_start", "door_end"]),
         ("proximo-rest", "REST", ["door_start", "door_end"]),
         ("proximo-a2a", "A2A", ["door_start", "door_end"])]


@pytest.mark.parametrize(("script", "prefix", "want"), DOORS, ids=[f[0] for f in DOORS])
def test_a_systemd_stop_still_records_door_end(env, estate, script, prefix, want):
    """SIGTERM is how systemd stops a service. uvicorn catches it, shuts down, then
    raises it again under the handler that was there before. Under the default handler that ends the
    process before the `finally` that writes `door_end`. A test with an exception does not show this.
    So the test uses a real process, a real signal and the console script that a systemd unit runs. HOME and the env
    file are pinned to the test's own directory, so the door cannot load the proximo.env of this machine."""
    import shutil
    import signal
    import socket

    exe = shutil.which(script, path=os.path.dirname(sys.executable))
    if exe is None:
        pytest.skip(f"{script} is not installed beside this interpreter")
    if prefix == "A2A":
        pytest.importorskip("a2a", reason="the [a2a] extra is not installed")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    tok = env / "pve.tok"
    tok.write_text("t@pam!t=00000000-0000-0000-0000-000000000000")
    tok.chmod(0o600)
    # the sites file of the child: one remote; `PROXIMO_SITES` goes to it with the rest of the environment
    estate.one("pve", base_url="https://127.0.0.1:8006/api2/json", token_path=str(tok), default_node="n")
    child = {**os.environ, "HOME": str(env), "PROXIMO_ENV_FILE": str(env / "absent.env"),
             f"PROXIMO_{prefix}_PORT": str(port), "PROXIMO_PRINCIPAL": "stop-test"}
    log = env / "door.err"                            # a file, so that a full pipe cannot stop the door
    with log.open("wb") as err_to:
        proc = subprocess.Popen([exe], env=child, stdout=subprocess.DEVNULL, stderr=err_to)  # noqa: S603
    try:
        wait_for_door(proc, answers_http(port), log.read_text)
        proc.send_signal(signal.SIGTERM)
        assert proc.wait(timeout=DOOR_WAIT_SECONDS) == 0, "a requested stop is a clean stop"
    finally:
        if proc.poll() is None:
            proc.kill()
    kinds = [r["action"] for r in _rows(env) if r["action"].startswith("door_")]
    assert kinds == want


def test_serve_leaves_the_signal_handler_as_it_found_it(monkeypatch):
    """In process, a door's main runs inside pytest: a SIGTERM->exit(0) handler left behind
    would turn a cancelled run into a clean exit, which reads as a pass."""
    import signal

    import uvicorn

    from proximo.doors.start import serve
    before = signal.getsignal(signal.SIGTERM)
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: None)
    serve(object(), "127.0.0.1", 1)
    assert signal.getsignal(signal.SIGTERM) is before
