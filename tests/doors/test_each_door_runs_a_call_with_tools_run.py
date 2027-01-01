"""Each door runs a call with `tools.run` (`docs/NAMES.md`).

A door is built from the definitions of the tools (`proximo.core.tools.TOOLS`). It has no checker of
its own for an argument and no second path to the engine. The REST and A2A doors do not import the MCP
library.
"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import threading
import time

import httpx
import pytest

from conftest import DOOR_BEARER, DOOR_TOKEN, DOOR_WAIT_SECONDS
from proximo.core import tools
from proximo.operator import sites

BASE = "http://localhost"


@pytest.fixture
def env(monkeypatch, tmp_path, estate):
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES"):
            monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    return tmp_path


def _spy(monkeypatch) -> list:
    calls: list = []

    def run(name, arguments, *, estate):
        calls.append((name, arguments, estate, threading.current_thread() is threading.main_thread()))
        return {"ran": name}
    monkeypatch.setattr(tools, "run", run)
    return calls


# --- REST -------------------------------------------------------------------------------------------

def _rest():
    from proximo.doors import rest
    return rest.build_app(token=DOOR_TOKEN)


async def _post(app, path: str, body) -> httpx.Response:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE, headers=DOOR_BEARER) as hx:
        return await hx.post(path, json=body)


def test_rest_hands_the_call_to_tools_run_as_it_was_sent(env, monkeypatch):
    """The name is the path, the arguments are the body, and the estate is the one that the door read
    when it was built. The door changes no argument and checks none."""
    calls = _spy(monkeypatch)
    app = _rest()
    body = {"query": "list nodes", "limit": "5", "not-an-argument": [1, None]}
    r = asyncio.run(_post(app, "/tools/proximo_find", body))
    assert r.status_code == 200 and r.json() == {"ran": "proximo_find"}
    assert [(name, arguments, estate) for name, arguments, estate, _ in calls] == [
        ("proximo_find", body, sites.at_start())]


def test_rest_runs_the_call_off_the_event_loop(env, monkeypatch):
    calls = _spy(monkeypatch)
    asyncio.run(_post(_rest(), "/tools/proximo_find", {"query": "list nodes"}))
    assert [on_main for *_, on_main in calls] == [False]


@pytest.mark.timing
def test_rest_answers_another_request_while_a_call_waits(env, monkeypatch):
    """A call can wait on Proxmox for 600 seconds. The door answers `/healthz` during that time."""
    started, release = threading.Event(), threading.Event()

    def run(name, arguments, *, estate):
        started.set()
        release.wait(20)
        return {"ran": name}
    monkeypatch.setattr(tools, "run", run)
    app = _rest()

    async def go() -> tuple[float, int, int]:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                     headers=DOOR_BEARER, timeout=30) as hx:
            waiting = asyncio.create_task(hx.post("/tools/proximo_find", json={"query": "list nodes"}))
            await asyncio.sleep(0)
            began = time.monotonic()
            while not started.is_set() and time.monotonic() - began < 5:
                await asyncio.sleep(0.01)
            health = await hx.get("/healthz")
            took = time.monotonic() - began
            still_waiting = not waiting.done()
            release.set()
            return took, health.status_code, (await waiting).status_code if still_waiting else -1
    took, health, call = asyncio.run(go())
    assert health == 200 and call == 200 and took < 5, (took, health, call)


def test_rest_reads_the_estate_one_time_when_it_is_built(env, estate):
    """The document and the arguments are for the estate of the start. A sites file that changes
    after that refuses each call on a remote: start the door again."""
    app = _rest()
    read = {"remote": "pve", "path": "/version"}
    before = asyncio.run(_post(app, "/tools/proximo_plan", {**read, "method": "GET"}))
    assert before.status_code == 200, before.text
    pve = dict(estate.tables["lab"]["pve"])
    estate.write({"lab": {"pve": pve}, "edge": {"pve": pve}})
    after = asyncio.run(_post(app, "/tools/proximo_plan", {**read, "method": "GET"}))
    assert after.status_code == 502 and "the sites file changed after this door started" in after.json()["error"]


_NO_MCP = """
import sys
sys.modules["mcp"] = None                        # `import mcp` is an ImportError in this process
{build}
from starlette.testclient import TestClient
client = TestClient(app, base_url="http://localhost", headers={{"Authorization": "Bearer t0k"}})
{call}
print(sorted(name for name in sys.modules if name.startswith("mcp.")))
"""


def _with_no_mcp(build: str, call: str) -> list[str]:
    out = subprocess.run([sys.executable, "-c", _NO_MCP.format(build=build, call=call)],  # noqa: S603
                         env=dict(os.environ), capture_output=True, text=True, check=True)
    return out.stdout.strip().splitlines()


def test_rest_serves_with_no_mcp_library(env):
    said = _with_no_mcp(
        "from proximo.doors import rest; app = rest.build_app(token='t0k')",
        "found = client.post('/tools/proximo_find', json={'query': 'list nodes'})\n"
        "print(found.status_code, sorted(found.json()))\n"
        "print(sorted(client.get('/openapi.json').json()['paths']))")
    assert said == ["200 ['matches', 'note', 'products', 'total', 'truncated']",
                    str(sorted(f"/tools/{tool.name}" for tool in tools.TOOLS)), "[]"]


SECRET_TEXT = "ssh root@pve1 'echo PLANTED-password-7f3a9c2d'"


def _fault(monkeypatch) -> None:
    """A tool that fails with an error that is not Proximo's: its text is the command that ran."""
    def run(name, arguments, *, estate):
        raise subprocess.TimeoutExpired(SECRET_TEXT, 30)
    monkeypatch.setattr(tools, "run", run)


def test_rest_gives_the_type_of_a_fault_and_not_its_text(env, monkeypatch, caplog):
    _fault(monkeypatch)
    with caplog.at_level("INFO"):
        r = asyncio.run(_post(_rest(), "/tools/proximo_read", {"path": "/version"}))
    assert r.status_code == 502 and r.json() == {"error": "tool 'proximo_read' failed: TimeoutExpired"}
    assert "PLANTED" not in r.text and "PLANTED" not in caplog.text
    assert "tool proximo_read failed: TimeoutExpired at " in caplog.text       # the door's own line: type and place


def test_a_door_says_the_first_sentence_of_proximo_in_the_causes_of_an_error(env, monkeypatch):
    """A tool can raise an error from another error. The door says the first `ProximoError` that it finds
    from the error to its root cause. With none, it says the type of the root cause."""
    from proximo.doors import dispatch
    from proximo.errors import ProximoError
    inner = ProximoError("inner: arm again to continue")

    def raised(error, cause):
        def run(name, arguments, *, estate):
            raise error from cause
        monkeypatch.setattr(tools, "run", run)
        with pytest.raises(dispatch.DispatchError) as e:
            asyncio.run(dispatch.call("proximo_read", {}, estate=sites.at_start()))
        assert e.value.status == 502
        return e.value.message
    assert raised(ProximoError("outer: stopped"), inner) == "tool 'proximo_read' failed: outer: stopped"
    assert raised(RuntimeError(SECRET_TEXT), inner) == "tool 'proximo_read' failed: inner: arm again to continue"
    assert raised(RuntimeError(SECRET_TEXT), KeyError(SECRET_TEXT)) == "tool 'proximo_read' failed: KeyError"


# --- A2A --------------------------------------------------------------------------------------------

def _a2a():
    pytest.importorskip("a2a", reason="the [a2a] extra is not installed")
    from proximo.doors import a2a
    return a2a.build_app(f"{BASE}/", token=DOOR_TOKEN)


async def _send(app, call) -> dict:
    body = {"jsonrpc": "2.0", "id": "call", "method": "SendMessage",
            "params": {"message": {"messageId": "m-1", "role": "ROLE_USER", "parts": [{"data": call}]}}}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE, timeout=30,
                                 headers={**DOOR_BEARER, "A2A-Version": "1.0"}) as hx:
        return (await hx.post("/", json=body)).json()["result"]["task"]


def test_a2a_hands_the_call_to_tools_run_as_it_was_sent(env, monkeypatch):
    """The arguments of the message go to the tools as the caller sent them: a list stays a list, and
    the tools refuse it. Absent or null arguments are an empty object."""
    calls = _spy(monkeypatch)
    app = _a2a()
    sent = [{"tool": "proximo_find", "params": {"query": "list nodes", "limit": "5", "not-an-argument": [None]}},
            {"tool": "proximo_find", "params": ["list nodes"]},
            {"tool": "proximo_ledger_verify"},
            {"tool": "proximo_ledger_verify", "params": None}]
    states = [asyncio.run(_send(app, call))["status"]["state"] for call in sent]
    assert states == ["TASK_STATE_COMPLETED"] * 4
    assert [(name, arguments) for name, arguments, _, _ in calls] == [
        ("proximo_find", sent[0]["params"]), ("proximo_find", ["list nodes"]),
        ("proximo_ledger_verify", {}), ("proximo_ledger_verify", {})]
    assert all(estate == sites.at_start() and not on_main for _, _, estate, on_main in calls)


def test_a2a_gives_the_type_of_a_fault_and_not_its_text(env, monkeypatch, caplog):
    _fault(monkeypatch)
    with caplog.at_level("INFO"):
        task = asyncio.run(_send(_a2a(), {"tool": "proximo_read", "params": {"path": "/version"}}))
    assert task["status"]["state"] == "TASK_STATE_FAILED"
    assert [part["text"] for part in task["status"]["message"]["parts"]] == [
        "tool 'proximo_read' failed: TimeoutExpired"]
    assert "PLANTED" not in str(task) and "PLANTED" not in caplog.text


def test_a2a_serves_with_no_mcp_library(env):
    pytest.importorskip("a2a", reason="the [a2a] extra is not installed")
    said = _with_no_mcp(
        "from proximo.doors import a2a; app = a2a.build_app('http://localhost/', token='t0k')",
        "body = {'jsonrpc': '2.0', 'id': 1, 'method': 'SendMessage', 'params': {'message': {'messageId': 'm', "
        "'role': 'ROLE_USER', 'parts': [{'data': {'tool': 'proximo_find', 'params': {'query': 'list nodes'}}}]}}}\n"
        "task = client.post('/', json=body, headers={'A2A-Version': '1.0'}).json()['result']['task']\n"
        "print(task['status']['state'])\n"
        "print(sorted(skill['id'] for skill in client.get('/.well-known/agent-card.json').json()['skills']))")
    assert said == ["TASK_STATE_COMPLETED", str(sorted(tool.name for tool in tools.TOOLS)), "[]"]


# --- MCP --------------------------------------------------------------------------------------------

async def _mcp(tool, arguments, headers: dict[str, str] | None = None) -> dict:
    """One `tools/call` to the MCP door over HTTP, after the handshake: the result as the wire carries it,
    or the whole frame when the frame is a JSON-RPC error. `arguments` of None sends no arguments, and
    `tool` can be the whole `params` object (a dict) to send a frame that has the wrong form."""
    from proximo.doors.mcp import http as mcphttp
    app = mcphttp.build_app(token=DOOR_TOKEN)
    head = {**DOOR_BEARER, "Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    async with app.router.lifespan_context(app), httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url=BASE, headers=head, timeout=30) as hx:
        hello = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}
        r = await hx.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": hello})
        assert r.status_code == 200, r.text[:300]
        more = {"mcp-protocol-version": "2025-06-18", **(headers or {})}
        if r.headers.get("mcp-session-id"):
            more["mcp-session-id"] = r.headers["mcp-session-id"]
        await hx.post("/mcp", headers=more, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
        if isinstance(tool, dict):
            params = tool
        else:
            params = {"name": tool} if arguments is None else {"name": tool, "arguments": arguments}
        r = await hx.post("/mcp", headers=more, json={"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                                      "params": params})
    frames = [json.loads(line[5:]) for line in r.text.splitlines() if line.startswith("data:")] or [r.json()]
    frame = next(frame for frame in frames if frame.get("id") == 2)
    return frame.get("result", frame)


def _text(result: dict) -> str:
    (block,) = result["content"]
    return block["text"]


def _rows(env) -> list[dict]:
    log = env / "audit.log"
    return [json.loads(line) for line in log.read_text().splitlines() if line.strip()] if log.exists() else []


def test_mcp_hands_the_call_to_tools_run_as_it_was_sent(env, monkeypatch):
    """The name and the arguments are those of the frame, and the estate is the one that the door read
    when it was built. The door changes no argument and checks none, and the SDK checks none."""
    calls = _spy(monkeypatch)
    body = {"query": "list nodes", "limit": "5", "not-an-argument": [1, None]}
    result = asyncio.run(_mcp("proximo_find", body))
    assert result["isError"] is False and result["structuredContent"] == {"ran": "proximo_find"}
    assert _text(result) == '{"ran":"proximo_find"}'
    assert calls == [("proximo_find", body, sites.at_start(), False)]        # False: not on the event loop


def test_mcp_gives_tools_run_no_arguments_when_the_frame_has_none(env, monkeypatch):
    calls = _spy(monkeypatch)
    asyncio.run(_mcp("proximo_ledger_verify", None))
    assert [(name, arguments) for name, arguments, *_ in calls] == [("proximo_ledger_verify", {})]


def test_mcp_refuses_a_confirm_that_is_not_true_or_false_and_writes_the_row(env, monkeypatch):
    """`confirm: "yes"` is a string, not a confirmation. The core refuses it, in
    the sentence of each other door, and the ledger holds the `call_rejected` row."""
    sent = []
    monkeypatch.setattr("proximo.core.engine._client", lambda product, c=None: sent.append(product))
    call = {"remote": "pve", "method": "PUT", "path": "/nodes/pve1/qemu/100/config",
            "args": {"description": "x"}, "confirm": "yes"}
    result = asyncio.run(_mcp("proximo_call", call))
    assert result["isError"] is True and "structuredContent" not in result
    assert _text(result) == "proximo_call: confirm must be true or false, not a string"
    assert sent == []
    (row,) = _rows(env)
    assert (row["action"], row["outcome"], row["part"]) == ("call_rejected", "rejected", "door/mcp-http")
    assert row["detail"] == {"reason": "proximo_call: confirm must be true or false, not a string",
                             "tool": "proximo_call"}


def test_the_stdio_door_writes_the_row_of_a_rejected_call(env, tmp_path):
    """The MCP door on standard input and output, as a real process: it hands its row writer and its
    name to the server."""
    import test_a_doors_log_holds_no_call_text as real
    call = {"remote": "pve", "method": "PUT", "path": "/nodes/pve1/qemu/100/config", "confirm": "yes"}
    (result,), _ = real._stdio({**os.environ, "HOME": str(tmp_path)}, [("proximo_call", call)], tmp_path)
    assert result["isError"] is True
    assert _text(result) == "proximo_call: confirm must be true or false, not a string"
    (row,) = [row for row in _rows(env) if row["action"] == "call_rejected"]
    assert (row["outcome"], row["part"]) == ("rejected", "door/mcp-stdio")
    assert row["detail"] == {"reason": "proximo_call: confirm must be true or false, not a string",
                             "tool": "proximo_call"}


def test_mcp_writes_a_name_that_is_not_a_tool_as_its_length_and_fingerprint(env):
    name = "pve_list_guests PLANTED"
    result = asyncio.run(_mcp(name, {}))
    assert result["isError"] is True and _text(result).startswith("unknown tool ")
    (row,) = _rows(env)
    assert row["action"] == "call_rejected" and "PLANTED" not in json.dumps(row)
    assert row["detail"]["reason"] == "unknown tool"
    assert row["detail"]["tool"].startswith(f"<unknown tool: {len(name)} chars sha256:")


def test_mcp_writes_no_call_rejected_row_for_a_call_that_a_tool_refused(env):
    """`call_rejected` is the row of a call that no tool ran. A tool that ran and refused writes its own."""
    result = asyncio.run(_mcp("proximo_read", {"remote": "pve", "path": "/no/such/path"}))
    assert result["isError"] is True and _text(result).startswith("tool 'proximo_read' failed: pve publishes no GET")
    (row,) = _rows(env)
    assert (row["action"], row["outcome"], row["path"], row["detail"]["needs"]) == \
        ("refuse", "refused", "/no/such/path", "path")


@pytest.mark.parametrize("params", [{"name": "proximo_find", "arguments": "x"}, {"name": 5, "arguments": {}},
                                    {"arguments": {}}, {"name": "proximo_find", "arguments": [1]}])
def test_the_sdk_refuses_a_frame_that_has_the_wrong_form_before_the_door(env, monkeypatch, params):
    """The MCP protocol gives a call its form: the name is a string and the arguments are an object. The
    SDK checks that form and answers its own JSON-RPC error. The door does not run, so no tool runs and
    the ledger gets no row. Each check of an argument is the core's."""
    calls = _spy(monkeypatch)
    frame = asyncio.run(_mcp(params, None))
    assert frame["error"] == {"code": -32602, "message": "Invalid request parameters", "data": ""}
    assert calls == [] and _rows(env) == []


def test_mcp_takes_a_header_that_names_an_argument_and_runs_the_call_from_the_frame(env, monkeypatch):
    """The SDK compares a `Mcp-Param-*` header with the schema that its hook gives. The hook of this door
    gives none: the arguments of a call are those of the frame, and the core checks them."""
    calls = _spy(monkeypatch)
    result = asyncio.run(_mcp("proximo_find", {"query": "list nodes"},
                              {"Mcp-Param-Query": "another", "Mcp-Name": "proximo_find"}))
    assert result["isError"] is False
    assert [(name, arguments) for name, arguments, *_ in calls] == [("proximo_find", {"query": "list nodes"})]


def test_mcp_gives_the_type_of_a_fault_and_not_its_text(env, monkeypatch, caplog):
    _fault(monkeypatch)
    with caplog.at_level("INFO"):
        result = asyncio.run(_mcp("proximo_read", {"path": "/version"}))
    assert result["isError"] is True and _text(result) == "tool 'proximo_read' failed: TimeoutExpired"
    assert "PLANTED" not in json.dumps(result) and "PLANTED" not in caplog.text
    assert "tool proximo_read failed: TimeoutExpired at " in caplog.text       # the door's own line: type and place


def test_mcp_refuses_an_answer_that_holds_a_lone_surrogate_and_says_that_the_call_ran(env, monkeypatch):
    """No MCP frame can hold a lone surrogate. For a confirmed call that ran, the first line says that it
    ran, as facts that a program reads."""
    from proximo.core import unwritable
    answer = {"data": {"name": "a\ud800b"}}
    monkeypatch.setattr(tools, "run", lambda name, arguments, *, estate: answer)
    result = asyncio.run(_mcp("proximo_read", {"path": "/version"}))
    assert result["isError"] is True and "structuredContent" not in result
    assert _text(result) == f"tool 'proximo_read' failed: {unwritable.LONE_SURROGATE}"
    answer["intent"] = "0123456789ab"                               # a confirmed call that ran has an intent
    result = asyncio.run(_mcp("proximo_call", {"method": "PUT", "path": "/x", "confirm": True}))
    first, sentence = _text(result).split("\n")
    facts = {"ran": True, "intent": "0123456789ab", "undo": None, "recorded": True}
    assert first == f"{unwritable.CODE} {json.dumps(facts, sort_keys=True, separators=(',', ':'))}"
    assert sentence.startswith("tool 'proximo_call' failed: the call ran and its outcome is in the ledger")
    assert sentence.endswith(unwritable.LONE_SURROGATE) and "\ud800" not in _text(result)


def test_the_gate_of_the_door_is_around_each_call_and_can_refuse_it(env, monkeypatch):
    """`admit` is the gate of the stdio door: a door that is ending takes no new call."""
    import contextlib

    from conftest import mcp_result
    from proximo.errors import ProximoError
    calls = _spy(monkeypatch)
    seen: list[str] = []

    @contextlib.contextmanager
    def admit():
        seen.append(f"in, {len(calls)} ran")
        yield
        seen.append(f"out, {len(calls)} ran")
    result = asyncio.run(mcp_result("proximo_find", {"query": "list nodes"}, admit=admit))
    assert result["isError"] is False and seen == ["in, 0 ran", "out, 1 ran"]

    @contextlib.contextmanager
    def ending():
        raise ProximoError("the door is ending \x1b[31m: this call was not run")
        yield
    result = asyncio.run(mcp_result("proximo_find", {"query": "list nodes"}, admit=ending))
    assert result["isError"] is True and len(calls) == 1
    assert _text(result) == "the door is ending \\x1b[31m: this call was not run"


def test_the_refusal_of_a_prompt_is_a_json_rpc_error_in_plain_text(env):
    """The sentence of a refused prompt goes to the client as "invalid params", with each hidden
    character as its escape."""
    from conftest import McpRefused, mcp_prompt
    from proximo.doors.mcp import sdk
    from proximo.errors import ProximoError

    def refuse(name, arguments):
        raise ProximoError(f"no prompt \x1b[31m for {name}")

    async def call(name, arguments):
        return sdk.refusal("not used")
    made = sdk.server("t", "0", None, tools=[], call=call, prompts=[], prompt=refuse)
    with pytest.raises(McpRefused) as e:
        asyncio.run(mcp_prompt("safe_backup", {}, server=made))
    assert str(e.value) == "no prompt \\x1b[31m for safe_backup" and e.value.code == -32602


def test_the_sdk_module_is_the_one_that_loads_the_mcp_library(env):
    """The server module and the two doors load no MCP library when they are imported."""
    code = ("import sys\nimport proximo.doors.mcp.server, proximo.doors.mcp.stdio, proximo.doors.mcp.http\n"
            "print(sorted(m for m in sys.modules if m == 'mcp' or m.startswith('mcp.')))")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, check=True).stdout  # noqa: S603
    assert out.strip() == "[]"


# --- the shell --------------------------------------------------------------------------------------

AT = ["--remote", "pve"]
PATH = "/nodes/pve1/qemu/100/config"


def _line(argv: list[str], capsys) -> tuple[int, str, str]:
    from proximo.doors import shell
    capsys.readouterr()
    code = shell.main(argv)
    out, err = capsys.readouterr()
    return code, out, err


@pytest.mark.parametrize(("argv", "tool", "arguments"), [
    (["GET", "/version", *AT], "proximo_read", {"remote": "pve", "path": "/version", "args": {}}),
    (["GET", "/nodes", "type=vm", "--fields", "a,b", "--since", "24h", "--wait", "5", *AT], "proximo_read",
     {"remote": "pve", "path": "/nodes", "args": {"type": "vm"}, "fields": "a,b", "since": "24h", "wait": 5}),
    (["GET", "list nodes", *AT], "proximo_read", {"remote": "pve", "path": "list nodes", "args": {}}),
    (["GET", "/nodes/pve1", "--diagnose", *AT], "proximo_read",
     {"remote": "pve", "path": "/nodes/pve1", "diagnose": True}),
    (["PUT", PATH, "memory=8192", *AT], "proximo_plan",
     {"remote": "pve", "method": "PUT", "path": PATH, "args": {"memory": "8192"}}),
    (["put", PATH, "memory=8192", "--plan", "--confirm", "--fields", "all", *AT], "proximo_plan",
     {"remote": "pve", "method": "PUT", "path": PATH, "args": {"memory": "8192"}, "fields": "all"}),
    (["PUT", PATH, "memory=8192", "--confirm", "--wait", "0", *AT], "proximo_call",
     {"remote": "pve", "method": "PUT", "path": PATH, "args": {"memory": "8192"}, "confirm": True, "wait": 0}),
    (["undo", "abc123", *AT], "proximo_call",
     {"remote": "pve", "method": "undo", "path": "abc123", "confirm": False}),
    (["undo", "abc123", "--confirm", *AT], "proximo_call",
     {"remote": "pve", "method": "undo", "path": "abc123", "confirm": True}),
    (["find", "stop", "vm", "--limit", "2", "--product", "pve"], "proximo_find",
     {"query": "stop vm", "limit": 2, "product": "pve"}),
    (["ledger", "entries", "--limit", "3", "--changes-only"], "proximo_ledger_entries",
     {"limit": 3, "changes_only": True}),
    (["ledger", "verify", "--archive", "a.log"], "proximo_ledger_verify", {"archive": "a.log"}),
])
def test_the_shell_runs_each_line_with_tools_run(env, monkeypatch, capsys, argv, tool, arguments):
    """A line of the shell is one call of a tool. Each word of a line is text: the shell makes the type
    that the tool takes (a whole number, true or false), and the tool checks it."""
    from proximo.estate import reach
    monkeypatch.setattr(reach, "greet", lambda *a, **k: True)
    calls = _spy(monkeypatch)
    _line(argv, capsys)
    assert [(name, given) for name, given, _, _ in calls] == [(tool, arguments)]
    (estate,) = [estate for _, _, estate, _ in calls]
    assert estate == ({} if tool.startswith("proximo_ledger") else sites.at_start())


def test_the_shell_does_not_send_a_name_that_has_one_possible_value(env, monkeypatch, capsys, estate):
    """A tool takes `site` and `remote` only where the sites file gives a choice. The shell takes
    the flag that names the one possible value, checks it, and does not send it."""
    estate.one("pve")
    calls = _spy(monkeypatch)
    for flags in ([], ["--remote", "pve"], ["--site", "lab", "--remote", "pve"]):
        assert _line(["GET", "/version", *flags], capsys)[0] == 0
    assert [given for _, given, _, _ in calls] == [{"path": "/version", "args": {}}] * 3
    code, _, err = _line(["GET", "/version", "--remote", "other"], capsys)
    assert (code, len(calls)) == (3, 3) and err.startswith("unconfigured: unknown remote 'other'")


def test_the_shell_says_wrong_arguments_as_the_callers_own_mistake(env, capsys):
    """A refusal of the arguments (`tools.ToolRefusal`) is exit 3, with the sentence of the tool."""
    code, out, err = _line(["find", "list", "nodes", "--product", "esxi"], capsys)
    assert (code, out, err) == (3, "", "usage: proximo_find: product must be one of: pve, pbs, pmg, pdm\n")


@pytest.mark.parametrize("argv", [["find"], ["find", "--limit", "2"], ["find", "nodes", "--limit"],
                                  ["find", "nodes", "--limit", "two"], ["find", "nodes", "--limit", "٢"],
                                  ["find", "nodes", "--all"]])
def test_find_gives_its_usage_for_a_line_that_it_cannot_read(env, monkeypatch, capsys, argv):
    calls = _spy(monkeypatch)
    code, out, err = _line(argv, capsys)
    assert (code, out, calls) == (3, "", [])
    assert err == "usage: proximo-shell find <words> [--product pve|pbs|pmg|pdm] [--limit N]\n"


def test_the_shell_finds_and_takes_words_for_a_path(env, capsys):
    """`find` is the tool `proximo_find`. Words in the place of a path are found, as on each other door:
    more than one match is the list to pick from, and a mutation with more than one match does not run."""
    import json
    code, out, err = _line(["find", "list", "nodes"], capsys)
    assert (code, err) == (0, "") and json.loads(out) == tools.run(
        "proximo_find", {"query": "list nodes"}, estate=sites.at_start())
    code, out, err = _line(["GET", "storage content", *AT], capsys)
    found = json.loads(out)
    assert (code, err) == (0, "") and len(found["matches"]) > 1 and "data" not in found
    code, out, err = _line(["POST", "storage content", *AT], capsys)
    assert code == 3 and len(json.loads(out)["matches"]) > 1
    assert err == "proximo-shell: not run: the words match more than one path; give one /path\n"
    code, out, err = _line(["POST", "storage content", "--plan", *AT], capsys)
    assert (code, err) == (0, "") and len(json.loads(out)["matches"]) > 1
    code, out, err = _line(["POST", "storage content", "a=1", "a=2", *AT], capsys)
    assert (code, out) == (3, "") and err.startswith("usage: a parameter is given more than once: give the /path")


def test_the_shell_gives_the_type_of_a_fault_as_a_traceback_and_not_a_refusal(env, monkeypatch, capsys):
    """A fault in Proximo is not a refusal: the shell does not catch it (its header says why)."""
    _fault(monkeypatch)
    from proximo.doors import shell
    with pytest.raises(subprocess.TimeoutExpired):
        shell.main(["GET", "/version", *AT])


def test_the_shell_serves_with_no_mcp_library(env):
    out = subprocess.run(  # noqa: S603
        [sys.executable, "-c",
         "import sys; sys.modules['mcp'] = None\n"
         "from proximo.doors import shell\n"
         "code = shell.main(['find', 'list', 'nodes'])\n"
         "print(code, sorted(m for m in sys.modules if m == 'mcp' or m.startswith('mcp.')))"],
        capture_output=True, text=True, timeout=DOOR_WAIT_SECONDS, env={**os.environ}, check=False)
    assert out.stdout.splitlines()[-1] == "0 ['mcp']", out.stderr[-2000:]


def test_the_shell_says_a_refusal_of_the_arguments_as_exit_3_on_a_call_too(env, monkeypatch, capsys):
    """The shell makes each argument of a call from its own flags, so a tool does not refuse them.
    If one does, it is not a verdict of the spine (2): it is exit 3, as for `find`."""
    def run(name, arguments, *, estate):
        raise tools.ToolRefusal("invalid", "proximo_read: wait must be a whole number, not a string")
    monkeypatch.setattr(tools, "run", run)
    assert _line(["GET", "/version", *AT], capsys) == (
        3, "", "usage: proximo_read: wait must be a whole number, not a string\n")


@pytest.mark.parametrize(("error", "code", "said"), [
    (RuntimeError("the token file /etc/x is not there"), 3, "unconfigured: the token file /etc/x is not there\n"),
    (RecursionError("deep"), 6, "proximo-shell: failed inside Proximo (RecursionError); whether a change reached "
                                "the vendor is in the ledger: read proximo_ledger_entries before sending it again\n"),
])
def test_the_shell_says_a_remote_that_cannot_be_used_in_its_own_words(env, monkeypatch, capsys,
                                                                             error, code, said):
    """A tool says a remote that cannot be used in the words of a door. The shell reads the cause
    and keeps its own words and its own exit code: 3 for the configuration, 6 for a fault inside Proximo."""
    from proximo.core import engine

    def execute(row, args=None, **more):
        raise error
    monkeypatch.setattr(engine, "execute", execute)
    assert _line(["GET", "/version", *AT], capsys) == (code, "", said)
