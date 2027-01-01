"""A door's own process log says THAT a tool call failed and WHICH tool, and nothing of what the call said.

The caller's answer holds the vendor's reason, the vendor's text, the names it refused; the door's log (stderr: the
client's log of a stdio server, the service journal of a network door) holds none of it. An unexpected exception is
named by its type and the place it was raised, never by its message. Each test puts in the call a word that nothing
else carries, and looks for that word in the log. The word is in one of these:

- a vendor's reason
- an answer's text
- an argument's value or name
- a path
"""
from __future__ import annotations

import json
import logging
import os
import signal
import socket
import subprocess
import sys
from typing import Any

import httpx
import pytest

import test_the_vendors_reason_reaches_every_door as rv
from conftest import DOOR_BEARER, DOOR_WAIT_SECONDS, answers_http, door_line, door_token_file, wait_for_door

vendor = rv.vendor
loopback = rv.loopback



def _here(call: tuple[str, dict[str, Any]]) -> tuple[str, dict[str, Any]]:
    """The call as a subprocess door of this file takes it. Its sites file (`deep._env`) has one remote,
    so a call there names none."""
    tool, args = call
    return tool, {k: v for k, v in args.items() if k != "remote"}


READ = _here(rv.deep.TOOL["read"])
PUT = _here(rv.deep.TOOL["put"])


def _refused(word: str) -> dict[str, Any]:
    body = json.dumps({"message": f"no {word} here\n", "data": None}).encode()
    return {"status": 403, "reason_phrase": "Forbidden", "content_type": "application/json;charset=UTF-8",
            "method": "GET", "body": body}


def _answered(body: bytes) -> dict[str, Any]:
    return {"status": 200, "reason_phrase": "OK", "content_type": "application/json;charset=UTF-8",
            "method": "GET", "body": body}


def _said(result: dict[str, Any]) -> str:
    return " ".join(b.get("text", "") for b in result["content"])


def _child(loop: Any, tmp_path) -> dict[str, str]:
    return {**rv.deep._env(loop, tmp_path), "HOME": str(tmp_path), "COLUMNS": "400"}


def _stdio(env: dict[str, str], calls: list[tuple[str, dict[str, Any]]], tmp_path,
           prelude: str | None = None) -> tuple[list[dict[str, Any]], str]:
    """The stdio door as a real process: each call's result, then everything it wrote on stderr."""
    argv = [sys.executable, "-m", "proximo.doors.mcp.stdio"] if prelude is None else [sys.executable, "-c", prelude]
    log = tmp_path / "door-stderr"
    results = []
    with open(log, "wb") as err:
        p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=err, env=env)  # noqa: S603
        assert p.stdin is not None and p.stdout is not None

        def send(message: dict[str, Any]) -> None:
            assert p.stdin is not None
            p.stdin.write(json.dumps(message).encode() + b"\n")
            p.stdin.flush()
        try:
            send({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                  "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                             "clientInfo": {"name": "test", "version": "0"}}})
            door_line(p, lambda: log.read_text(errors="replace"))
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            for n, (tool, args) in enumerate(calls, 1):
                send({"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {"name": tool, "arguments": args}})
                while "id" not in (frame := json.loads(door_line(p, lambda: log.read_text(errors="replace")))):
                    pass
                results.append(frame["result"])
        finally:
            p.stdin.close()
            p.wait(DOOR_WAIT_SECONDS)
    return results, log.read_text(errors="replace")


def _http(env: dict[str, str], calls: list[tuple[str, dict[str, Any]]],
          tmp_path) -> tuple[list[dict[str, Any]], str, int]:
    """The MCP HTTP door as a real process on loopback: each call's result, its stderr once stopped, its port."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    child = {**env, "PROXIMO_MCP_HTTP_PORT": str(port), "PROXIMO_MCP_HTTP_JSON": "1",
             "PROXIMO_MCP_HTTP_TOKEN_FILE": door_token_file(tmp_path)}
    log = tmp_path / "door-stderr"
    results = []
    with open(log, "wb") as err:
        p = subprocess.Popen([sys.executable, "-m", "proximo.doors.mcp.http"], env=child,
                             stdout=subprocess.DEVNULL, stderr=err)
        try:
            base = f"http://127.0.0.1:{port}/mcp"
            head = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json",
                    **DOOR_BEARER}
            wait_for_door(p, answers_http(port), lambda: log.read_text(errors="replace"))
            with httpx.Client(headers=head, timeout=DOOR_WAIT_SECONDS) as hx:
                hello = {"protocolVersion": "2025-06-18", "capabilities": {},
                         "clientInfo": {"name": "test", "version": "0"}}
                assert hx.post(base, json={"jsonrpc": "2.0", "id": 0, "method": "initialize",
                                           "params": hello}).status_code == 200
                more = {"mcp-protocol-version": "2025-06-18"}
                hx.post(base, headers=more, json={"jsonrpc": "2.0", "method": "notifications/initialized"})
                for n, (tool, args) in enumerate(calls, 1):
                    r = hx.post(base, headers=more, json={"jsonrpc": "2.0", "id": n, "method": "tools/call",
                                                          "params": {"name": tool, "arguments": args}})
                    results.append(r.json()["result"])
        finally:
            p.send_signal(signal.SIGTERM)
            try:
                p.wait(30)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(30)
    return results, log.read_text(errors="replace"), port


# --- the stdio door ----------------------------------------------------------------------------------------------

def test_the_stdio_doors_log_holds_no_vendor_reason(loopback, tmp_path):
    loop = loopback(_refused("plovermark"), "read")
    (result,), log = _stdio(_child(loop, tmp_path), [READ], tmp_path)
    assert result.get("isError") and "plovermark" in _said(result), result      # the caller's answer has the reason
    assert "plovermark" not in log, log[-2000:]
    assert "proximo_read" in log and "failed" in log, log[-2000:]                # that it failed, and which tool


def test_the_stdio_doors_log_holds_no_answer_text(loopback, tmp_path):
    loop = loopback(_answered(b'{"data":{"v":inf,"s":"wrenmark"}}'), "read")
    (result,), log = _stdio(_child(loop, tmp_path), [READ], tmp_path)
    assert result.get("isError") and "wrenmark" in _said(result), result
    assert "wrenmark" not in log, log[-2000:]
    assert "proximo_read" in log and "failed" in log, log[-2000:]


def test_the_stdio_doors_log_holds_no_argument(loopback, tmp_path):
    """A value that fails validation, an argument name the tool does not declare, and a path that the vendor
    answered: none of the three is in the log."""
    loop = loopback(_answered(b'{"data":{"a":1}}'), "read")
    bad_value = (PUT[0], {**PUT[1], "wait": "finchmark"})
    bad_name = (READ[0], {**READ[1], "finchnamemark": 1})
    path = (READ[0], {**READ[1], "path": "/nodes/gullmark/status"})
    results, log = _stdio(_child(loop, tmp_path), [bad_value, bad_name, path], tmp_path)
    assert results[0].get("isError") and results[1].get("isError"), results
    assert "finchnamemark" in _said(results[1]), results[1]                      # the caller is told the name
    assert not results[2].get("isError") and loop.reads, results[2]              # the read ran
    for word in ("finchmark", "finchnamemark", "gullmark"):
        assert word not in log, (word, log[-2000:])
    assert "proximo_call" in log and "proximo_read" in log, log[-2000:]


BOOM = """import sys
from proximo.core import tools
def boom(*a, **k):
    raise RuntimeError("ternmark")
tools._resolve_words = boom
sys.argv = ["proximo"]
from proximo.doors.mcp import stdio
raise SystemExit(stdio.main())
"""


def test_an_unexpected_exception_is_logged_by_its_type_and_place_not_its_message(loopback, tmp_path):
    loop = loopback(_answered(b'{"data":{"a":1}}'), "read")
    (result,), log = _stdio(_child(loop, tmp_path), [READ], tmp_path, prelude=BOOM)
    assert result.get("isError"), result
    assert "ternmark" not in log, log[-2000:]
    assert "RuntimeError" in log and "proximo_read" in log, log[-2000:]
    assert "<string>:4" in log, log[-2000:]                                      # where it was raised: boom's raise


# --- the MCP HTTP door -------------------------------------------------------------------------------------------

def test_the_mcp_http_doors_log_holds_no_vendor_words(loopback, tmp_path):
    """A refusal's reason and an answer's text, on one running door; its startup lines still reach the log."""
    loop = loopback(_refused("plovermark"), "read")
    env = _child(loop, tmp_path)
    (refused,), log, port = _http(env, [READ], tmp_path)
    assert refused.get("isError") and "plovermark" in _said(refused), refused
    loop.answer = _answered(b'{"data":{"v":inf,"s":"wrenmark"}}')
    (tmp_path / "again").mkdir()
    (odd,), log2, _ = _http(env, [READ], tmp_path / "again")
    assert odd.get("isError") and "wrenmark" in _said(odd), odd
    for word, text in (("plovermark", log), ("wrenmark", log2)):
        assert word not in text, (word, text[-2000:])
        assert "proximo_read" in text and "failed" in text, text[-2000:]
    assert "StreamableHTTP session manager started" in log, log[-2000:]          # a startup line stays
    assert f"127.0.0.1:{port}" in log, log[-2000:]                               # a line's own values stand


# --- the REST and A2A doors ---------------------------------------------------------------------------------------

def _network(module: str, prefix: str, env: dict[str, str], tmp_path, ask: Any) -> tuple[Any, str]:
    """A network door as a real process on loopback: what `ask(client, base)` returns, then its stderr."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    child = {**env, f"PROXIMO_{prefix}_PORT": str(port), f"PROXIMO_{prefix}_TOKEN_FILE": door_token_file(tmp_path)}
    log = tmp_path / "door-stderr"
    with open(log, "wb") as err:
        p = subprocess.Popen([sys.executable, "-m", module], env=child, stdout=subprocess.DEVNULL, stderr=err)  # noqa: S603
        try:
            base = f"http://127.0.0.1:{port}"
            wait_for_door(p, answers_http(port), lambda: log.read_text(errors="replace"))
            with httpx.Client(headers=DOOR_BEARER, timeout=DOOR_WAIT_SECONDS) as hx:
                got = ask(hx, base)
        finally:
            p.send_signal(signal.SIGTERM)
            try:
                p.wait(30)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait(30)
    return got, log.read_text(errors="replace")


def test_the_rest_door_logs_a_refused_call_by_its_tool_and_type_and_not_its_words(loopback, tmp_path):
    """The door sets up its own log (`logs.start`): the line of a call that failed is there, at INFO, with
    no MCP server built in the process."""
    loop = loopback(_refused("ploverrest"), "read")
    tool, args = READ
    r, log = _network("proximo.doors.rest", "REST", _child(loop, tmp_path), tmp_path,
                      lambda hx, base: hx.post(f"{base}/tools/{tool}", json=args))
    assert r.status_code == 502 and "ploverrest" in r.json()["error"], r.text[:300]
    assert "ploverrest" not in log, log[-2000:]
    assert "INFO: tool proximo_read failed: WireFailure" in log, log[-2000:]


def test_the_a2a_door_logs_a_refused_call_by_its_tool_and_type_and_not_its_words(loopback, tmp_path):
    pytest.importorskip("a2a", reason="the [a2a] extra is not installed")
    loop = loopback(_refused("plovera2a"), "read")
    tool, args = READ
    body = {"jsonrpc": "2.0", "id": "1", "method": "SendMessage", "params": {"message": {
        "messageId": "m1", "role": "ROLE_USER", "parts": [{"data": {"tool": tool, "params": args}}]}}}
    r, log = _network("proximo.doors.a2a", "A2A", _child(loop, tmp_path), tmp_path,
                      lambda hx, base: hx.post(f"{base}/", json=body, headers={"A2A-Version": "1.0"}))
    assert "plovera2a" in r.text and "TASK_STATE_FAILED" in r.text, r.text[:400]
    assert "plovera2a" not in log, log[-2000:]
    assert "INFO: tool proximo_read failed: WireFailure" in log, log[-2000:]


# --- the rule itself, fail closed --------------------------------------------------------------------------------

def test_a_library_record_worded_any_way_carries_no_free_text(vendor, caplog):
    """Whatever a future library writes from where a tool call runs, under any message, its values and an
    exception's message are withheld. The transport's records and the access log are held to the same rule: a
    session, a path and a query are a caller's text too."""
    from proximo.doors.mcp import server as door
    door.build_server()
    package = "mcp.server.lowlevel"
    caplog.set_level(logging.INFO)
    try:
        raise ValueError("kitemark")
    except ValueError:
        logging.getLogger(f"{package}.later").exception("some new wording %s / %r", "kitemark", {"k": "kitemark"})
    logging.getLogger("mcp.server.lowlevel.server").warning("another %s", "kitemark")
    logging.getLogger("httpx").info("HTTP Request: %s %s", "GET", "http://x/nodes/kitemark")
    logging.getLogger("a2a.server.events.event_queue_v2").info("Dequeued event: %s", {"text": "kitemark"})
    logging.getLogger("mcp.server.streamable_http").warning("transport says %s", "kitemark")
    logging.getLogger("uvicorn.access").info('%s - "%s %s HTTP/%s" %d', "h:1", "GET", "/tools/kitemark?q=kitemark",
                                             "1.1", 200)
    # a line the library built whole before logging it: no value to withhold, so the words go
    logging.getLogger("mcp.server.lowlevel.server").error("Received exception from stream: input_value='kitemark'")
    logging.getLogger("mcp.server.fastmcp.server").error("Error getting prompt kitemark")
    logging.getLogger("mcp.server.lowlevel.server").info("a line with {'password': 'kitemark'} built in")
    try:
        raise ValueError("Unknown prompt: kitemark")
    except ValueError:
        logging.getLogger("mcp.shared.jsonrpc_dispatcher").exception("handler raised")
    logging.getLogger("mcp.server.streamable_http_manager").info("StreamableHTTP session manager started")
    text = caplog.text + "".join(r.getMessage() for r in caplog.records)
    assert "kitemark" not in text, text
    assert "ValueError" in text and "some new wording" in text, text
    assert "transport says (withheld)" in text and '" 200' in text, text       # fixed words and numbers stay
    assert "StreamableHTTP session manager started" in text, text              # plain words below a warning stay
    assert text.count("text withheld") >= 4, text       # the lines built whole, and a warning or error with no values
    assert os.path.basename(__file__) in text, text                              # where it was raised


def test_the_rule_withholds_with_no_server_built(caplog):
    """The names that the rule keeps are the names of the six tools (`tools.TOOLS`). The rule reads no server
    of a library, so it holds for a door that builds none (REST, A2A): each other string is withheld."""
    from proximo.doors import logs
    logs.withhold()
    caplog.set_level(logging.INFO)
    logging.getLogger("httpx").info("HTTP Request: %s %s", "GET", "http://x/nodes/kitemark")
    assert "kitemark" not in caplog.text and "HTTP Request: (withheld) (withheld)" in caplog.text, caplog.text


def test_the_access_log_still_formats_with_its_values_withheld_in_place(vendor):
    """The network doors' access log is written by a formatter that reads its five values by position. Withholding
    them must leave five: a formatter that raises writes a traceback for every request."""
    import io

    from uvicorn.logging import AccessFormatter

    from proximo.doors.mcp import server as door
    door.build_server()
    out = io.StringIO()
    handler = logging.StreamHandler(out)
    handler.setFormatter(AccessFormatter('%(client_addr)s - "%(request_line)s" %(status_code)s', use_colors=False))
    log = logging.getLogger("uvicorn.access")
    log.addHandler(handler)
    old, log.propagate = (log.level, log.propagate), False
    log.setLevel(logging.INFO)
    raised = []
    handler.handleError = lambda record: raised.append(record)          # logging swallows a formatter's raise
    try:
        log.info('%s - "%s %s HTTP/%s" %d', "h:1", "GET", "/tools/kitemark?q=kitemark", "1.1", 200)
    finally:
        log.removeHandler(handler)
        log.setLevel(old[0])
        log.propagate = old[1]
    assert raised == [], "the access formatter raised on a withheld record"
    assert "kitemark" not in out.getvalue() and "200" in out.getvalue(), out.getvalue()


def test_a_network_door_withholds_from_its_first_request(monkeypatch, caplog):
    """The rule stands before a network door serves its first request, not from the first tool call: the REST door
    builds its server on first use, and an access line before that also holds a caller's path and query."""
    import uvicorn

    from proximo.doors import logs, start
    monkeypatch.setattr(logs, "_MADE", [])                         # a process that has built no server yet
    before = logging.getLogRecordFactory()
    logging.setLogRecordFactory(logging.LogRecord)

    def run(app, host, port, **kw):
        logging.getLogger("uvicorn.access").info('%s - "%s %s HTTP/%s" %d', "h:1", "GET",
                                                 "/tools/proximo_find?probe=kitemark", "1.1", 401)
    monkeypatch.setattr(uvicorn, "run", run)
    caplog.set_level(logging.INFO)
    try:
        start.serve(object(), host="127.0.0.1", port=0)
    finally:
        logging.setLogRecordFactory(before)
    assert "kitemark" not in caplog.text and "401" in caplog.text, caplog.text


def test_a_line_the_mcp_library_writes_on_the_root_logger_is_held_too(vendor, caplog):
    """The MCP library can write a frame it cannot read with `logging.warning(f"...")`: the root logger, the
    caller's frame whole. The rule goes by the file that logged as well as by the logger's name."""
    import os

    import mcp
    lib_file = os.path.join(os.path.dirname(mcp.__file__), "shared", "session.py")

    from proximo.doors.mcp import server as door
    door.build_server()
    caplog.set_level(logging.INFO)
    root = logging.getLogger()
    root.handle(root.makeRecord("root", logging.WARNING, lib_file, 383, "Failed to validate request: kitemark",
                                (), None))
    root.handle(root.makeRecord("root", logging.WARNING, __file__, 1, "ours: wrenmark", (), None))
    assert "kitemark" not in caplog.text and "session.py:383" in caplog.text, caplog.text
    assert "ours: wrenmark" in caplog.text                    # a root line from any other file stands as it was


def test_the_rule_never_raises_into_the_one_who_logged(vendor):
    from proximo.doors.mcp import server as door
    door.build_server()
    logging.makeLogRecord({"msg": "kitemark"})                                  # a record with no name
    log = logging.getLogger("mcp.kitemark")
    made = log.makeRecord(log.name, logging.INFO, __file__, 1, "x %c", (10**9,), None)
    assert "(withheld)" in made.getMessage() or "x" in made.getMessage()


def test_a_network_door_serves_no_websocket(monkeypatch):
    """An upgrade request is answered by the server's own WebSocket code, which logs its path and query on a logger
    the rule does not hold. No door serves one, so the server is told so."""
    import uvicorn

    from proximo.doors import start
    seen = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: seen.update(kw))
    start.serve(object(), host="127.0.0.1", port=0)
    assert seen.get("ws") == "none", seen


# --- the rule's edges: which files, which logger names, which words ------------------------------------------------

def test_a_root_line_is_held_by_the_librarys_own_files_not_by_a_folder_name_in_the_path(vendor, caplog):
    """The file rule is the installed library's own folders. An install path that happens to hold a folder named
    `mcp` or `a2a` does not make the embedder's own root-logger lines the library's."""
    from proximo.doors.mcp import server as door
    door.build_server()
    caplog.set_level(logging.INFO)
    root = logging.getLogger()
    for path in (f"{os.sep}opt{os.sep}mcp{os.sep}venv{os.sep}proximo{os.sep}core{os.sep}doors{os.sep}perimeter.py",
                 f"{os.sep}srv{os.sep}a2a{os.sep}app.py"):
        root.handle(root.makeRecord("root", logging.WARNING, path, 7, "ours: wrenmark %s", ("wrenmark",), None))
    assert caplog.text.count("ours: wrenmark wrenmark") == 2, caplog.text
    import a2a
    assert a2a.__file__ is not None
    held = os.path.join(os.path.dirname(a2a.__file__), "server", "x.py")
    root.handle(root.makeRecord("root", logging.WARNING, held, 9, "theirs: kitemark", (), None))
    assert "kitemark" not in caplog.text and "x.py:9" in caplog.text, caplog.text


def test_a_logger_name_is_held_by_the_library_it_names_not_by_its_first_letters(vendor, caplog):
    from proximo.doors.mcp import server as door
    door.build_server()
    caplog.set_level(logging.INFO)
    for name in ("mcpfoo", "httpxyz", "a2add", "uvicorn.accessory"):
        logging.getLogger(name).info("mine %s", "wrenmark")
    assert caplog.text.count("mine wrenmark") == 4, caplog.text
    logging.getLogger("mcp").info("held %s", "kitemark")
    logging.getLogger("uvicorn.access.sub").info("held %s", "kitemark")
    assert "kitemark" not in caplog.text and caplog.text.count("held (withheld)") == 2, caplog.text


def test_a_held_template_its_values_no_longer_fit_prints_its_words_with_no_doubled_percent(vendor):
    from proximo.doors.mcp import server as door
    door.build_server()
    log = logging.getLogger("mcp.some")
    made = log.makeRecord(log.name, logging.INFO, __file__, 1, "got %(a)s then %d%%", ({"a": "kitemark"},), None)
    said = made.getMessage()
    assert "kitemark" not in said and "%%" not in said.replace("%d%%", ""), said
    assert said == "got %(a)s then %d%%", said
    try:
        raise ValueError("kitemark")
    except ValueError as e:
        again = log.makeRecord(log.name, logging.INFO, __file__, 1, "got %(a)s", ({"a": "kitemark"},),
                               (type(e), e, e.__traceback__))
    said = again.getMessage()
    assert said.startswith("got %(a)s (ValueError at ") and "kitemark" not in said, said


def test_a_network_door_answers_an_upgrade_with_no_advice_to_install_a_websocket_library(monkeypatch):
    """uvicorn, told `ws="none"`, still logs `No supported WebSocket library detected. Please use pip install`: advice
    that changes nothing here, since no door serves a WebSocket. The line says so instead."""
    import uvicorn

    from proximo.doors import start

    def run(app, **kw):
        log = logging.getLogger("uvicorn.error")
        log.warning("Unsupported upgrade request.")
        log.warning("No supported WebSocket library detected. Please use \"pip install 'uvicorn[standard]'\", or "
                    "install 'websockets' or 'wsproto' manually.")

    lines: list[str] = []

    class Keep(logging.Handler):
        def emit(self, record: logging.LogRecord) -> None:
            lines.append(record.getMessage())

    handler = Keep()
    logging.getLogger("uvicorn.error").addHandler(handler)
    try:
        monkeypatch.setattr(uvicorn, "run", run)
        before = logging.getLogger("uvicorn.error").filters[:]
        start.serve(object(), host="127.0.0.1", port=0)
        assert logging.getLogger("uvicorn.error").filters == before          # put back
    finally:
        logging.getLogger("uvicorn.error").removeHandler(handler)
    text = "\n".join(lines)
    assert "pip install" not in text and "uvicorn[standard]" not in text, text
    assert "Unsupported upgrade request." in text and "no WebSocket" in text, text
