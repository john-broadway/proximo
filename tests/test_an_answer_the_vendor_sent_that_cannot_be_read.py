"""The vendor answers 2xx and its body cannot be read, on every door, for a read and a confirmed PUT: the vendor is a
real HTTP server on loopback and the shell and the stdio door are real subprocesses.

A 2xx is the vendor's word that it took the call. When its body cannot be read (nested past Python's JSON reader,
not JSON, empty where JSON was due, or cut short after the status), a confirmed call RAN: every door says so, with
the facts a program reads (`ran_answer_unwritable`), and the ledger's outcome row says the vendor accepted it, with
the status it gave, and that its answer could not be read. A read says in one sentence that the vendor answered and
its answer could not be read, the same on every door. No door says "usage:", "unreachable", "not configured", or
answers a bare tool error, and nothing is clipped or invented in place of the answer.
"""
from __future__ import annotations

import asyncio
import http.server
import json
import os
import subprocess
import sys
import threading
import uuid
from typing import Any

import pytest

import test_a_deep_answer_is_answered_on_every_door as deep
import test_hidden_characters_in_vendor_data as thc
import test_safety_holds_at_every_door as seam
import test_the_library_exits_escape_hidden_characters as lib
import test_the_stdio_door_escapes_hidden_characters as sd

vendor = thc.vendor
NEVER = ("usage:", "unreachable", "not configured", "unconfigured", "did not complete")
BODIES = {
    "deep-20000": b'{"data": ' + b'{"in": ' * 20000 + b'"bottom"' + b"}" * 20000 + b"}",
    "deep-50000": b'{"data": ' + b'{"in": ' * 50000 + b'"bottom"' + b"}" * 50000 + b"}",
    "deep-1000000": b'{"data": ' + b'{"in": ' * 1_000_000 + b'"bottom"' + b"}" * 1_000_000 + b"}",
    "not-json": b"<html>ok</html>",
    "empty": b"",
    "cut-short": b'{"data": {"description": "ne',
}
WHY = {"deep-20000": "nested deeper", "deep-50000": "nested deeper", "deep-1000000": "nested deeper",
       "not-json": "not JSON", "empty": "empty", "cut-short": "cut short"}


class _Vendor:
    """The vendor on loopback: the status read and every write answered 200 with `body`, the config the PUT's undo
    captures answered plainly; writes counted. `cut-short` promises more bytes than it sends, then closes."""

    def __init__(self, kind: str):
        self.body, self.cut, self.writes = BODIES[kind], kind == "cut-short", 0
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _send(self, body: bytes, cut: bool = False) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body) + (100 if cut else 0)))
                self.end_headers()
                self.wfile.write(body)
                self.close_connection = cut

            def read(self):
                if "/config" in self.path:
                    self._send(b'{"data": {"description": "old"}}')
                else:
                    self._send(outer.body, outer.cut)

            def write(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                outer.writes += 1
                self._send(outer.body, outer.cut)

            def log_message(self, *a):
                pass

        Handler.do_GET = Handler.read          # the stdlib's names for the verbs
        Handler.do_PUT = Handler.write
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/api2/json"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


#: Python 3.14's JSON reader is bounded by the real C stack, not a count: it reads these depths on the main thread
#: and may refuse them on a door's worker thread. Where it reads one, the answer was READ, and what a door says of a
#: deep answer it cannot write is test_a_deep_answer_is_answered_on_every_door's. The condition is not left to the
#: machine: on 3.14 and later the two middling bodies are not this file's. `deep-1000000` is: on a default stack
#: no Python reads a million levels (3.14 raises RecursionError on the main thread and on a worker alike), so the
#: too-deep answer is tested on both versions, a confirmed PUT's "the call ran, do not send it again" included.
#: Under `ulimit -s unlimited` 3.14's main thread does read it, and the shell then hands it whole (test_the_shell).
_READS_DEEP = pytest.mark.skipif(sys.version_info >= (3, 14), reason="this Python's JSON reader may read this depth")
_MAY_BE_READ = ("deep-20000", "deep-50000")


def _this_stack_reads_a_million() -> bool:
    """True when this Python, on this thread's stack, reads the million-deep body (3.14 under an unlimited
    stack does); the shell's main thread has the same stack limit as this one, which pytest runs on."""
    try:
        json.loads(BODIES["deep-1000000"])
    except RecursionError:
        return False
    return True


@pytest.fixture(params=[pytest.param(k, marks=_READS_DEEP) if k in _MAY_BE_READ else k for k in sorted(BODIES)])
def unread(request, vendor, tmp_path):
    """(the kind of body, the loopback vendor): the in-process doors' vendor forwards every call to it over HTTP."""
    from proximo.core.vendor import wire
    loop = _Vendor(request.param)
    token = tmp_path / "loop-token"
    token.write_text(deep.TOKEN)
    token.chmod(0o600)
    vendor.call = wire.client("pve", wire.Plane("pve", loop.url, str(token))).call
    try:
        yield request.param, loop
    finally:
        loop.close()


def _judge(kind: str, body: str, said: str) -> None:
    """One sentence: the vendor answered and its answer could not be read, why, and for a PUT that the call ran."""
    assert not any(w in said for w in NEVER), said
    assert "the vendor answered HTTP 200 and its answer could not be read" in said and WHY[body] in said, said
    if kind == "put":
        assert "the call ran" in said and "do not send it again" in said, said
    else:
        assert "the call ran" not in said, said


def _facts(facts: dict[str, Any]) -> None:
    assert facts["code"] == "ran_answer_unwritable" and facts["ran"] is True and facts["recorded"] is True, facts
    assert facts["intent"] and isinstance(facts["undo"], dict) and facts["undo"]["id"], facts


def _ledger(path: str, kind: str, body: str) -> None:
    """The PUT's rows: `executing`, then the outcome row: the vendor accepted it (its status), its answer unread."""
    rows = [json.loads(x) for x in open(path, encoding="utf-8") if x.strip()]
    mine = [r for r in rows if r.get("action") in ("core.execute", "core.error") and r.get("target", "").endswith(
        "/config" if kind == "put" else "/status")]
    if kind == "read":
        assert mine[-1]["action"] == "core.error" and mine[-1]["detail"]["status"] == 200, mine[-1:]
        return
    assert [r["outcome"] for r in mine][-2:] == ["executing", "accepted"], mine[-2:]
    detail = mine[-1]["detail"]
    assert detail["status"] == 200 and WHY[body] in detail["answer"], detail
    assert detail["intent"] == mine[-2]["detail"]["intent"], detail


@pytest.mark.parametrize("kind", ["read", "put"])
def test_rest(unread, kind):
    body, loop = unread
    from proximo.core.doors import http
    tool, args = deep.TOOL[kind]
    status, text = asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER), f"/tools/{tool}", args))
    answer = json.loads(text)
    _judge(kind, body, answer["error"])
    if kind == "put":
        assert status == 200, text[:400]
        _facts(answer)
    else:
        assert status == 502 and "code" not in answer, text[:400]
    _ledger(os.environ["PROXIMO_AUDIT_LOG"], kind, body)
    assert loop.writes == (kind == "put")


@pytest.mark.parametrize("kind", ["read", "put"])
def test_mcp_http(unread, kind):
    body, loop = unread
    tool, args = deep.TOOL[kind]
    result = json.loads(asyncio.run(lib._mcp_post(lib.MODES["json"], tool, args)).text)["result"]
    assert result.get("isError"), result
    text = result["content"][0]["text"]
    if kind == "put":
        first, said = text.split("\n", 1)
        word, facts = first.split(" ", 1)
        _facts({"code": word, **json.loads(facts)})
    else:
        said = text
    _judge(kind, body, said)
    _ledger(os.environ["PROXIMO_AUDIT_LOG"], kind, body)
    assert loop.writes == (kind == "put")


@pytest.mark.parametrize("kind", ["read", "put"])
def test_a2a(unread, kind):
    body, loop = unread
    from proximo.core.doors.a2a import door as a2a
    tool, args = deep.TOOL[kind]
    message = {"jsonrpc": "2.0", "id": "unread", "method": "SendMessage",
               "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                      "parts": [{"data": {"tool": tool, "params": args}}]}}}
    task = asyncio.run(lib._a2a_post(a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER), message)).json()[
        "result"]["task"]
    assert task["status"]["state"] == "TASK_STATE_FAILED", task
    parts = task["status"]["message"]["parts"]
    _judge(kind, body, parts[0]["text"])
    if kind == "put":
        _facts(parts[1]["data"])
    else:
        assert len(parts) == 1, parts
    _ledger(os.environ["PROXIMO_AUDIT_LOG"], kind, body)
    assert loop.writes == (kind == "put")


@pytest.mark.parametrize("kind", ["read", "put"])
def test_the_shell(unread, kind, tmp_path):
    body, loop = unread
    env = deep._env(loop, tmp_path)
    if kind == "read":
        p = subprocess.run([sys.executable, "-m", "proximo.core.doors.cli", "pve", "GET", "/nodes/pve1/status"],
                           env=env, capture_output=True, timeout=120)
    else:
        p = subprocess.run([sys.executable, "-m", "proximo.core.doors.cli", "pve", "PUT", "/nodes/pve1/qemu/101/config",
                            "description=new", "--confirm", "--wait", "0"],
                           env=env, capture_output=True, timeout=120)
    err = p.stderr.decode(errors="replace")
    if body == "deep-1000000" and _this_stack_reads_a_million():
        # 3.14's reader is bounded by the real C stack: under `ulimit -s unlimited` the shell's main thread
        # READS a million levels (measured, 2026-12-16), and the answer is then handed whole (door contract 7).
        assert p.returncode == 0, (p.returncode, err[-400:])
        assert b'"bottom"' + b"}" * 1_000_000 in p.stdout, p.stdout[:200]   # the whole nesting, handed back
        return
    _judge(kind, body, err)
    if kind == "put":                          # the call ran: its own end (0), the facts on stdout
        assert p.returncode == 0, (p.returncode, err[-400:])
        _facts(json.loads(p.stdout))
    else:                                      # the vendor's answer: 4, nothing on stdout
        assert p.returncode == 4 and not p.stdout, (p.returncode, err[-400:])
    _ledger(env["PROXIMO_AUDIT_LOG"], kind, body)
    assert loop.writes == (kind == "put")


@pytest.mark.parametrize("kind", ["read", "put"])
def test_the_stdio_door(unread, kind, tmp_path):
    body, loop = unread
    env = deep._env(loop, tmp_path)
    client = sd._Client(env)
    try:
        tool, args = deep.TOOL[kind]
        client.send({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": tool, "arguments": args}})
        while "id" not in (frame := json.loads(client.line())):
            pass
        result = frame["result"]
        assert result.get("isError"), result
        text = result["content"][0]["text"]
        if kind == "put":
            first, said = text.split("\n", 1)
            word, facts = first.split(" ", 1)
            _facts({"code": word, **json.loads(facts)})
        else:
            said = text
        _judge(kind, body, said)
        assert loop.writes == (kind == "put")
    finally:
        client.close()
    _ledger(env["PROXIMO_AUDIT_LOG"], kind, body)
