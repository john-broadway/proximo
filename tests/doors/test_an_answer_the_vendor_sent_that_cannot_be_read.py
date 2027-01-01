"""The vendor answers 2xx and its body cannot be read, on every door, for a read and a confirmed PUT: the vendor is a
real HTTP server on loopback and the shell and the stdio door are real subprocesses.

A 2xx is the vendor's word that it took the call. Its body cannot be read when it is one of these:

- nested past Python's JSON reader
- not JSON
- empty where JSON was due
- cut short after the status

A confirmed call with such a body RAN. Every door says so, with the facts a program reads (`ran_answer_unwritable`).
The ledger's outcome row says that the vendor accepted the call, and it holds the status that the vendor gave. The row
also says that the answer could not be read. A read says in one sentence that the vendor answered and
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
from conftest import DOOR_WAIT_SECONDS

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
#: The two calls, on the remote `lab/pve` of the default estate (`thc.vendor`).
READ = {"remote": "pve", "path": thc.STATUS}
PUT = {"remote": "pve", "method": "PUT", "path": thc.CONFIG, "args": {"description": "new"},
       "confirm": True, "wait": 0}
TOOL = {"read": ("proximo_read", READ), "put": ("proximo_call", PUT)}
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
#: machine: on 3.14 and later the two middling bodies are not this file's.
#:
#: `deep-1000000` is this file's. On a default stack no Python reads a million levels: 3.14 raises RecursionError on
#: the main thread and on a worker. So the tests hold the too-deep answer on both versions. That includes the
#: sentence of a confirmed PUT, "the call ran, do not send it again".
#: Under `ulimit -s unlimited` 3.14's main thread does read it, and the shell then hands it whole (test_the_shell).
_READS_DEEP = pytest.mark.skipif(sys.version_info >= (3, 14), reason="this Python's JSON reader may read this depth")
_MAY_BE_READ = ("deep-20000", "deep-50000")


def _this_stack_reads_a_million() -> bool:
    """True when this Python, on this thread's stack, reads the million-deep body. Python 3.14 reads it under an
    unlimited stack. The shell's main thread has the same stack limit as this thread, which pytest runs on."""
    try:
        json.loads(BODIES["deep-1000000"])
    except RecursionError:
        return False
    return True


@pytest.fixture(params=[pytest.param(k, marks=_READS_DEEP) if k in _MAY_BE_READ else k for k in sorted(BODIES)])
def unread(request, vendor, tmp_path):
    """(the kind of body, the loopback vendor): the in-process doors' vendor forwards every call to it over HTTP."""
    from proximo.vendor import wire
    loop = _Vendor(request.param)
    token = tmp_path / "loop-token"
    token.write_text(deep.TOKEN)
    token.chmod(0o600)
    vendor.call = wire.client("pve", wire.Remote("pve", loop.url, str(token))).call
    try:
        yield request.param, loop
    finally:
        loop.close()


def _env(loop: _Vendor, tmp_path, estate) -> dict[str, str]:
    """The environment of a door in a subprocess: the sites file, and a ledger of its own. In the sites file,
    `lab/pve` is at the loopback vendor. It is armed: its served token has the bytes of its arm source."""
    token, arm = tmp_path / "sub-token", tmp_path / "sub-arm"
    for f in (token, arm):
        f.write_text(deep.TOKEN)
        f.chmod(0o600)
    estate.change("pve", base_url=loop.url, token_path=str(token), arm_source=str(arm))
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("PROXIMO_") or k in ("PROXIMO_ENV_FILE", "PROXIMO_SITES")}
    env["PROXIMO_LEDGER_LOG"] = str(tmp_path / "sub-audit.log")
    return env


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
    mine = [r for r in rows if r.get("action") in ("execute", "error") and r.get("path", "").endswith(
        "/config" if kind == "put" else "/status")]
    if kind == "read":
        assert mine[-1]["action"] == "error" and mine[-1]["detail"]["status"] == 200, mine[-1:]
        return
    assert [r["outcome"] for r in mine][-2:] == ["executing", "accepted"], mine[-2:]
    detail = mine[-1]["detail"]
    assert detail["status"] == 200 and WHY[body] in detail["answer"], detail
    assert detail["intent"] == mine[-2]["detail"]["intent"], detail


@pytest.mark.parametrize("kind", ["read", "put"])
def test_rest(unread, kind):
    body, loop = unread
    from proximo.doors import rest as http
    tool, args = TOOL[kind]
    status, text = asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER), f"/tools/{tool}", args))
    answer = json.loads(text)
    _judge(kind, body, answer["error"])
    if kind == "put":
        assert status == 200, text[:400]
        _facts(answer)
    else:
        assert status == 502 and "code" not in answer, text[:400]
    _ledger(os.environ["PROXIMO_LEDGER_LOG"], kind, body)
    assert loop.writes == (kind == "put")


@pytest.mark.parametrize("kind", ["read", "put"])
def test_mcp_http(unread, kind):
    body, loop = unread
    tool, args = TOOL[kind]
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
    _ledger(os.environ["PROXIMO_LEDGER_LOG"], kind, body)
    assert loop.writes == (kind == "put")


@pytest.mark.parametrize("kind", ["read", "put"])
def test_a2a(unread, kind):
    body, loop = unread
    from proximo.doors import a2a as a2a
    tool, args = TOOL[kind]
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
    _ledger(os.environ["PROXIMO_LEDGER_LOG"], kind, body)
    assert loop.writes == (kind == "put")


@pytest.mark.parametrize("kind", ["read", "put"])
def test_the_shell(unread, kind, tmp_path, estate):
    body, loop = unread
    env = _env(loop, tmp_path, estate)
    if kind == "read":
        p = subprocess.run([sys.executable, "-m", "proximo.doors.shell", "GET", "/nodes/pve1/status",
                            "--remote", "pve"],
                           env=env, capture_output=True, timeout=DOOR_WAIT_SECONDS)
    else:
        p = subprocess.run([sys.executable, "-m", "proximo.doors.shell", "PUT", "/nodes/pve1/qemu/101/config",
                            "description=new", "--confirm", "--wait", "0", "--remote", "pve"],
                           env=env, capture_output=True, timeout=DOOR_WAIT_SECONDS)
    err = p.stderr.decode(errors="replace")
    if body == "deep-1000000" and _this_stack_reads_a_million():
        # 3.14's reader is bounded by the real C stack: under `ulimit -s unlimited` the shell's main thread
        # READS a million levels (measured), and the answer is then handed whole (door contract 7).
        assert p.returncode == 0, (p.returncode, err[-400:])
        assert b'"bottom"' + b"}" * 1_000_000 in p.stdout, p.stdout[:200]   # the whole nesting, handed back
        return
    _judge(kind, body, err)
    if kind == "put":                          # the call ran: its own end (0), the facts on stdout
        assert p.returncode == 0, (p.returncode, err[-400:])
        _facts(json.loads(p.stdout))
    else:                                      # the vendor's answer: 4, nothing on stdout
        assert p.returncode == 4 and not p.stdout, (p.returncode, err[-400:])
    _ledger(env["PROXIMO_LEDGER_LOG"], kind, body)
    assert loop.writes == (kind == "put")


@pytest.mark.parametrize("kind", ["read", "put"])
def test_the_stdio_door(unread, kind, tmp_path, estate):
    body, loop = unread
    env = _env(loop, tmp_path, estate)
    client = sd._Client(env)
    try:
        tool, args = TOOL[kind]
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
    _ledger(env["PROXIMO_LEDGER_LOG"], kind, body)
