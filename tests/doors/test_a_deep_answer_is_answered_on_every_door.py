"""An answer nested deep, on every door, for a read and a confirmed PUT: the vendor is a real HTTP server on loopback
and the shell and the stdio door are real subprocesses.

What every door does with it: it hands the answer back whole, or it says in one sentence why it cannot. For a
confirmed PUT that sentence says first that the call ran, and it tells the truth about the ledger. So a caller never
sends a change again that has happened. No door says "not configured" (or "unconfigured") for anything but
configuration, and none answers a bare protocol or tool error.

Proximo's own walks of an answer have no depth limit. A library can have one: the MCP protocol library's model, or the
A2A library's protobuf. The sentence of the door then says that the limit is the library's.

Python's recursion limit differs between versions, so where a door flips from whole to the sentence is not pinned,
except where it matters: the shell prints the whole answer at least to depth 960.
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

import test_hidden_characters_in_vendor_data as thc
import test_safety_holds_at_every_door as seam
import test_the_library_exits_escape_hidden_characters as lib
import test_the_stdio_door_escapes_hidden_characters as sd
from conftest import DOOR_WAIT_SECONDS

vendor = thc.vendor
DEPTHS = [100, 249, 250, 251, 252, 253, 254, 480, 960, 990, 2000]
TOKEN = "test@pam!t=00000000-0000-0000-0000-000000000000"
CONFIGURED = ("not configured", "unconfigured")


def _deep(depth: int) -> bytes:
    """The vendor's bytes: `{"data": {"in": {"in": ... "bottom" ...}}}`, `depth` objects under `data`."""
    return b'{"data": ' + b'{"in": ' * depth + b'"bottom"' + b"}" * depth + b"}"


def _depth(value: Any) -> int:
    """How deep `value` is nested under "in" keys, ending at "bottom" (-1 when it is any other shape)."""
    n = 0
    while isinstance(value, dict) and set(value) == {"in"}:
        value, n = value["in"], n + 1
    return n if value == "bottom" else -1


class _Loopback:
    """The vendor on loopback: the status read and every write answered with the deep bytes, the config the PUT's
    undo captures answered plainly; writes counted."""

    def __init__(self, depth: int):
        self.body = _deep(depth)
        self.writes = 0
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _send(self, body: bytes) -> None:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def read(self):
                self._send(b'{"data": {"description": "old"}}' if "/config" in self.path else outer.body)

            def write(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                outer.writes += 1
                self._send(outer.body)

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


@pytest.fixture(params=DEPTHS)
def deep(request, vendor, tmp_path):
    """(depth, the loopback vendor): the in-process doors' vendor forwards every call to it over HTTP."""
    from proximo.vendor import wire
    loop = _Loopback(request.param)
    token = tmp_path / "loop-token"
    token.write_text(TOKEN)
    token.chmod(0o600)
    vendor.call = wire.client("pve", wire.Remote("pve", loop.url, str(token))).call
    try:
        yield request.param, loop
    finally:
        loop.close()


def _first_line(kind: str, result: dict[str, Any]) -> None:
    """An MCP error for a call that ran opens with a fixed line: the word and its facts as JSON."""
    if kind == "put" and result.get("isError"):
        word, facts = result["content"][0]["text"].split("\n", 1)[0].split(" ", 1)
        assert word == "ran_answer_unwritable" and json.loads(facts)["ran"] is True, result


def _judge(kind: str, said: str | None, answer: Any, depth: int) -> None:
    """The answer whole, or one sentence that is not about configuration, and, for a PUT, says the call ran."""
    if said is None:
        assert _depth(answer) == depth, str(answer)[:200]
        return
    assert not any(w in said for w in CONFIGURED), said
    assert "could not be written" in said, said
    if kind == "put":
        assert "the call ran" in said and "do not send it again" in said, said
    else:
        assert "the call ran" not in said, said


READ = {"remote": "pve", "path": thc.STATUS}
PUT = {"remote": "pve", "method": "PUT", "path": thc.CONFIG, "args": {"description": "new"}, "confirm": True,
       "wait": 0}
TOOL = {"read": ("proximo_read", READ), "put": ("proximo_call", PUT)}


@pytest.mark.parametrize("kind", ["read", "put"])
def test_rest(deep, kind):
    depth, loop = deep
    from proximo.doors import rest as http
    tool, args = TOOL[kind]
    status, text = asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER), f"/tools/{tool}", args))
    body = json.loads(text)
    _judge(kind, body.get("error"), body.get("data"), depth)
    if kind == "put" and "error" in body:                  # the call ran: 200, and the facts a program reads
        assert status == 200 and body["code"] == "ran_answer_unwritable" and body["ran"] is True, text[:400]
    assert loop.writes == (kind == "put")


@pytest.mark.parametrize("kind", ["read", "put"])
def test_mcp_http(deep, kind):
    depth, loop = deep
    tool, args = TOOL[kind]
    r = asyncio.run(lib._mcp_post(lib.MODES["json"], tool, args))
    result = json.loads(r.text)["result"]                              # a tool result, never a JSON-RPC error
    text = result["content"][0]["text"]
    _judge(kind, text if result.get("isError") else None,
           None if result.get("isError") else json.loads(text).get("data"), depth)
    _first_line(kind, result)
    assert loop.writes == (kind == "put")


@pytest.mark.parametrize("kind", ["read", "put"])
def test_a2a(deep, kind):
    depth, loop = deep
    from proximo.doors import a2a as a2a
    tool, args = TOOL[kind]
    body = {"jsonrpc": "2.0", "id": "deep", "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                   "parts": [{"data": {"tool": tool, "params": args}}]}}}
    task = asyncio.run(lib._a2a_post(a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER), body)).json()[
        "result"]["task"]                                              # a task, never a JSON-RPC error
    if task["status"]["state"] == "TASK_STATE_COMPLETED":
        (text,) = [p["text"] for p in task["artifacts"][0]["parts"] if "text" in p]
        _judge(kind, None, json.loads(text).get("data"), depth)
    else:
        assert task["status"]["state"] == "TASK_STATE_FAILED", task
        parts = task["status"]["message"]["parts"]
        _judge(kind, parts[0]["text"], None, depth)
        if kind == "put":                                   # the facts a program reads, as a data part
            assert parts[1]["data"]["code"] == "ran_answer_unwritable" and parts[1]["data"]["ran"] is True, parts
    assert loop.writes == (kind == "put")


def _env(loop: _Loopback, tmp_path) -> dict[str, str]:
    """The environment of a subprocess door. Its sites file has one remote, the loopback vendor,
    armed by its own pair: a call names no remote."""
    from conftest import sites_toml
    token, arm, sites = tmp_path / "sub-token", tmp_path / "sub-arm", tmp_path / "sub-sites.toml"
    for f in (token, arm):
        f.write_text(TOKEN)
        f.chmod(0o600)
    sites.write_text(sites_toml({"lab": {"pve": {"product": "pve", "base_url": loop.url, "token_path": str(token),
                                                "arm_source": str(arm)}}}))
    sites.chmod(0o600)
    env = {k: v for k, v in os.environ.items() if not k.startswith("PROXIMO_") or k == "PROXIMO_ENV_FILE"}
    env.update(PROXIMO_SITES=str(sites), PROXIMO_LEDGER_LOG=str(tmp_path / "sub-audit.log"))
    return env


@pytest.mark.parametrize("kind", ["read", "put"])
def test_the_shell(deep, kind, tmp_path):
    depth, loop = deep
    if kind == "read":
        p = subprocess.run([sys.executable, "-m", "proximo.doors.shell", "GET", "/nodes/pve1/status"],
                           env=_env(loop, tmp_path), capture_output=True, timeout=DOOR_WAIT_SECONDS)
    else:
        p = subprocess.run([sys.executable, "-m", "proximo.doors.shell", "PUT", "/nodes/pve1/qemu/101/config",
                            "description=new", "--confirm", "--wait", "0"],
                           env=_env(loop, tmp_path), capture_output=True, timeout=DOOR_WAIT_SECONDS)
    err = p.stderr.decode(errors="replace")
    if depth <= 960:                                                   # the shell prints an answer this deep whole
        assert p.returncode == 0 and _depth(json.loads(p.stdout)["data"]) == depth, (p.returncode, err[-400:])
    elif p.stdout and "data" in json.loads(p.stdout):
        assert p.returncode == 0 and _depth(json.loads(p.stdout)["data"]) == depth, err[-400:]
    elif kind == "put":                          # the call ran: the facts on stdout, the sentence on stderr
        _judge(kind, err, None, depth)
        assert p.returncode == 0 and json.loads(p.stdout)["code"] == "ran_answer_unwritable", err[-400:]
    else:
        _judge(kind, err, None, depth)
        assert p.returncode == 2 and kind == "read", (p.returncode, err[-400:])
    assert loop.writes == (kind == "put")


@pytest.mark.parametrize("kind", ["read", "put"])
def test_the_stdio_door(deep, kind, tmp_path):
    depth, loop = deep
    client = sd._Client(_env(loop, tmp_path))
    try:
        tool, args = TOOL[kind]
        args = {k: v for k, v in args.items() if k != "remote"}      # this door has one remote
        client.send({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": tool, "arguments": args}})
        while "id" not in (frame := json.loads(client.line())):
            pass
        result = frame["result"]                                       # a tool result, never a JSON-RPC error
        text = result["content"][0]["text"]
        _judge(kind, text if result.get("isError") else None,
               None if result.get("isError") else json.loads(text).get("data"), depth)
        _first_line(kind, result)
        assert loop.writes == (kind == "put")
    finally:
        client.close()
