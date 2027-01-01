"""The request went out and no status came back, on every door.

The vendor is a real HTTP server on loopback. It reads the request and then resets the connection, closes it, or never
answers. The shell and the stdio door are real subprocesses.

A confirmed call the vendor may have taken is never said to have failed, and never "unreachable". Every door says in
one sentence that it is not known whether the vendor took the call. That sentence has the intent of the call and the
read that shows the target's state. A program reads the same facts under their own word (`ran_unknown`, `ran` null).
The ledger's error row says `delivery: unknown`. A read the vendor did not answer is never called unreachable either:
"unreachable" is said only when nothing was sent, which a closed port shows.
"""
from __future__ import annotations

import asyncio
import http.server
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import uuid
from typing import Any

import httpx
import pytest

import test_a_deep_answer_is_answered_on_every_door as deep
import test_hidden_characters_in_vendor_data as thc
import test_safety_holds_at_every_door as seam
import test_the_library_exits_escape_hidden_characters as lib
import test_the_stdio_door_escapes_hidden_characters as sd
from conftest import DOOR_WAIT_SECONDS

vendor = thc.vendor
NEVER = ("unreachable", "did not complete", "usage:", "not configured", "unconfigured")
UNKNOWN = "not known whether the vendor took the call"


class _Vendor:
    """The vendor on loopback: the config the PUT's undo captures is answered plainly; the status read and the write
    are read whole and then met with `how`: `reset` (an RST), `closed` (the connection closed, no status), `silent`
    (no answer until the test ends). Writes counted when read."""

    def __init__(self, how: str):
        self.how, self.writes, self.done = how, 0, threading.Event()
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _meet(self) -> None:
                self.close_connection = True
                if outer.how == "silent":
                    outer.done.wait(120)
                elif outer.how == "reset":
                    self.request.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                    self.request.close()

            def read(self):
                if "/config" in self.path:
                    body = b'{"data": {"description": "old"}}'
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self._meet()

            def write(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                outer.writes += 1
                self._meet()

            def log_message(self, *a):
                pass

        Handler.do_GET = Handler.read          # the stdlib's names for the verbs
        Handler.do_PUT = Handler.write
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/api2/json"

    def close(self) -> None:
        self.done.set()
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture(params=["reset", "closed", "silent"])
def lost(request, vendor, tmp_path):
    """(how the vendor meets the call, the loopback vendor). The in-process doors' wire waits 2 seconds for a status
    (the shell and the stdio door wait their product's own 30)."""
    from proximo.vendor import wire
    loop = _Vendor(request.param)
    token = tmp_path / "loop-token"
    token.write_text(deep.TOKEN)
    token.chmod(0o600)
    client = wire.client("pve", wire.Remote("pve", loop.url, str(token)))
    client._client.timeout = httpx.Timeout(2.0)
    vendor.call = client.call
    try:
        yield request.param, loop
    finally:
        loop.close()


def _judge(kind: str, said: str) -> None:
    assert not any(w in said for w in NEVER), said
    if kind == "put":
        assert UNKNOWN in said and "`proximo-shell doctor` lists it as not known" in said, said
        assert "to see the target's state" in said, said
    else:
        assert "no answer to the read" in said and UNKNOWN not in said, said


def _facts(facts: dict[str, Any], ledger_path: str) -> None:
    """`ran_unknown`, `ran` null, the call's intent and undo capture; recorded: its error row, `delivery: unknown`."""
    rows = [json.loads(x) for x in open(ledger_path, encoding="utf-8") if x.strip()]
    executing = [r for r in rows if r.get("outcome") == "executing"][-1]
    error = [r for r in rows if r.get("action") == "error"][-1]
    assert error["action"] == "error" and error["detail"]["delivery"] == "unknown", error
    assert facts == {"code": "ran_unknown", "ran": None, "intent": executing["detail"]["intent"],
                     "undo": {"id": executing["detail"]["undo"]["id"]}, "recorded": True}, facts
    from proximo.core.ledger import (  # what `proximo-shell doctor` counts: not in flight, not known
        in_flight,
        not_known,
    )
    assert in_flight(rows) == []
    assert [c["intent"] for c in not_known(rows)] == [executing["detail"]["intent"]]


@pytest.mark.parametrize("kind", ["read", "put"])
def test_rest(lost, kind):
    _, loop = lost
    from proximo.doors import rest as http
    tool, args = deep.TOOL[kind]
    status, text = asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER), f"/tools/{tool}", args))
    answer = json.loads(text)
    _judge(kind, answer["error"])
    if kind == "put":                          # not a failure a retrying client sends again: 200, with the facts
        assert status == 200, text[:400]
        _facts({k: v for k, v in answer.items() if k != "error"}, os.environ["PROXIMO_LEDGER_LOG"])
    else:
        assert status == 502 and "code" not in answer, text[:400]
    assert loop.writes == (kind == "put")


@pytest.mark.parametrize("kind", ["read", "put"])
def test_mcp_http(lost, kind):
    _, loop = lost
    tool, args = deep.TOOL[kind]
    result = json.loads(asyncio.run(lib._mcp_post(lib.MODES["json"], tool, args)).text)["result"]
    assert result.get("isError"), result
    text = result["content"][0]["text"]
    if kind == "put":
        first, said = text.split("\n", 1)
        word, facts = first.split(" ", 1)
        _facts({"code": word, **json.loads(facts)}, os.environ["PROXIMO_LEDGER_LOG"])
    else:
        said = text
    _judge(kind, said)
    assert loop.writes == (kind == "put")


@pytest.mark.parametrize("kind", ["read", "put"])
def test_a2a(lost, kind):
    _, loop = lost
    from proximo.doors import a2a as a2a
    tool, args = deep.TOOL[kind]
    message = {"jsonrpc": "2.0", "id": "lost", "method": "SendMessage",
               "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                      "parts": [{"data": {"tool": tool, "params": args}}]}}}
    task = asyncio.run(lib._a2a_post(a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER), message)).json()[
        "result"]["task"]
    assert task["status"]["state"] == "TASK_STATE_FAILED", task
    parts = task["status"]["message"]["parts"]
    _judge(kind, parts[0]["text"])
    if kind == "put":
        _facts(parts[1]["data"], os.environ["PROXIMO_LEDGER_LOG"])
    else:
        assert len(parts) == 1, parts
    assert loop.writes == (kind == "put")


def _shell(loop: _Vendor, tmp_path, kind: str) -> tuple[int, str, bytes, dict[str, str]]:
    env = deep._env(loop, tmp_path)
    if kind == "read":
        p = subprocess.run([sys.executable, "-m", "proximo.doors.shell", "GET", "/nodes/pve1/status"],
                           env=env, capture_output=True, timeout=DOOR_WAIT_SECONDS)
    else:
        p = subprocess.run([sys.executable, "-m", "proximo.doors.shell", "PUT", "/nodes/pve1/qemu/101/config",
                            "description=new", "--confirm", "--wait", "0"], env=env, capture_output=True,
                           timeout=DOOR_WAIT_SECONDS)
    return p.returncode, p.stderr.decode(errors="replace"), p.stdout, env


@pytest.mark.parametrize("how", ["reset", "closed"])
@pytest.mark.parametrize("kind", ["read", "put"])
def test_the_shell(how, kind, tmp_path):
    loop = _Vendor(how)
    try:
        code, err, out, env = _shell(loop, tmp_path, kind)
    finally:
        loop.close()
    _judge(kind, err)
    if kind == "put":                          # not known to have finished: 6, the facts on stdout
        assert code == 6, (code, err[-400:])
        _facts(json.loads(out), env["PROXIMO_LEDGER_LOG"])
    else:
        assert code == 4 and not out, (code, err[-400:])
    assert loop.writes == (kind == "put")


def test_the_shell_waits_its_products_time_and_says_it_is_not_known(tmp_path):
    """A write the vendor read and never answered, on the shell with its product's own wait (30 seconds)."""
    loop = _Vendor("silent")
    try:
        code, err, out, env = _shell(loop, tmp_path, "put")
    finally:
        loop.close()
    _judge("put", err)
    assert code == 6, (code, err[-400:])
    _facts(json.loads(out), env["PROXIMO_LEDGER_LOG"])
    assert loop.writes == 1


@pytest.mark.parametrize("how", ["reset", "closed", "silent"])
def test_the_stdio_door(how, tmp_path):
    loop = _Vendor(how)
    env = deep._env(loop, tmp_path)
    client = sd._Client(env)
    try:
        tool, args = deep.TOOL["put"]
        # the sites file of this subprocess (`deep._env`) has one remote: a call there names none
        args = {k: v for k, v in args.items() if k != "remote"}
        client.send({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": tool, "arguments": args}})
        while "id" not in (frame := json.loads(client.line())):
            pass
        result = frame["result"]
        assert result.get("isError"), result
        first, said = result["content"][0]["text"].split("\n", 1)
        word, facts = first.split(" ", 1)
        _judge("put", said)
        _facts({"code": word, **json.loads(facts)}, env["PROXIMO_LEDGER_LOG"])
        assert loop.writes == 1
    finally:
        client.close()
        loop.close()


def test_unreachable_is_said_when_nothing_was_sent(tmp_path):
    """A closed port: the connection never opened, nothing was sent. That, and only that, is unreachable (a PUT there
    is refused before it runs: its undo capture's read cannot be taken)."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    loop = _Vendor("closed")
    loop.close()
    loop.url = f"http://127.0.0.1:{port}/api2/json"
    code, err, out, _ = _shell(loop, tmp_path, "read")
    assert code == 4 and "vendor: unreachable" in err and "no answer" not in err and not out, (code, err[-400:])


def test_the_sentence_names_doctors_not_known_list_only_when_the_error_row_was_written():
    from proximo.core import unwritable
    said = str(unwritable.unknown("0123456789ab", {"id": "abcdef012345"}, True, "ReadTimeout", "read the target"))
    assert said.endswith("`proximo-shell doctor` lists it as not known"), said
    assert "in flight" not in said and "could not be written" not in said, said


def test_an_error_row_that_could_not_be_written_is_said_to_leave_the_call_in_flight():
    from proximo.core import unwritable
    said = str(unwritable.unknown("0123456789ab", {"id": "abcdef012345"}, False, "ReadTimeout", "read the target"))
    assert "lists it as not known" not in said, said
    assert ("its error row could not be written, so `proximo-shell doctor` shows it in flight: the plan row "
            "written before the call is on the chain") in said, said
