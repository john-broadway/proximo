"""A rollback whose safety snapshot was taken keeps its outcome class on every door, and names the snapshot.

A rollback takes a safety snapshot first (`safety_net._take_snapshot_first`). The rollback itself can then fail. The
door tells the caller the same truth about the rollback as it does when there is no snapshot:

- The request was sent and no status came back. It is not known whether the vendor took it (`ran_unknown`, `ran`
  null, the shell's exit 6, REST 200).
- The vendor answered an error status. The rollback did not run (`vendor_error` with the vendor's reason, the shell's
  exit 4, REST 502).

In both cases the door also names the snapshot, in the sentence and as the fact `snapshot`. The snapshot is on the
guest in both cases.

The vendor is a real HTTP server on loopback. It answers as `test_a_rollback_takes_a_safety_snapshot_first.Api` does
for these:

- the guest
- the storage of the guest
- the snapshot list of the guest
- the snapshot's task

It answers the rollback's own POST with a reset or with the captured 403. The shell and the stdio door are real
subprocesses; MCP over HTTP, REST and A2A run in process.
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
from urllib.parse import parse_qsl, urlsplit

import pytest

import test_a_deep_answer_is_answered_on_every_door as deep
import test_a_rollback_takes_a_safety_snapshot_first as rollback
import test_hidden_characters_in_vendor_data as thc
import test_safety_holds_at_every_door as seam
import test_the_library_exits_escape_hidden_characters as lib
import test_the_stdio_door_escapes_hidden_characters as sd
import test_the_vendors_reason_reaches_every_door as vrd
from conftest import DOOR_WAIT_SECONDS

vendor = thc.vendor
DOORS = ["shell", "mcp-stdio", "mcp-http", "rest", "a2a"]
ROLLBACK = "/nodes/pve1/qemu/100/snapshot/before/rollback"
CALL = {"remote": "pve", "method": "POST", "path": ROLLBACK, "args": {}, "confirm": True, "wait": 0}
FORBIDDEN = vrd._captured("pve-post-outside-scope")


class _Guest:
    """The vendor on loopback: every call answered as `rollback.Api` answers it, but the rollback's own POST, which is
    read whole and then met with `how`: `reset` (an RST, no status) or `refuse` (the captured 403)."""

    def __init__(self, how: str):
        self.how, self.api, self.rollbacks = how, rollback.Api(), 0
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def _send(self, status: int, reason: str, ctype: str, body: bytes) -> None:
                self.send_response(status, reason)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def _answer(self, method: str, params: dict[str, str]) -> None:
                path = urlsplit(self.path).path.removeprefix("/api2/json")
                if method == "POST" and path.endswith("/rollback"):
                    outer.rollbacks += 1
                    if outer.how == "reset":
                        self.close_connection = True
                        self.request.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
                        self.request.close()
                        return
                    a = FORBIDDEN
                    self._send(a["status"], a["reason_phrase"], a["content_type"], a["body"])
                    return
                data = outer.api.call(method, path, params)
                self._send(200, "OK", "application/json;charset=UTF-8", json.dumps({"data": data}).encode())

            def do_GET(self):
                self._answer("GET", dict(parse_qsl(urlsplit(self.path).query)))

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
                self._answer("POST", dict(parse_qsl(body)))

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/api2/json"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _first_line(text: str) -> tuple[dict[str, Any] | None, str]:
    first, _, rest = text.partition("\n")
    word, _, facts = first.partition(" ")
    if word not in ("ran_unknown", "vendor_error") or not rest:
        return None, text
    return {"code": word, **json.loads(facts)}, rest


def _env(loop: _Guest, tmp_path) -> dict[str, str]:
    """The environment of a door in a subprocess: the sites file, and a ledger of its own. In the sites file,
    `lab/pve` is at the loopback guest. It is armed: its served token has the bytes of its arm source."""
    token, arm = tmp_path / "sub-token", tmp_path / "sub-arm"
    for f in (token, arm):
        f.write_text(deep.TOKEN)
        f.chmod(0o600)
    loop.estate.change("pve", base_url=loop.url, token_path=str(token), arm_source=str(arm))
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("PROXIMO_") or k in ("PROXIMO_ENV_FILE", "PROXIMO_SITES")}
    env["PROXIMO_LEDGER_LOG"] = str(tmp_path / "sub-audit.log")
    return env


def _door(door: str, loop: _Guest, tmp_path) -> dict[str, Any]:
    """What `door` hands the caller for the confirmed rollback: `said`, `facts`, `exit` (the shell's code, REST's
    status), `ledger`."""
    if door in ("shell", "mcp-stdio"):
        env = _env(loop, tmp_path)
        if door == "shell":
            p = subprocess.run([sys.executable, "-m", "proximo.doors.shell", "POST",
                                "/nodes/pve1/qemu/100/snapshot/before/rollback", "--confirm", "--wait", "0",
                                "--remote", "pve"],
                               env=env, capture_output=True, timeout=DOOR_WAIT_SECONDS)
            out = p.stdout.decode()
            return {"said": p.stderr.decode(errors="replace"), "facts": json.loads(out) if out.strip() else None,
                    "exit": p.returncode, "ledger": env["PROXIMO_LEDGER_LOG"]}
        client = sd._Client(env)
        try:
            client.send({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                         "params": {"name": "proximo_call", "arguments": CALL}})
            while "id" not in (frame := json.loads(client.line())):
                pass
        finally:
            client.close()
        assert frame["result"].get("isError"), frame
        facts, said = _first_line(frame["result"]["content"][0]["text"])
        return {"said": said, "facts": facts, "exit": None, "ledger": env["PROXIMO_LEDGER_LOG"]}
    ledger = os.environ["PROXIMO_LEDGER_LOG"]
    if door == "mcp-http":
        result = json.loads(asyncio.run(lib._mcp_post(lib.MODES["json"], "proximo_call", CALL)).text)["result"]
        assert result.get("isError"), result
        facts, said = _first_line(result["content"][0]["text"])
        return {"said": said, "facts": facts, "exit": None, "ledger": ledger}
    if door == "rest":
        from proximo.doors import rest as http
        status, text = asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER), "/tools/proximo_call", CALL))
        body = json.loads(text)
        facts = {k: v for k, v in body.items() if k != "error"} if "code" in body else None
        return {"said": body["error"], "facts": facts, "exit": status, "ledger": ledger}
    from proximo.doors import a2a as a2a
    message = {"jsonrpc": "2.0", "id": "rollback", "method": "SendMessage",
               "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                      "parts": [{"data": {"tool": "proximo_call", "params": CALL}}]}}}
    r = asyncio.run(lib._a2a_post(a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER), message))
    task = r.json()["result"]["task"]
    assert task["status"]["state"] == "TASK_STATE_FAILED", task
    parts = task["status"]["message"]["parts"]
    facts = (parts[1]["data"] if "data" in parts[1] else json.loads(parts[1]["text"])) if len(parts) > 1 else None
    return {"said": parts[0]["text"], "facts": facts, "exit": None, "ledger": ledger}


@pytest.fixture
def guest(vendor, monkeypatch, tmp_path, estate):
    """Start the loopback guest for one way of meeting the rollback, and point the in-process doors' vendor at it."""
    from proximo.core import task_wait
    from proximo.vendor import wire
    monkeypatch.setattr(task_wait, "_SLEEP", lambda s: None)
    started: list[_Guest] = []

    def start(how: str) -> _Guest:
        loop = _Guest(how)
        loop.estate = estate                 # the sites file of this test, for a door in a subprocess (`_env`)
        started.append(loop)
        token = tmp_path / "loop-token"
        token.write_text(deep.TOKEN)
        token.chmod(0o600)
        vendor.call = wire.client("pve", wire.Remote("pve", loop.url, str(token))).call
        return loop
    yield start
    for loop in started:
        loop.close()


def _rows(ledger: str) -> list[dict[str, Any]]:
    return [json.loads(x) for x in open(ledger, encoding="utf-8") if x.strip()]


def _snapshot_of(ledger: str) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """(the safety snapshot's name, the rollback's executing row, its error row), as the ledger holds them."""
    rows = _rows(ledger)
    point = [r for r in rows if r.get("action") == "undo_point" and (r.get("detail") or {}).get("snapshot")][-1]
    executing = [r for r in rows if r.get("outcome") == "executing" and r.get("path", "").endswith("/rollback")][-1]
    error = [r for r in rows if r.get("action") == "error" and r.get("path", "").endswith("/rollback")][-1]
    return point["detail"]["snapshot"], executing, error


@pytest.mark.parametrize("door", DOORS)
def test_a_rollback_sent_with_no_status_back_is_not_known_and_names_its_snapshot(door, guest, tmp_path):
    loop = guest("reset")
    got = _door(door, loop, tmp_path)
    name, executing, error = _snapshot_of(got["ledger"])
    said = got["said"]
    assert "not known whether the vendor took the call" in said, said
    sentence = said[said.index("not known whether"):]
    assert "failed" not in sentence and "unreachable" not in sentence and "did not complete" not in sentence, said
    assert f"safety snapshot {name}" in sentence and "still on the guest" in sentence, said
    assert got["facts"] == {"code": "ran_unknown", "ran": None, "intent": executing["detail"]["intent"],
                            "undo": {"id": executing["detail"]["undo"]["id"]}, "recorded": True,
                            "snapshot": name}, got["facts"]
    assert got["exit"] == {"shell": 6, "rest": 200}.get(door), (got["exit"], said)
    assert error["detail"]["delivery"] == "unknown", error
    assert loop.rollbacks == 1                                         # one request reached the vendor


#: The rule that PVE publishes for the rollback: the captured refusal names no grant, so the facts carry it.
ROLLBACK_RULE = "one of VM.Snapshot, VM.Snapshot.Rollback on /vms/100"


@pytest.mark.parametrize("door", DOORS)
def test_a_rollback_the_vendor_refused_is_its_error_and_names_its_snapshot(door, guest, tmp_path):
    loop = guest("refuse")
    got = _door(door, loop, tmp_path)
    name, _, error = _snapshot_of(got["ledger"])
    said = got["said"]
    message, errors = vrd._expected(FORBIDDEN)
    assert "the vendor answered HTTP 403: " + message.strip() in said, said
    assert f"safety snapshot {name}" in said and "still on the guest" in said, said
    assert "not known" not in said and "unreachable" not in said, said
    assert got["facts"] == {"code": "vendor_error", "ran": False, "status": 403, "message": message,
                            "errors": errors, "snapshot": name, "permissions": ROLLBACK_RULE}, got["facts"]
    assert got["exit"] == {"shell": 4, "rest": 502}.get(door), (got["exit"], said)
    assert error["detail"]["delivery"] == "answered" and error["detail"]["status"] == 403, error
    assert loop.rollbacks == 1
