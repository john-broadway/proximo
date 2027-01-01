"""The vendor refuses a ticket login: every door says that, the same way, and never that the vendor is unreachable.

A ticket product (PMG) logs in before its call. When the vendor answers that login with an error status (401, 500), it
answered: it is not unreachable. The call itself was not sent, so it did not run. Every door says so in one sentence
the core writes (`wire.login_words`): the shell (exit 4, the vendor's), the stdio door, MCP over HTTP, REST and A2A.
The login's body is never echoed, and no `vendor_error` facts are built from it. The vendor is a real HTTP server on
loopback that counts every request other than the login: none reaches it.
"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
import uuid
from typing import Any

import pytest

import test_safety_holds_at_every_door as seam
import test_the_library_exits_escape_hidden_characters as lib
import test_the_stdio_door_escapes_hidden_characters as sd
import test_the_vendors_reason_reaches_every_door as vrd
from conftest import DOOR_WAIT_SECONDS, sites_toml

DOORS = ["shell", "mcp-stdio", "mcp-http", "rest", "a2a"]
PATH = "/config/cluster/update-fingerprints"         # a tiered PMG mutation with no read twin: the login is its own
#: the sites file of these tests has one remote (`lab/pmg`), so a call names none
CALL = {"method": "POST", "path": PATH, "args": {}, "confirm": True}
#: a tiered PMG mutation WITH a read twin: its read-back is the first call dialled, and the login is refused there
TWIN = {"method": "PUT", "path": "/config/admin", "args": {}, "confirm": True}
MARK = "login-body-marker"
ESTATE_SETTINGS = ("PROXIMO_SITES", "PROXIMO_LEDGER_LOG")


def _secret(path, text: str) -> str:
    path.write_text(text)
    path.chmod(0o600)
    return str(path)


def _env(loop: Any, tmp_path) -> dict[str, str]:
    """A sites file with one remote, `lab/pmg`, in credential mode, armed (the served file is the arm
    source; the read-only one differs)."""
    admin = "admin@pmg\nnot-a-real-password"
    env = {k: v for k, v in os.environ.items() if not k.startswith("PROXIMO_") or k == "PROXIMO_ENV_FILE"}
    table = {"product": "pmg", "base_url": loop.url,
             "credential_path": _secret(tmp_path / "pmg.cred", admin),
             "arm_source": _secret(tmp_path / "pmg.arm", admin),
             "readonly_source": _secret(tmp_path / "pmg.ro", "audit@pmg\nnot-a-real-password-either")}
    env.update(PROXIMO_SITES=_secret(tmp_path / "sites.toml", sites_toml({"lab": {"pmg": table}})),
               PROXIMO_LEDGER_LOG=str(tmp_path / "audit.log"))
    return env


def _door(door: str, env: dict[str, str], monkeypatch, call: dict[str, Any] = CALL) -> tuple[str, Any, bytes]:
    """(the sentence the door says, the shell's exit or REST's status, the bytes the caller received)."""
    if door == "shell":
        if call is TWIN:
            p = subprocess.run([sys.executable, "-m", "proximo.doors.shell", "PUT", "/config/admin",
                                "--confirm"], env=env, capture_output=True, timeout=DOOR_WAIT_SECONDS)
        else:
            p = subprocess.run([sys.executable, "-m", "proximo.doors.shell", "POST",
                                "/config/cluster/update-fingerprints", "--confirm"],
                               env=env, capture_output=True, timeout=DOOR_WAIT_SECONDS)
        return p.stderr.decode(errors="replace"), p.returncode, p.stdout + p.stderr
    if door == "mcp-stdio":
        client = sd._Client(env)
        try:
            client.send({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                         "params": {"name": "proximo_call", "arguments": call}})
            while "id" not in (frame := json.loads(raw := client.line())):
                pass
        finally:
            client.close()
        assert frame["result"].get("isError"), frame
        return frame["result"]["content"][0]["text"], None, raw
    for k in [k for k in os.environ
              if k.startswith("PROXIMO_") and k not in ("PROXIMO_ENV_FILE", "PROXIMO_LEDGER_LOG")]:
        monkeypatch.delenv(k)
    for k in ESTATE_SETTINGS:
        monkeypatch.setenv(k, env[k])
    if door == "mcp-http":
        r = asyncio.run(lib._mcp_post(lib.MODES["json"], "proximo_call", call))
        result = json.loads(r.text)["result"]
        assert result.get("isError"), result
        return result["content"][0]["text"], None, r.content
    if door == "rest":
        from proximo.doors import rest as http
        status, text = asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER), "/tools/proximo_call", call))
        body = json.loads(text)
        assert "code" not in body, body                  # no facts are built from a login's answer
        return body["error"], status, text.encode()
    from proximo.doors import a2a as a2a
    message = {"jsonrpc": "2.0", "id": "login", "method": "SendMessage",
               "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                      "parts": [{"data": {"tool": "proximo_call", "params": call}}]}}}
    r = asyncio.run(lib._a2a_post(a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER), message))
    task = r.json()["result"]["task"]
    assert task["status"]["state"] == "TASK_STATE_FAILED", task
    parts = task["status"]["message"]["parts"]
    assert len(parts) == 1, parts                        # the sentence alone: no data part of facts
    return parts[0]["text"], None, r.content


def _sentence(said: str) -> str:
    return said[said.index("the vendor refused the login"):].splitlines()[0].strip()


@pytest.mark.parametrize("status", [401, 500])
def test_every_door_says_the_vendor_refused_the_login_and_the_call_was_not_sent(status, tmp_path, monkeypatch):
    loop = vrd._Vendor(vrd._captured("pmg-get-missing"), "own", product="pmg",
                       login=(status, b'{"message":"' + MARK.encode() + b' 7f3a\\n","data":null}'))
    got: dict[str, tuple[str, Any, bytes, dict[str, Any]]] = {}
    try:
        for door in DOORS:
            (tmp_path / door).mkdir()
            text, code, raw = _door(door, _env(loop, tmp_path / door), monkeypatch)
            rows = [json.loads(x) for x in open(tmp_path / door / "audit.log", encoding="utf-8") if x.strip()]
            got[door] = (text, code, raw, [r for r in rows if r.get("action") == "error"][-1]["detail"])
    finally:
        loop.close()
    for door, (text, code, raw, error) in got.items():   # every door's words in the message, so all are seen
        everything = {d: g[0] for d, g in got.items()}
        assert "unreachable" not in text and "did not complete" not in text, everything
        assert f"the vendor refused the login with HTTP {status}" in text, everything
        assert "the call was not sent" in text, everything
        assert MARK.encode() not in raw and b"vendor_error" not in raw, (door, raw[-400:])
        if door == "shell":
            assert code == 4, (code, text)                                  # the vendor's, as any vendor error
        if door == "rest":
            assert code == 502, (code, text)
        assert error["delivery"] == "never-sent" and error["status"] == status, error   # the row says the same
    assert loop.writes == 0                              # no mutation request reached the vendor
    said = {door: _sentence(g[0]) for door, g in got.items()}
    assert len(set(said.values())) == 1, said            # the same sentence on all five doors


def test_a_login_refused_after_the_call_was_answered_401_says_the_call_was_answered(tmp_path):
    """An expired ticket: the call is answered 401, the wire logs in once more and the vendor refuses that login. The
    call went out once and was refused; the sentence says so, and never that it was not sent at all."""
    import http.server
    import threading

    import httpx

    from proximo.vendor import wire
    seen = {"logins": 0, "calls": 0}

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def _send(self, status: int, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            if self.path.endswith("/access/ticket"):
                seen["logins"] += 1
                if seen["logins"] == 1:
                    self._send(200, b'{"data": {"ticket": "PMG:t@pmg:00000000::c2ln", "CSRFPreventionToken": "00:c3"}}')
                else:
                    self._send(401, b'{"message":"' + MARK.encode() + b'","data":null}')
                return
            seen["calls"] += 1
            self._send(401, b'{"data":null}')

        def log_message(self, *a):
            pass

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        product = wire.Remote("pmg", f"http://127.0.0.1:{server.server_address[1]}/api2/json",
                                  _secret(tmp_path / "pmg.cred", "admin@pmg\nnot-a-real-password"), credential=True)
        with pytest.raises(httpx.HTTPStatusError) as caught:
            wire.client("pmg", product).call("POST", PATH, {})
    finally:
        server.shutdown()
        server.server_close()
    said = wire.login_words(caught.value)
    assert said is not None and said.startswith("the vendor refused the login with HTTP 401 after it answered the "
                                                "call HTTP 401"), said
    assert "not sent again" in said and MARK not in said and MARK not in str(caught.value)
    assert wire.vendor_said(caught.value) is None and seen == {"logins": 2, "calls": 1}


@pytest.mark.parametrize("status", [401, 500])
def test_a_refused_login_before_the_read_back_is_said_the_same_way_on_every_door(status, tmp_path, monkeypatch):
    """The read-back of a mutation that has a GET twin is the first call that logs in. A login the vendor refuses
    there is said as every refused login is: the vendor refused the login, the call was not sent; never that undo is
    unavailable, never about a read that was not sent. The same class and exit as the twinless call, on every door."""
    loop = vrd._Vendor(vrd._captured("pmg-get-missing"), "own", product="pmg",
                       login=(status, b'{"message":"' + MARK.encode() + b' 7f3a\\n","data":null}'))
    got: dict[str, tuple[str, Any, bytes, dict[str, Any]]] = {}
    try:
        for door in DOORS:
            (tmp_path / door).mkdir()
            text, code, raw = _door(door, _env(loop, tmp_path / door), monkeypatch, TWIN)
            rows = [json.loads(x) for x in open(tmp_path / door / "audit.log", encoding="utf-8") if x.strip()]
            got[door] = (text, code, raw, [r for r in rows if r.get("action") == "refuse"][-1]["detail"])
    finally:
        loop.close()
    everything = {d: g[0] for d, g in got.items()}
    for door, (text, code, raw, refused) in got.items():
        assert "undo unavailable" not in text and "the vendor answered" not in text, everything
        assert "unreachable" not in text and "did not complete" not in text, everything
        assert f"the vendor refused the login with HTTP {status}" in text, everything
        assert "the call was not sent" in text, everything
        assert MARK.encode() not in raw and b"vendor_error" not in raw, (door, raw[-400:])
        if door == "shell":
            assert code == 4, (code, text)                                  # as the twinless call: the vendor's
        if door == "rest":
            assert code == 502, (code, text)
        assert refused["needs"] == "undo" and refused["status"] == status, refused
        assert refused["reason"].startswith(f"the vendor refused the login with HTTP {status}"), refused
    assert loop.writes == 0 and loop.reads == 0          # neither the read-back nor the write reached the vendor
    said = {door: _sentence(g[0]) for door, g in got.items()}
    assert len(set(said.values())) == 1, said
