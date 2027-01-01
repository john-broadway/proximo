"""The vendor answers an error status: every door hands the caller the vendor's own reason, and the same facts.

The vendor's answers are the real ones, captured whole from the four products (tests/data/vendor_errors: the
status line and the body, byte for byte). PVE and PMG answer JSON with a `message` and, for a parameter, an
`errors` object. PBS and PDM answer plain text under a JSON content type. The loopback vendor sends each one's
exact status line and body.

Each answer is checked twice:
- on its own product's wire (`wire.client(product, remote).call`, pmg through its ticket login), for the
  reason and the facts;
- on the five doors, replayed by a pve vendor: a GET answer to a read, a POST or PUT answer to a confirmed PUT. The
  shell and the stdio door are real subprocesses. MCP over HTTP, REST and A2A are in process.

What every door holds:
- the vendor's `message` (or its plain text), and each `errors` entry by its parameter name;
- the facts a program reads under the word `vendor_error`: `ran` false, `status`, `message`, `errors`.

A hidden character the vendor sent comes out as its escape. For a body that cannot be read, the door says so, with
its status, and says that the call did not run. A login's body is never echoed.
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
from pathlib import Path
from typing import Any

import httpx
import pytest

import test_a_deep_answer_is_answered_on_every_door as deep
import test_a_rollback_takes_a_safety_snapshot_first as rollback
import test_hidden_characters_in_vendor_data as thc
import test_safety_holds_at_every_door as seam
import test_the_library_exits_escape_hidden_characters as lib
import test_the_stdio_door_escapes_hidden_characters as sd
from conftest import DOOR_WAIT_SECONDS

vendor = thc.vendor
remote_of = rollback.remote_of
DATA = Path(__file__).parent.parent / "data" / "vendor_errors"
CAPTURED = sorted(p.name[: -len(".1.meta.json")] for p in DATA.glob("*.1.meta.json"))
DOORS = ["shell", "mcp-stdio", "mcp-http", "rest", "a2a"]
NEVER = ("HTTPStatusError", "For more information", "Client error", "Server error", "not known", "unconfigured",
         "not configured")


def _captured(name: str) -> dict[str, Any]:
    meta = json.loads((DATA / f"{name}.1.meta.json").read_text(encoding="utf-8"))
    body = (DATA / f"{name}.1.body").read_bytes()
    assert len(body) == meta["body_bytes"], name
    return {**meta, "body": body}


def _expected(answer: dict[str, Any]) -> tuple[Any, dict[str, str]]:
    """(the vendor's message, its errors by parameter), read from the captured body as the vendor wrote it."""
    text = answer["body"].decode("utf-8")
    try:
        parsed = json.loads(text)
    except ValueError:
        return text, {}
    return parsed["message"], parsed.get("errors") or {}


def test_eleven_answers_from_four_products_are_held():
    assert len(CAPTURED) == 11, CAPTURED
    assert {n.split("-", 1)[0] for n in CAPTURED} == {"pve", "pbs", "pmg", "pdm"}


# --- the loopback vendor ---------------------------------------------------------------------------------------------

class _Vendor:
    """A vendor on loopback. `answer` (status, reason phrase, content type, body) goes to the call `at` names: "read"
    (the GET of the status), "put" (the PUT of the config), or "readback" (the GET of the config, taken before the
    PUT). Every other call is answered 200 plainly. `cut` promises 100 bytes more than it sends, then closes."""

    def __init__(self, answer: dict[str, Any], at: str, *, cut: bool = False, product: str = "pve",
                 login: tuple[int, bytes] | None = None):
        self.answer, self.at, self.cut, self.writes, self.reads = answer, at, cut, 0, 0
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"          # the vendor's own status line: HTTP/1.1, its reason phrase

            def _send(self, status: int, reason: str, ctype: str, body: bytes, cut: bool = False) -> None:
                self.send_response(status, reason)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body) + (100 if cut else 0)))
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
                self.close_connection = cut

            def _plain(self) -> None:
                self._send(200, "OK", "application/json;charset=UTF-8", b'{"data": {"description": "old"}}')

            def _vendor(self) -> None:
                a = outer.answer
                self._send(a["status"], a["reason_phrase"], a["content_type"], a["body"], outer.cut)

            def do_GET(self):
                outer.reads += 1
                at_status = self.path.split("?")[0].endswith("/status")
                at_config = self.path.split("?")[0].endswith("/config")
                if (outer.at == "read" and at_status) or (outer.at == "readback" and at_config) or (
                        outer.at == "own" and self.path.split("?")[0].endswith(outer.answer["path"])):
                    self._vendor()
                else:
                    self._plain()

            def _write(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                if self.path.endswith("/access/ticket"):
                    if login is not None:
                        self._send(login[0], "Unauthorized", "application/json;charset=UTF-8", login[1])
                        return
                    ticket = b'{"data": {"ticket": "PMG:test@pmg:00000000::c2ln", "CSRFPreventionToken": "00:c3Jm"}}'
                    self._send(200, "OK", "application/json;charset=UTF-8", ticket)
                    return
                outer.writes += 1
                if outer.at in ("put", "own"):
                    self._vendor()
                else:
                    self._send(200, "OK", "application/json;charset=UTF-8", b'{"data": null}')

            do_PUT = do_POST = _write

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}" + ("" if product == "pdm" else "/api2/json")

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


def _remote(loop: _Vendor, product: str, tmp_path) -> Any:
    from proximo.vendor import wire
    secret = tmp_path / f"{product}-secret"
    secret.write_text("test@pmg\nnot-a-real-password" if product == "pmg" else deep.TOKEN)
    secret.chmod(0o600)
    return wire.Remote(product, loop.url, str(secret), credential=product == "pmg")


# --- each answer on its own product's wire -----------------------------------------------------------------------

@pytest.mark.parametrize("name", CAPTURED)
def test_each_products_answer_is_read_on_its_own_wire(name, tmp_path):
    from proximo.vendor import wire
    answer = _captured(name)
    product = name.split("-", 1)[0]
    loop = _Vendor(answer, "own", product=product)
    try:
        with pytest.raises(httpx.HTTPStatusError) as caught:
            wire.client(product, _remote(loop, product, tmp_path)).call(answer["method"], answer["path"], {})
    finally:
        loop.close()
    message, errors = _expected(answer)
    assert wire.vendor_said(caught.value) == {"ran": False, "status": answer["status"], "message": message,
                                              "errors": errors}
    said = wire.vendor_words(caught.value)
    assert said is not None and said.startswith(f"the vendor answered HTTP {answer['status']}: "), said
    assert message.strip() in said, said
    for param, why in errors.items():
        assert f"{param}: {why.strip()}" in said, said
    assert caught.value.response.status_code == answer["status"]


# --- the five doors ----------------------------------------------------------------------------------------------

def _tool(kind: str) -> tuple[str, dict[str, Any]]:
    """The tool call, on the remote `lab/pve` of the default estate."""
    tool, args = deep.TOOL["read" if kind == "read" else "put"]
    return tool, {**{k: v for k, v in args.items() if k != "plane"}, "remote": "pve"}


def _env(loop: _Vendor, tmp_path) -> dict[str, str]:
    """The environment of a door in a subprocess: the sites file of this test and a ledger of its own. In that file
    `lab/pve` is at the loopback vendor. Its own pair arms it: a served token with the bytes of its arm source."""
    import tomllib

    from conftest import sites_toml
    token, arm = tmp_path / "sub-token", tmp_path / "sub-arm"
    for f in (token, arm):
        f.write_text(deep.TOKEN)
        f.chmod(0o600)
    tables = tomllib.loads(Path(os.environ["PROXIMO_SITES"]).read_text(encoding="utf-8"))["sites"]
    tables["lab"]["pve"].update(base_url=loop.url, token_path=str(token), arm_source=str(arm))
    sites = tmp_path / "sub-sites.toml"
    sites.write_text(sites_toml(tables), encoding="utf-8")
    sites.chmod(0o600)
    env = {k: v for k, v in os.environ.items() if not k.startswith("PROXIMO_") or k == "PROXIMO_ENV_FILE"}
    env.update(PROXIMO_SITES=str(sites), PROXIMO_LEDGER_LOG=str(tmp_path / "sub-audit.log"))
    return env


def _first_line(text: str) -> tuple[dict[str, Any] | None, str]:
    """(the facts of an MCP error text's fixed first line, the sentence after it); (None, text) when it has none."""
    first, _, rest = text.partition("\n")
    word, _, facts = first.partition(" ")
    if word != "vendor_error" or not rest:
        return None, text
    return {"code": word, **json.loads(facts)}, rest


def _door(door: str, kind: str, loop: _Vendor, tmp_path) -> dict[str, Any]:
    """What `door` hands the caller for this call: `said` (its text), `facts` (the structured copy, or None), `exit`
    (the shell's exit code or REST's status), `raw` (the bytes the client received)."""
    tool, args = _tool(kind)
    if door == "shell":
        env = _env(loop, tmp_path)
        if kind == "read":
            p = subprocess.run([sys.executable, "-m", "proximo.doors.shell", "GET", "/nodes/pve1/status",
                                "--remote", "pve"],
                               env=env, capture_output=True, timeout=DOOR_WAIT_SECONDS)
        else:
            p = subprocess.run([sys.executable, "-m", "proximo.doors.shell", "PUT",
                                "/nodes/pve1/qemu/101/config", "description=new", "--confirm", "--wait", "0",
                                "--remote", "pve"],
                               env=env, capture_output=True, timeout=DOOR_WAIT_SECONDS)
        out = p.stdout.decode()
        return {"said": p.stderr.decode(errors="replace"), "facts": json.loads(out) if out.strip() else None,
                "exit": p.returncode, "raw": p.stdout + p.stderr, "ledger": env["PROXIMO_LEDGER_LOG"]}
    if door == "mcp-stdio":
        env = _env(loop, tmp_path)
        client = sd._Client(env)
        try:
            client.send({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                         "params": {"name": tool, "arguments": args}})
            while "id" not in (frame := json.loads(raw := client.line())):
                pass
        finally:
            client.close()
        result = frame["result"]
        assert result.get("isError"), result
        facts, said = _first_line(result["content"][0]["text"])
        return {"said": said, "facts": facts, "exit": None, "raw": raw, "ledger": env["PROXIMO_LEDGER_LOG"]}
    if door == "mcp-http":
        r = asyncio.run(lib._mcp_post(lib.MODES["json"], tool, args))
        result = json.loads(r.text)["result"]
        assert result.get("isError"), result
        facts, said = _first_line(result["content"][0]["text"])
        return {"said": said, "facts": facts, "exit": None, "raw": r.content,
                "ledger": os.environ["PROXIMO_LEDGER_LOG"]}
    if door == "rest":
        from proximo.doors import rest as http
        status, text = asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER), f"/tools/{tool}", args))
        body = json.loads(text)
        facts = {k: v for k, v in body.items() if k != "error"} if "code" in body else None
        return {"said": body["error"], "facts": facts, "exit": status, "raw": text.encode(),
                "ledger": os.environ["PROXIMO_LEDGER_LOG"]}
    from proximo.doors import a2a as a2a
    message = {"jsonrpc": "2.0", "id": "reason", "method": "SendMessage",
               "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                      "parts": [{"data": {"tool": tool, "params": args}}]}}}
    r = asyncio.run(lib._a2a_post(a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER), message))
    task = r.json()["result"]["task"]
    assert task["status"]["state"] == "TASK_STATE_FAILED", task
    parts = task["status"]["message"]["parts"]
    # the facts: a data part, or, when a Struct cannot carry them whole, the same facts as JSON text
    facts = (parts[1]["data"] if "data" in parts[1] else json.loads(parts[1]["text"])) if len(parts) > 1 else None
    return {"said": parts[0]["text"], "facts": facts, "exit": None, "raw": r.content,
            "ledger": os.environ["PROXIMO_LEDGER_LOG"]}


#: what each door's exit says for a vendor's error status: the shell 4; REST the caller's own 400 when the vendor
#: said 400 (the request was bad), else 502 (see `_exit_for`)
EXIT = {"shell": 4, "rest": 502}


def _exit_for(door: str, status: int) -> int:
    return 400 if door == "rest" and status == 400 else EXIT[door]


@pytest.fixture
def loopback(vendor, tmp_path):
    """Start a loopback vendor for one answer and point the in-process doors' vendor at it."""
    from proximo.vendor import wire
    started: list[_Vendor] = []

    def start(answer: dict[str, Any], at: str, **kw: Any) -> _Vendor:
        loop = _Vendor(answer, at, **kw)
        started.append(loop)
        token = tmp_path / "loop-token"
        token.write_text(deep.TOKEN)
        token.chmod(0o600)
        vendor.call = wire.client("pve", wire.Remote("pve", loop.url, str(token))).call
        return loop
    yield start
    for loop in started:
        loop.close()


def _error_rows(path: str) -> list[dict[str, Any]]:
    rows = [json.loads(x) for x in open(path, encoding="utf-8") if x.strip()]
    return [r for r in rows if r.get("action") == "error"]


#: The rule that PVE publishes for the PUT of a guest's config, which each captured refusal of a write answers here.
CONFIG_RULE = ("one of VM.Config.Disk, VM.Config.CDROM, VM.Config.CPU, VM.Config.Memory, VM.Config.Network, "
               "VM.Config.HWType, VM.Config.Options, VM.Config.Cloudinit on /vms/101")


@pytest.mark.parametrize("door", DOORS)
@pytest.mark.parametrize("name", CAPTURED)
def test_every_door_hands_the_vendors_reason(name, door, loopback, tmp_path):
    answer = _captured(name)
    kind = "read" if answer["method"] == "GET" else "put"
    loop = loopback(answer, kind)
    got = _door(door, kind, loop, tmp_path)
    message, errors = _expected(answer)
    said = got["said"]
    assert not any(w in said for w in NEVER), said
    assert f"the vendor answered HTTP {answer['status']}: " in said, said
    assert message.strip() in said, said
    for param, why in errors.items():
        assert f"{param}: {why.strip()}" in said, said
    # a 403 that names no grant also carries the rule that Proxmox publishes for the call, on every door
    rule = {"permissions": CONFIG_RULE} if name in ("pve-post-outside-scope", "pbs-put-outside-scope") else {}
    assert got["facts"] == {"code": "vendor_error", "ran": False, "status": answer["status"], "message": message,
                            "errors": errors, **rule}, got["facts"]
    assert (f"(Proxmox publishes this rule for the call: {CONFIG_RULE})" in said) == bool(rule), said
    if door in EXIT:
        assert got["exit"] == _exit_for(door, answer["status"]), (got["exit"], said)
    assert loop.writes == (kind == "put")
    # the ledger's facts: the error row names the type, the status, and that the vendor answered
    row = _error_rows(got["ledger"])[-1]["detail"]
    assert row["error"] == "HTTPStatusError" and row["status"] == answer["status"], row
    if kind == "put":
        assert row["delivery"] == "answered", row


def _sentence(said: str) -> str:
    """The vendor's reason as a door says it: from "the vendor answered HTTP" to the end of the line."""
    return said[said.index("the vendor answered HTTP"):].splitlines()[0].strip()


@pytest.mark.parametrize("name", ["pve-put-oversize", "pbs-put-oversize"])
def test_the_five_doors_give_the_same_facts_and_the_same_reason(name, loopback, tmp_path):
    answer = _captured(name)
    loop = loopback(answer, "put")
    got = {}
    for door in DOORS:
        (tmp_path / door).mkdir()
        got[door] = _door(door, "put", loop, tmp_path / door)
    facts = {door: g["facts"] for door, g in got.items()}
    # Equal as values: A2A's data part is a protobuf Struct, and every number that it carries is a double. So the
    # status arrives as 400.0, the same number.
    assert all(f == facts["shell"] for f in facts.values()), facts
    assert all(set(f) == {"code", "ran", "status", "message", "errors"} for f in facts.values()), facts
    reasons = {door: _sentence(g["said"]) for door, g in got.items()}
    assert len(set(reasons.values())) == 1, reasons


# --- hidden characters -------------------------------------------------------------------------------------------

HIDDEN_JSON = {"status": 400, "reason_phrase": "Parameter verification failed.",
               "content_type": "application/json;charset=UTF-8", "method": "PUT",
               "body": b'{"message":"bad \\u202e\\u001b[31m value\\n","data":null,'
                       b'"errors":{"description":"it \\u202e holds \\u001b[0m this"}}'}
HIDDEN_TEXT = {"status": 400, "reason_phrase": "Bad Request", "content_type": "application/json;charset=UTF-8",
               "method": "PUT",
               "body": "parameter verification failed - 'comment': a \u202e b \x1b[31m c".encode()}


@pytest.mark.parametrize("door", DOORS)
@pytest.mark.parametrize("answer", [HIDDEN_JSON, HIDDEN_TEXT], ids=["json", "plain"])
def test_a_hidden_character_in_the_reason_comes_out_escaped(answer, door, loopback, tmp_path):
    loop = loopback(answer, "put")
    got = _door(door, "put", loop, tmp_path)
    for raw in ("\u202e".encode(), b"\x1b"):
        assert raw not in got["raw"], (raw, got["raw"][:600])
    assert "\\u202e" in got["said"] and "\\x1b" in got["said"], got["said"]
    message, errors = _expected(answer)
    assert got["facts"] == {"code": "vendor_error", "ran": False, "status": 400, "message": message,
                            "errors": errors}, got["facts"]


LONE = {"status": 400, "reason_phrase": "Bad Request", "content_type": "application/json;charset=UTF-8",
        "method": "PUT", "body": b'{"message":"a \\ud800 b\\n","data":null}'}


@pytest.mark.parametrize("door", DOORS)
def test_a_lone_surrogate_in_the_reason_is_said_escaped(door, loopback, tmp_path):
    loop = loopback(LONE, "put")
    got = _door(door, "put", loop, tmp_path)
    assert "the vendor answered HTTP 400: a \\ud800 b" in got["said"], got["said"]
    assert got["facts"] == {"code": "vendor_error", "ran": False, "status": 400, "message": "a \ud800 b\n",
                            "errors": {}}, got["facts"]


#: the secret half of the token every loopback door reads (`deep.TOKEN`), registered when it is read
SECRET = deep.TOKEN.split("=", 1)[1]
WORDS = {"status": 400, "reason_phrase": "Parameter verification failed.",
         "content_type": "application/json;charset=UTF-8", "method": "PUT",
         "body": json.dumps({"message": f"reach 192.0.2.3 at https://example.invalid/x  two\ninner {SECRET}\n",
                             "data": None, "errors": {"net0": "bridge 192.0.2.3  down\n"}}).encode()}


@pytest.mark.parametrize("door", DOORS)
def test_the_sentence_holds_the_vendors_words_as_the_vendor_wrote_them(door, loopback, tmp_path):
    """The vendor's text is not edited. Its address, its URL and its two spaces stand. Its newline is shown as its
    escape, and nothing is stripped. Only a secret (a registered one, a URL's password) is redacted, in the sentence
    and in the facts alike."""
    loop = loopback(WORDS, "put")
    got = _door(door, "put", loop, tmp_path)
    said = got["said"]
    assert ("the vendor answered HTTP 400: reach 192.0.2.3 at https://example.invalid/x  two\\ninner <redacted>\\n"
            " (net0: bridge 192.0.2.3  down\\n)") in said, said
    for edited in (b"<addr>", b"<url>", SECRET.encode()):
        assert edited not in got["raw"], (edited, got["raw"][:600])
    assert got["facts"] == {"code": "vendor_error", "ran": False, "status": 400,
                            "message": "reach 192.0.2.3 at https://example.invalid/x  two\ninner <redacted>\n",
                            "errors": {"net0": "bridge 192.0.2.3  down\n"}}, got["facts"]


# --- a body that cannot be read ----------------------------------------------------------------------------------

@pytest.mark.parametrize("door", DOORS)
@pytest.mark.parametrize("kind", ["read", "put"])
@pytest.mark.parametrize("body", ["cut", "empty", "not-text"])
def test_a_reason_that_cannot_be_read_still_says_did_not_run(body, kind, door, loopback, tmp_path):
    answer = {**_captured("pve-put-oversize"), "method": "GET" if kind == "read" else "PUT"}
    if body == "empty":
        answer.update(body=b"", reason_phrase="Bad Request")   # the words of every 400: no reason of the vendor
    if body == "not-text":
        answer["body"] = b"\xff\xfe parameter \x80 verification"
    loop = loopback(answer, kind, cut=body == "cut")
    got = _door(door, kind, loop, tmp_path)
    said = got["said"]
    assert not any(w in said for w in NEVER + ("no answer", "the call ran")), said
    assert "the vendor answered HTTP 400 and its reason could not be read" in said, said
    facts = got["facts"]
    assert facts is not None and facts["code"] == "vendor_error" and facts["ran"] is False, facts
    assert facts["status"] == 400 and facts["message"] is None and facts["errors"] == {}, facts
    assert isinstance(facts["unread"], str) and facts["unread"], facts
    if door in EXIT:
        assert got["exit"] == _exit_for(door, answer["status"]), (got["exit"], said)
    assert loop.writes == (kind == "put")
    row = _error_rows(got["ledger"])[-1]["detail"]
    assert row["status"] == 400, row
    if kind == "put":
        assert row["delivery"] == "answered", row


@pytest.mark.parametrize("door", DOORS)
@pytest.mark.parametrize("status,reason", [(401, "invalid token value!"), (403, "Permission check failed")])
def test_a_reason_in_the_status_line_reaches_every_door(status, reason, door, loopback, tmp_path):
    """PVE refuses a token before it reads the call: the reason is in the status line and the body is empty
    (`PVE::APIServer::AnyEvent`, PVE 9.2)."""
    loop = loopback({"status": status, "reason_phrase": reason, "content_type": "text/plain", "body": b""}, "read")
    got = _door(door, "read", loop, tmp_path)
    assert f"the vendor answered HTTP {status}: {reason}" in got["said"], got["said"]
    assert "could not be read" not in got["said"], got["said"]
    facts = got["facts"]
    assert facts["message"] == reason and "unread" not in facts and facts["ran"] is False, facts


def _reason_of(extensions: dict[str, Any], body: bytes = b"") -> dict[str, Any]:
    import httpx

    from proximo.vendor import wire
    return wire._vendor_reason(httpx.Response(401, content=body, extensions=extensions))


def test_the_status_line_gives_a_reason_only_when_the_vendor_wrote_one():
    for none in ({}, {"reason_phrase": b""}, {"reason_phrase": b"  "}, {"reason_phrase": b"Unauthorized"},
                 {"reason_phrase": b"UNAUTHORIZED"}, {"reason_phrase": b"\xff\xfe"}):
        said = _reason_of(none)
        assert said["message"] is None and said["unread"] == "its body was empty", (none, said)
    assert _reason_of({"reason_phrase": "kein g\u00fcltiges Token".encode()})["message"] == "kein g\u00fcltiges Token"
    assert _reason_of({"reason_phrase": b"in the line"}, b"in the body")["message"] == "in the body"


def test_a_secret_in_the_status_line_is_redacted():
    from proximo import secret_file
    secret_file.register_secret("s3cret-value-of-a-token")
    said = _reason_of({"reason_phrase": b"no such token s3cret-value-of-a-token"})
    assert "s3cret" not in said["message"] and said["message"].startswith("no such token"), said


# --- the read taken before a write -------------------------------------------------------------------------------

#: what each door's exit says when the read-back fails: a refusal, nothing run (the shell 2, REST 502)
REFUSED = {"shell": 2, "rest": 502}


@pytest.mark.parametrize("door", DOORS)
def test_the_read_before_a_write_carries_the_vendors_reason(door, loopback, tmp_path):
    answer = _captured("pve-get-missing")
    loop = loopback(answer, "readback")
    got = _door(door, "put", loop, tmp_path)
    said = got["said"]
    message, _ = _expected(answer)
    assert "undo unavailable" in said and "the mutation was not run" in said, said
    assert "the vendor answered HTTP 500: " + message.strip() in said, said
    assert got["facts"] == {"code": "vendor_error", "ran": False, "status": 500, "message": message,
                            "errors": {}}, got["facts"]
    if door in REFUSED:
        assert got["exit"] == REFUSED[door], (got["exit"], said)
    assert loop.writes == 0
    rows = [json.loads(x) for x in open(got["ledger"], encoding="utf-8") if x.strip()]
    refusal = [r for r in rows if r.get("action") == "refuse"][-1]["detail"]
    assert refusal["status"] == 500 and message.strip() in refusal["reason"], refusal


def test_the_ledgers_copy_of_that_refusal_holds_no_hidden_character_raw(loopback, tmp_path):
    """The refusal's `reason` in the ledger is the vendor's text as the receipt keeps it: a hidden character written as
    its escape, its words whole."""
    loop = loopback({**HIDDEN_TEXT, "method": "GET", "status": 500}, "readback")
    got = _door("shell", "put", loop, tmp_path)
    assert got["exit"] == 2, got["said"]
    raw = open(got["ledger"], "rb").read()
    assert "\u202e".encode() not in raw and b"\x1b" not in raw
    rows = [json.loads(x) for x in raw.decode().splitlines() if x.strip()]
    reason = [r for r in rows if r.get("action") == "refuse"][-1]["detail"]["reason"]
    assert "a \\u202e b \\x1b[31m c" in reason, reason


# --- a rollback's safety snapshot ------------------------------------------------------------------------------

class _Refusing(rollback.Api):
    """The rollback's vendor. `rollback.Api` answers every call but the POST that ends in `refuse_on`. That POST goes
    over the real wire to a loopback vendor that answers with a captured error status."""

    def __init__(self, loop_call: Any, refuse_on: str):
        super().__init__()
        self.loop_call, self.refuse_on = loop_call, refuse_on

    def call(self, method, path, params=None):
        if method == "POST" and path.endswith(self.refuse_on):
            self.calls.append((method, path, dict(params or {})))
            return self.loop_call(method, path, params)
        return super().call(method, path, params)


def _refused_rollback(refuse_on: str, remote_of, monkeypatch, tmp_path) -> tuple[str, list[dict[str, Any]]]:
    """(what the engine raised, the ledger's rows) for a pve qemu rollback whose `refuse_on` POST the vendor refused
    with the captured `pve-post-outside-scope` answer (403, `Permission check failed`)."""
    from proximo.core import engine
    from proximo.errors import ProximoError
    from proximo.vendor import wire
    loop = _Vendor(_captured("pve-post-outside-scope"), "put")
    token = tmp_path / "loop-token"
    token.write_text(deep.TOKEN)
    token.chmod(0o600)
    api = _Refusing(wire.client("pve", wire.Remote("pve", loop.url, str(token))).call, refuse_on)
    monkeypatch.setattr(engine, "_client", lambda product, c: api)
    try:
        with pytest.raises(ProximoError) as caught:
            rollback._rollback(remote_of, "pve", "qemu", rollback.GUESTS[0][4])
    finally:
        loop.close()
    return str(caught.value), rollback._rows()


#: the vendor's reason for the captured 403, as every door's sentence holds it (its newline shown as its escape)
FORBIDDEN = "the vendor answered HTTP 403: Permission check failed\\n"


def test_a_safety_snapshot_the_vendor_refuses_says_the_vendors_reason(remote_of, monkeypatch, tmp_path):
    said, rows = _refused_rollback("/snapshot", remote_of, monkeypatch, tmp_path)
    assert "undo unavailable: the snapshot before this rollback did not land" in said, said
    assert FORBIDDEN in said and "HTTPStatusError" not in said, said
    reason = [r for r in rows if r["action"] == "refuse"][-1]["detail"]["reason"]
    assert FORBIDDEN in reason, reason


def test_a_rollback_the_vendor_refuses_after_its_snapshot_says_the_vendors_reason(
        remote_of, monkeypatch, tmp_path):
    said, _ = _refused_rollback("/rollback", remote_of, monkeypatch, tmp_path)
    assert "failed after its safety snapshot" in said and "still on the guest" in said, said
    assert FORBIDDEN in said and "HTTPStatusError" not in said, said


# --- a login's body ----------------------------------------------------------------------------------------------

LOGIN_BODY = b'{"message":"login-body-marker 7f3a\\n","data":null}'


def test_a_pmg_login_failure_does_not_echo_its_body(tmp_path):
    from proximo.vendor import wire
    loop = _Vendor(_captured("pmg-get-missing"), "own", product="pmg", login=(401, LOGIN_BODY))
    try:
        with pytest.raises(httpx.HTTPStatusError) as caught:
            wire.client("pmg", _remote(loop, "pmg", tmp_path)).call("GET", "/config/domains/nosuch.invalid", {})
    finally:
        loop.close()
    assert "login-body-marker" not in str(caught.value)
    assert wire.vendor_said(caught.value) is None and wire.vendor_words(caught.value) is None


def test_a_ticket_login_failure_does_not_echo_its_body(tmp_path):
    from proximo.vendor import wire
    loop = _Vendor(_captured("pve-get-missing"), "own", login=(401, LOGIN_BODY))
    try:
        with pytest.raises(httpx.HTTPStatusError) as caught:
            wire.ticket_login(_remote(loop, "pve", tmp_path), "test@pam", "not-a-real-password")
    finally:
        loop.close()
    assert "login-body-marker" not in str(caught.value)
    assert wire.vendor_said(caught.value) is None and wire.vendor_words(caught.value) is None


def test_the_shell_does_not_echo_a_pmg_login_body(tmp_path, estate):
    loop = _Vendor(_captured("pmg-get-missing"), "own", product="pmg", login=(401, LOGIN_BODY))
    try:
        cred = tmp_path / "pmg-cred"
        cred.write_text("test@pmg\nnot-a-real-password")
        cred.chmod(0o600)
        estate.change("pmg", base_url=loop.url, credential_path=str(cred))
        env = {k: v for k, v in os.environ.items()
               if not k.startswith("PROXIMO_") or k in ("PROXIMO_ENV_FILE", "PROXIMO_SITES")}
        env.update(PROXIMO_LEDGER_LOG=str(tmp_path / "audit.log"))
        p = subprocess.run([sys.executable, "-m", "proximo.doors.shell", "GET",
                            "/config/domains/nosuch.invalid", "--remote", "pmg"],
                           env=env, capture_output=True, timeout=DOOR_WAIT_SECONDS)
    finally:
        loop.close()
    assert p.returncode == 4, p.stderr[-400:]
    assert b"the vendor refused the login with HTTP 401" in p.stderr, p.stderr[-400:]
    assert b"login-body-marker" not in p.stdout + p.stderr
    assert b"vendor_error" not in p.stdout
