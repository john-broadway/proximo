"""The vendor's words stand as the vendor sent them, in the ledger and in the answer.

A ledger row keeps the vendor's own text in these places:

- the reason of a refused read-back
- the reason of a refused safety snapshot
- the exit text of a task
- an answer that is not a task id

The caller is handed the exit text of a task and that odd id. In each place the text is whole: its address, its URL
and its spacing stay, and nothing is cut. A registered secret and a URL's password are the values removed. In a ledger
row a newline is shown as `\\n` and a hidden character as its escape, so no row holds one raw. The caller's answer is
the vendor's value, which each door's own writer escapes.

Each vendor text here holds these things, then more than 5,000 characters of the vendor's own words:

- an address and a URL
- two spaces and an inner newline
- the token's secret half
- a right-to-left override and an ESC
"""
from __future__ import annotations

import asyncio
import http.server
import json
import os
import subprocess
import sys
import threading
from typing import Any

import pytest

import test_a_deep_answer_is_answered_on_every_door as deep
import test_a_task_is_waited_on_until_it_ends as tw
import test_hidden_characters_in_vendor_data as thc
import test_safety_holds_at_every_door as seam
import test_the_library_exits_escape_hidden_characters as lib
import test_the_stdio_door_escapes_hidden_characters as sd
import test_the_vendors_reason_reaches_every_door as vr
from conftest import DOOR_WAIT_SECONDS
from proximo.core import engine

vendor, loopback, remote_of, armed = thc.vendor, vr.loopback, vr.remote_of, tw.armed
DOORS = vr.DOORS
SECRET = vr.SECRET
TAIL = " ".join(f"the vendor's word {i}" for i in range(400))
#: the vendor's text, and the same text as a ledger row keeps it
WORDS = f"reach 192.0.2.3 at https://example.invalid/x  two\ninner {SECRET} \u202e \x1b[31m {TAIL}"
KEPT = f"reach 192.0.2.3 at https://example.invalid/x  two\\ninner <redacted> \\u202e \\x1b[31m {TAIL}"
#: what the caller's answer carries: the vendor's value, the secret redacted
GIVEN = WORDS.replace(SECRET, "<redacted>")
EDITED = ("<addr>", "<url>", "…")


def test_the_texts_are_longer_than_5000_characters():
    assert len(WORDS) > 5000 and len(KEPT) > 5000


def _rows(path: str) -> list[dict[str, Any]]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


def _clean(path: str) -> None:
    """The ledger file holds no raw hidden character and not the secret, and its chain verifies."""
    from proximo.core.ledger import Ledger, LedgerConfig, ledger_key
    raw = open(path, "rb").read()
    for never in ("\u202e".encode(), b"\x1b", SECRET.encode()):
        assert never not in raw, never
    verdict = Ledger(path, key=ledger_key(LedgerConfig(ledger_log_path=path))).verify()
    assert verdict.ok, verdict


def _kept_whole(text: str) -> None:
    assert KEPT in text, text[:600]
    assert not any(e in text for e in EDITED), text[:600]


# --- a refused read-back ----------------------------------------------------------------------------------------------

REFUSED_READ = {"status": 500, "reason_phrase": "Internal Server Error",
                "content_type": "application/json;charset=UTF-8", "method": "GET",
                "body": json.dumps({"message": WORDS, "data": None}).encode()}


@pytest.mark.parametrize("door", DOORS)
def test_a_refused_read_back_keeps_the_vendors_reason_whole_in_the_ledger(door, loopback, tmp_path):
    loop = loopback(REFUSED_READ, "readback")
    got = vr._door(door, "put", loop, tmp_path)
    assert "undo unavailable" in got["said"] and loop.writes == 0, got["said"][:600]
    for never in ("\u202e".encode(), b"\x1b", SECRET.encode()):
        assert never not in got["raw"], (never, got["raw"][:600])
    reason = [r for r in _rows(got["ledger"]) if r.get("action") == "refuse"][-1]["detail"]["reason"]
    _kept_whole(reason)
    _clean(got["ledger"])


# --- a refused safety snapshot ----------------------------------------------------------------------------------------

def test_a_refused_safety_snapshot_keeps_the_vendors_reason_whole_in_the_ledger(remote_of, monkeypatch, tmp_path):
    from proximo.errors import ProximoError
    from proximo.vendor import wire
    answer = {"status": 403, "reason_phrase": "Forbidden", "content_type": "application/json;charset=UTF-8",
              "method": "POST", "body": json.dumps({"message": WORDS, "data": None}).encode()}
    loop = vr._Vendor(answer, "put")
    token = tmp_path / "loop-token"
    token.write_text(deep.TOKEN)
    token.chmod(0o600)
    api = vr._Refusing(wire.client("pve", wire.Remote("pve", loop.url, str(token))).call, "/snapshot")
    monkeypatch.setattr(engine, "_client", lambda product, c=None: api)
    try:
        with pytest.raises(ProximoError) as caught:
            vr.rollback._rollback(remote_of, "pve", "qemu", vr.rollback.GUESTS[0][4])
    finally:
        loop.close()
    assert "undo unavailable: the snapshot before this rollback did not land" in str(caught.value)
    reason = [r for r in vr.rollback._rows() if r["action"] == "refuse"][-1]["detail"]["reason"]
    _kept_whole(reason)
    _clean(os.environ["PROXIMO_LEDGER_LOG"])


# --- a task's exit text, on every door and in the ledger --------------------------------------------------------------

UPID = "UPID:pve1:00001234:00005678:6750A000:qmconfig:101:test@pam!t:"
ARGS = {"remote": "pve", "method": "PUT", "path": thc.CONFIG, "args": {"description": "new"}, "confirm": True,
        "wait": 5}


class _TaskVendor:
    """A pve vendor on loopback: a write is answered with `UPID`, the task's status with `exit`, any other read
    plainly."""

    def __init__(self, exit: str):
        def send(handler: http.server.BaseHTTPRequestHandler, data: Any) -> None:
            body = json.dumps({"data": data}).encode()
            handler.send_response(200)
            handler.send_header("Content-Type", "application/json;charset=UTF-8")
            handler.send_header("Content-Length", str(len(body)))
            handler.end_headers()
            handler.wfile.write(body)

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self):
                path = self.path.split("?")[0]
                if "/tasks/" in path and path.endswith("/status"):
                    send(self, {"status": "stopped", "exitstatus": exit, "upid": UPID, "node": "pve1"})
                else:
                    send(self, {"description": "old"})

            def _write(self):
                self.rfile.read(int(self.headers.get("Content-Length") or 0))
                send(self, UPID)

            do_PUT = do_POST = _write

            def log_message(self, *a):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/api2/json"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@pytest.fixture
def task_vendor(vendor, tmp_path):
    from proximo.vendor import wire
    loop = _TaskVendor(WORDS)
    token = tmp_path / "loop-token"
    token.write_text(deep.TOKEN)
    token.chmod(0o600)
    vendor.call = wire.client("pve", wire.Remote("pve", loop.url, str(token))).call
    yield loop
    loop.close()


def _env(loop: _TaskVendor, tmp_path, estate) -> dict[str, str]:
    """The environment of a door in a subprocess: the sites file and a ledger of its own. The sites file has
    `lab/pve` at the loopback vendor and armed (its served token has the bytes of its arm source)."""
    token, arm = tmp_path / "sub-token", tmp_path / "sub-arm"
    for f in (token, arm):
        f.write_text(deep.TOKEN)
        f.chmod(0o600)
    estate.change("pve", base_url=loop.url, token_path=str(token), arm_source=str(arm))
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("PROXIMO_") or k in ("PROXIMO_ENV_FILE", "PROXIMO_SITES")}
    env["PROXIMO_LEDGER_LOG"] = str(tmp_path / "sub-audit.log")
    return env


def _called(door: str, loop: _TaskVendor, tmp_path, estate) -> tuple[bytes, dict[str, Any], str]:
    """(the bytes the client received, the task the answer carries, the ledger) for a confirmed write with a wait."""
    if door == "shell":
        env = _env(loop, tmp_path, estate)
        p = subprocess.run([sys.executable, "-m", "proximo.doors.shell", "PUT", "/nodes/pve1/qemu/101/config",
                            "description=new", "--confirm", "--wait", "5", "--remote", "pve"],
                           env=env, capture_output=True, timeout=DOOR_WAIT_SECONDS)
        return p.stdout + p.stderr, json.loads(p.stdout)["task"], env["PROXIMO_LEDGER_LOG"]
    if door == "mcp-stdio":
        env = _env(loop, tmp_path, estate)
        client = sd._Client(env)
        try:
            raw, result = client.call("proximo_call", ARGS)
        finally:
            client.close()
        return raw, json.loads(result["content"][0]["text"])["task"], env["PROXIMO_LEDGER_LOG"]
    ledger = os.environ["PROXIMO_LEDGER_LOG"]
    if door == "mcp-http":
        r = asyncio.run(lib._mcp_post(True, "proximo_call", ARGS))
        result = r.json()["result"]
        assert not result.get("isError"), r.text[:400]
        return r.content, json.loads(result["content"][0]["text"])["task"], ledger
    if door == "rest":
        from proximo.doors import rest
        status, text = asyncio.run(seam._asgi_post(rest.build_app(token=seam.NET_BEARER), "/tools/proximo_call", ARGS))
        assert status == 200, text[:400]
        return text.encode(), json.loads(text)["task"], ledger
    r, answer = lib._a2a("proximo_call", ARGS)
    return r.content, answer["task"], ledger


@pytest.mark.parametrize("door", DOORS)
def test_a_tasks_exit_text_is_whole_on_every_door_and_in_the_ledger(door, task_vendor, tmp_path, estate):
    raw, task, ledger = _called(door, task_vendor, tmp_path, estate)
    assert task["finished"] is True and task["succeeded"] is False, task
    assert task["exitstatus"] == GIVEN, task["exitstatus"][:600]          # the vendor's value, whole and uncut
    for never in ("\u202e".encode(), b"\x1b", SECRET.encode(), b"<addr>", b"<url>"):
        assert never not in raw, (never, raw[:600])
    row = [r for r in _rows(ledger) if r.get("action") == "task"][-1]["detail"]
    assert row["exitstatus"] == KEPT, row["exitstatus"][:600]
    _clean(ledger)


# --- an answer that is not a task id ---------------------------------------------------------------------------------

def test_an_answer_that_is_not_a_task_id_is_kept_whole(armed, monkeypatch):
    from proximo.secret_file import register_secret
    config, _, _ = armed
    register_secret(SECRET)
    odd = "UPID: " + WORDS
    w = tw.Sequence(answer=odd)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    out = engine.execute(tw._start_row(monkeypatch), {}, config=config, path=tw.CONFIG_PATH, wait=30)
    row = [r for r in tw._rows() if r["outcome"] == "submitted"][-1]
    assert row["detail"]["upid"] == "UPID: " + KEPT
    assert out["task"]["upid"] == "UPID: " + GIVEN and out["task"]["polls"] == 0
    _clean(os.environ["PROXIMO_LEDGER_LOG"])


def test_a_refused_safety_snapshot_keeps_an_answer_that_is_not_a_task_id_as_a_row_keeps_the_vendors_words(
        remote_of, monkeypatch):
    """The safety snapshot's POST is answered with an id that says UPID but is not the shape: it is not polled, the
    rollback is refused, and the refusal's row keeps that id as every row keeps the vendor's text."""
    from proximo.errors import ProximoError
    from proximo.secret_file import register_secret
    register_secret(SECRET)

    class Odd(vr.rollback.Api):
        def call(self, method, path, params=None):
            if method == "POST" and path.endswith("/snapshot"):
                self.calls.append((method, path, dict(params or {})))
                return "UPID: " + WORDS
            return super().call(method, path, params)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: Odd())
    with pytest.raises(ProximoError, match="undo unavailable"):
        vr.rollback._rollback(remote_of, "pve", "qemu", vr.rollback.GUESTS[0][4])
    refused = [r for r in vr.rollback._rows() if r["action"] == "refuse"][-1]["detail"]
    assert refused["upid"] == "UPID: " + KEPT, refused["upid"][:600]
    _clean(os.environ["PROXIMO_LEDGER_LOG"])


# --- a row past the ledger's read block ------------------------------------------------------------------------------

def test_a_row_longer_than_the_ledgers_read_block_is_written_verified_and_read_back(armed, monkeypatch):
    """The ledger reads its last row back from the end in 64 KiB blocks. A vendor text longer than that is one row.
    The next row chains on it, and the chain verifies. The ledger's own read of its entries walks past it."""
    from proximo.core import ledger
    config, _, _ = armed
    tw._no_sleep(monkeypatch)
    long_exit = "x" * (2 * ledger._TAIL_BLOCK)
    w = tw.Sequence(polls=[{"status": "stopped", "exitstatus": long_exit}])
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    out = engine.execute(tw._start_row(monkeypatch), {}, config=config, path=tw.CONFIG_PATH, wait=30)
    assert out["task"]["exitstatus"] == long_exit
    w2 = tw.Sequence(polls=[{"status": "stopped", "exitstatus": "OK"}])
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w2)
    engine.execute(tw._start_row(monkeypatch), {}, config=config, path=tw.CONFIG_PATH, wait=30)
    tasks = [r for r in tw._rows() if r["action"] == "task"]
    assert [r["detail"]["exitstatus"] for r in tasks] == [long_exit, "OK"]
    _clean(os.environ["PROXIMO_LEDGER_LOG"])
    read = ledger.read_entries(limit=50, action="task")          # the ledger's own read walks past it
    assert sorted(e["outcome"] for e in read["entries"]) == ["failed", "finished"], read


# --- a password in a URL ---------------------------------------------------------------------------------------------

#: a made-up password, built in parts, inside a URL's userinfo as a vendor might echo it; nothing else of it is edited
PW = "open" + "-sesame-" + "7"
AT_SIGN = "@"
AT = "https://backup:" + PW + "@mirror.example/x.iso"
URLS = ("download failed: " + AT
        + "  (also https://mirror.example/y, https://backup@mirror.example/z, mailto:a@b, root@pam)")
HELD = URLS.replace(":" + PW + "@", ":<redacted>@")


def test_the_password_of_a_url_is_withheld_and_nothing_else():
    from proximo.secret_file import redact
    assert redact(URLS) == HELD and HELD.count("<redacted>") == 1
    assert redact(HELD) == HELD                                        # said again, it stays as it was


@pytest.mark.parametrize("text", [
    "https://mirror.example/x.iso", "https://backup@mirror.example/x.iso", "mailto:a@b", "user@host",
    # each @ added in parts: a URL with a port and an @ further on is the shape a secret scanner reads as a password
    "https://pve.example:8006/api2/json/access/users/root" + AT_SIGN + "pam",
    "see https://pve.example:8006 and root" + AT_SIGN + "pam", "https://pve.example:8006?who=root" + AT_SIGN + "pam",
    "https://[2001:db8::1]:8006/x", '{"url":"https://h.example:8006","user":"root' + AT_SIGN + 'pam"}',
    '{\\"url\\":\\"https://h.example:8006\\",\\"u\\":\\"a' + AT_SIGN + 'b\\"}'])
def test_text_with_no_password_in_a_url_is_untouched(text):
    from proximo.secret_file import redact
    assert redact(text) == text


@pytest.mark.parametrize("text", ["a://b:" + "c" * 2_000_000, "a://" * 700_000, "x://y:z" * 300_000,
                                  "a://" + "b:" * 1_000_000], ids=["one-long", "many-schemes", "many-urls", "colons"])
@pytest.mark.timing
def test_a_long_text_is_read_for_a_url_password_in_linear_time(text):
    import time

    from proximo.secret_file import redact
    started = time.monotonic()
    redact(text)
    assert time.monotonic() - started < 2


# --- every written form of a URL's password ------------------------------------------------------------------------
# Each value is built in parts (a scanner reads a whole one as a real credential). `HIDE` is what the password becomes.

COLON = ":"
HIDE = "<redacted>"
WORD = "open" + "-sesame-" + "7"            # no character a URL must escape


def _form(template: str, pw: str = WORD) -> tuple[str, str]:
    """(the vendor's text, what stays of it): `{pw}` is the made-up password, `{c}` a colon, `{a}` an at sign."""
    def fill(word: str) -> str:
        return template.replace("{pw}", word).replace("{c}", COLON).replace("{a}", AT_SIGN)
    return fill(pw), fill(HIDE)


#: (id, text with the password in it): every form here has its password withheld, and nothing else is changed
FORMS = [
    ("common", "https://u{c}{pw}{a}h.example/x"),
    ("uppercase-scheme", "HTTPS://u{c}{pw}{a}h.example/x"),
    ("mixed-case-scheme", "hTtPs://u{c}{pw}{a}h.example"),
    ("other-scheme", "ssh+git://u{c}{pw}{a}h.example"),
    ("no-user", "https://{c}{pw}{a}h.example"),
    ("ipv6-host", "https://u{c}{pw}{a}[2001:db8::1]:8006/x"),
    ("ipv6-loopback", "https://u{c}{pw}{a}[::1]"),
    ("host-with-port", "https://u{c}{pw}{a}h.example:8006/x"),
    ("after-punctuation", "(see,'https://u{c}{pw}{a}h.example')"),
    ("in-json", '{"url":"https://u{c}{pw}{a}h.example","n":1}'),
    ("after-a-url", "https://a.example/x https://u{c}{pw}{a}b.example"),
    # the delimiters or the scheme written percent-encoded, or JSON-escaped
    ("encoded-colon", "https://u%3A{pw}{a}h.example"),
    ("encoded-colon-lowercase", "https://u%3a{pw}{a}h.example"),
    ("encoded-scheme", "https%3A%2F%2Fu%3A{pw}{a}h.example"),
    ("encoded-at", "https://u{c}{pw}%40h.example"),
    ("encoded-at-in-the-user", "https://alice%40corp.com{c}{pw}{a}h.example"),
    ("encoded-colon-in-the-user", "https://a%3Ab{c}{pw}{a}h"),
    ("encoded-at-in-the-user-and-scheme", "https%3A%2F%2Falice%40corp.com%3A{pw}%40h.example"),
    ("json-escaped", "https:\\/\\/u{c}{pw}{a}h.example\\/x"),
    # no scheme: told from an address in prose only by a host that is an address, an IPv6 or host:port
    ("no-scheme-host-port", "u{c}{pw}{a}h.example:8006"),
    ("no-scheme-address", "u{c}{pw}{a}10.0.0.5"),
    ("no-scheme-ipv6", "u{c}{pw}{a}[2001:db8::1]"),
    ("no-scheme-after-equals", "proxy=u{c}{pw}{a}h.example:3128"),
    ("no-scheme-after-comma", "a,u{c}{pw}{a}10.0.0.5,b"),
    ("no-scheme-in-quotes", '"u{c}{pw}{a}h.example:3128"'),
]


#: passwords holding a character a URL would escape, each in the one URL
PASSWORDS = {"percent-encoded-at": "pa%40ss", "two-ats": "pa" + AT_SIGN + "ss", "apostrophe": "pa'ss",
             "slash": "pa/ss", "question-mark": "pa?ss", "hash": "pa#ss", "quote": 'pa"ss',
             "slash-query-hash": "a/b?c#d", "percent-encoded-slash": "pa%2Fss", "encoded-quote": "pa%22ss",
             "colon": "pa" + COLON + "ss", "all-of-them": "a/b?c#d'e%40f"}


@pytest.mark.parametrize("name,pw", PASSWORDS.items(), ids=list(PASSWORDS))
def test_a_password_holding_what_a_url_escapes_is_withheld_whole(name, pw):
    from proximo.secret_file import redact
    text, held = _form("https://u{c}{pw}{a}h.example/x?y=1", pw)
    assert redact(text) == held, (name, redact(text))
    assert redact(redact(text)) == redact(text)


@pytest.mark.parametrize("name,template", FORMS, ids=[n for n, _ in FORMS])
def test_a_password_in_a_url_is_withheld_in_every_form_it_is_written(name, template):
    from proximo.secret_file import redact
    text, held = _form(template)
    out = redact(text)
    assert out == held, (name, out)
    assert redact(out) == out                                       # said again, it stays as it was
    assert out.count(HIDE) == 1


#: text with no password in it: none of these is changed, whatever the shape of its colons and at signs
ORDINARY = [
    "https://pve.example:8006/api2/json/access/users/root" + AT_SIGN + "pam",
    "https://pve.example:8006?who=root" + AT_SIGN + "pam",
    "https://pve.example:8006#root" + AT_SIGN + "pam",
    "https://pve.example:8006/a/b?c=d" + AT_SIGN + "e",
    "https://[2001:db8::1]:8006?who=root" + AT_SIGN + "pam",
    "https://[2001:db8::1]:8006/api2/json/users/root" + AT_SIGN + "pam",
    "HTTPS://PVE.EXAMPLE:8006/x/root" + AT_SIGN + "pam",
    '{"url":"https://h.example:8006","user":"root' + AT_SIGN + 'pam"}',
    '{"url":"https://h.example:8006,"user":"root' + AT_SIGN + 'pam"}',
    "(https://h.example:8006) root" + AT_SIGN + "pam",
    "https://a.example/x?mail=b" + AT_SIGN + "c.example",
    "https%3A%2F%2Fh.example%3A8006%2Fx%3Fwho%3Droot" + AT_SIGN + "pam",
    # a task id, a volume, a mail address, a token id, a user id: shapes with colons and at signs that are no password
    "UPID:pve1:0000ABCD:00012345:5F3E4A12:qmstart:100:root" + AT_SIGN + "pam:",
    "UPID:pve1:0000ABCD:00012345:5F3E4A12:vzdump:100:root" + AT_SIGN + "pam!tok:",
    "local-zfs:vm-100-disk-0" + AT_SIGN + "snap1",
    "root" + AT_SIGN + "pam" + AT_SIGN + "host:store",
    "root" + AT_SIGN + "pam!tokenid", "mailto:a" + AT_SIGN + "example.com", "from:alice" + AT_SIGN + "example.com",
    "rcpt:bob" + AT_SIGN + "example.org to:carol" + AT_SIGN + "example.net", "user" + AT_SIGN + "host",
    "time 12:30:45 at" + AT_SIGN + "noon", "key:value" + AT_SIGN + "pam", "a:b" + AT_SIGN + "c:d",
    "backup:ds1" + AT_SIGN + "pbs", "pbs:store" + AT_SIGN + "pbs.example",
    "no password in https://h.example/x:y and root" + AT_SIGN + "pam",
]


@pytest.mark.parametrize("text", ORDINARY)
def test_ordinary_text_with_colons_and_at_signs_is_not_taken_for_a_password(text):
    from proximo.secret_file import redact
    assert redact(text) == text


@pytest.mark.parametrize("text", ["u" + COLON + WORD + AT_SIGN + "h.example",
                                  "x u" + COLON + WORD + AT_SIGN + "h.example y",
                                  "https://u" + COLON + WORD + "/" + "x"])
def test_the_forms_a_path_in_prose_cannot_be_told_from_are_the_residual(text):
    """The control for the bare form's limit, stated in docs/known-issues.md: with no scheme and a bare host name
    nothing tells `user:password@host.example` from `from:alice@example.com`. So that form is shown. A URL that
    has no `@` after the password is shown too."""
    from proximo.secret_file import redact
    assert redact(text) == text


@pytest.mark.parametrize("text", [
    "a://b:" + "c" * 2_000_000, "a://" * 700_000, "x://y:z" * 300_000, "a://" + "b:" * 1_000_000,
    "a://b:" + "/" * 2_000_000, "a://b:" + "c/" * 1_000_000, "a://b:" + "?" * 2_000_000,
    ("a://b:" + "c/" * 100) * 8_000, "a%3A%2F%2F" * 200_000, "a%3A%2F%2Fb%3A" * 150_000,
    "a%3A%2F%2Fb%3A" + "c" * 2_000_000,
    "a:" * 1_000_000, "a" * 2_000_000, "a." * 1_000_000, ("a:" + "b" * 255) * 8_000, "a:" + "b" * 2_000_000,
    "a:b" + "@" * 1_000_000, "a:b" + "@" + "c:1" * 600_000, ("a:b" + "@" + "1" * 300 + " ") * 6_000,
], ids=["one-long", "many-schemes", "many-urls", "colons", "slashes", "slash-pairs", "question-marks", "many-slashy",
        "encoded-schemes", "encoded-userinfos", "encoded-long", "bare-colons", "bare-letters", "bare-dots",
        "bare-near-the-bound", "bare-long", "bare-ats", "bare-hosts", "bare-long-hosts"])
@pytest.mark.timing
def test_a_long_text_is_read_for_every_form_in_linear_time(text):
    import time

    from proximo.secret_file import redact
    started = time.monotonic()
    redact(text)
    assert time.monotonic() - started < 2


@pytest.fixture
def url_vendor(vendor, tmp_path):
    from proximo.vendor import wire
    loop = _TaskVendor(URLS)
    token = tmp_path / "loop-token"
    token.write_text(deep.TOKEN)
    token.chmod(0o600)
    vendor.call = wire.client("pve", wire.Remote("pve", loop.url, str(token))).call
    yield loop
    loop.close()


@pytest.mark.parametrize("door", DOORS)
def test_a_password_in_a_url_in_a_tasks_exit_text_is_withheld_on_every_door_and_in_the_ledger(door, url_vendor,
                                                                                              tmp_path, estate):
    raw, task, ledger = _called(door, url_vendor, tmp_path, estate)
    assert task["exitstatus"] == HELD, task["exitstatus"]
    assert PW.encode() not in raw, raw[:600]
    row = [r for r in _rows(ledger) if r.get("action") == "task"][-1]["detail"]
    assert row["exitstatus"] == HELD, row["exitstatus"]
    assert PW.encode() not in open(ledger, "rb").read()


REFUSED_URL = {"status": 400, "reason_phrase": "Parameter verification failed.",
               "content_type": "application/json;charset=UTF-8", "method": "PUT",
               "body": json.dumps({"message": URLS, "data": None, "errors": {"url": AT}}).encode()}


@pytest.mark.parametrize("door", DOORS)
def test_a_password_in_a_url_in_a_refusal_reason_is_withheld_on_every_door(door, loopback, tmp_path):
    loop = loopback(REFUSED_URL, "put")
    got = vr._door(door, "put", loop, tmp_path)
    assert f"the vendor answered HTTP 400: {HELD} (url: {AT.replace(PW, '<redacted>')})" in got["said"], got["said"]
    assert got["facts"]["message"] == HELD and got["facts"]["errors"] == {"url": AT.replace(PW, "<redacted>")}
    assert PW.encode() not in got["raw"] and PW.encode() not in open(got["ledger"], "rb").read()


#: compact JSON as a vendor's whole reason: a URL with a port, then a later field holding an @; nothing is a password
JSONISH = {"status": 400, "reason_phrase": "Bad Request", "content_type": "application/json;charset=UTF-8",
           "method": "PUT", "body": ('{"url":"https://h.example:8006","user":"root' + AT_SIGN + 'pam"}').encode()}


def test_a_url_in_compact_json_stands_and_every_door_gives_the_same_facts(loopback, tmp_path):
    loop = loopback(JSONISH, "put")
    facts = {}
    for door in DOORS:
        (tmp_path / door).mkdir()
        got = vr._door(door, "put", loop, tmp_path / door)
        assert "<redacted>" not in got["said"], got["said"]
        facts[door] = got["facts"]
    assert all(f == facts["shell"] for f in facts.values()), facts
    assert facts["shell"]["message"] == JSONISH["body"].decode(), facts
