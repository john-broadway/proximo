"""A hidden character in the vendor's data leaves a door as its JSON escape, and the value a client parses is
the vendor's own value.

`echo.dumps` is the one serialiser at a door's exit. It is driven here at the exits it serves:

- The MCP tool result's text block, over stdio, and over HTTP on the protocol versions that keep a session.
  `sdk.answer` writes the block.
- The REST door's body.

Each answer carries `S` as a key, a value and a list item. `S` holds a right-to-left override, a tag character and an
ANSI escape. Each test asserts these:

- (a) None of the three raw characters is in what the door emits.
- (b) A client that parses what the door emits gets back the vendor's own object.
- (c) The door emits visible non-ASCII raw.

These tests do NOT cover two things:

- an MCP tool result's structured copy and the protocol frame around it, which the SDK serialises (`model_dump_json`)
- the A2A door's whole answer, which the A2A SDK serialises

A filter on the bytes escapes a hidden character there: `test_the_library_exits_escape_hidden_characters.py` and
`test_the_stdio_door_escapes_hidden_characters.py` hold it.
"""
from __future__ import annotations

import asyncio
import json
import os
from typing import Any

import pytest

import test_safety_holds_at_every_door as seam
from conftest import mcp_result
from proximo import echo
from proximo.core import engine
from proximo.vendor import arm

S = "a\u202eb\U000e0041c\x1b[31md"
RAW = ("\u202e", "\U000e0041", "\x1b")
VISIBLE = "café 日本 😀"

STATUS = "/nodes/pve1/status"
CONFIG = "/nodes/pve1/qemu/101/config"
#: The shell door names the remote `lab/pve` of the default estate with this.
ON = ["--remote", "pve"]


def _vendor_answer() -> dict[str, Any]:
    """The fake vendor's answer: `S` as a key, a value and a list item, and visible non-ASCII beside it."""
    return {"name": S, S: 1, "list": [S, {"deep": [S]}], "visible": VISIBLE}


def _no_raw(text: str) -> bool:
    return not any(ch in text for ch in RAW)


class _Vendor:
    """Answers each path from `answers` (a task's status: `task`), keeps every write it was sent, and answers
    a write with `upid`."""

    def __init__(self, answers: dict[str, Any]):
        self.answers = answers
        self.sent: list[tuple[str, str, Any]] = []
        self.upid: str | None = None
        self.task: dict[str, Any] = {}

    def call(self, method, path, params=None):
        if method != "GET":
            self.sent.append((method, path, params))
            return self.upid
        if "/tasks/" in path:
            return json.loads(json.dumps(self.task))
        return json.loads(json.dumps(self.answers.get(path, {})))


@pytest.fixture
def vendor(monkeypatch, tmp_path, estate):
    """The remote `lab/pve` of the default estate as the doors read it: the sites file, a 0600 token and a
    ledger under tmp. It is armed, and the fence is off. A call names it with `remote="pve"`."""
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES"):
            monkeypatch.delenv(var)
    token = tmp_path / "token"
    token.write_text("test@pam!t=00000000-0000-0000-0000-000000000000")
    token.chmod(0o600)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    estate.change("pve", base_url="https://pve.invalid:8006/api2/json", token_path=str(token))
    monkeypatch.setattr(arm, "arm_state", lambda config: arm.ArmGateState(True, True, "armed"))
    v = _Vendor({STATUS: _vendor_answer(), CONFIG: {"description": S, "memory": "4096", "visible": VISIBLE}})
    monkeypatch.setattr(engine, "_client", lambda product, c: v)
    return v


# --- each fixed exit, as the client receives it ------------------------------------------------------------

def _mcp_stdio_text(tool: str, args: dict[str, Any]) -> str:
    """The text block the door hands an MCP client over stdio (the in-process call the stdio door serves)."""
    pytest.importorskip("mcp", reason="the [mcp-stdio] extra is not installed")
    result = asyncio.run(mcp_result(tool, args))
    (text,) = [block["text"] for block in result["content"]]
    return text


def _mcp_http_text(tool: str, args: dict[str, Any]) -> str:
    """The text block an MCP client reads over the streamable-HTTP door, out of the frame it parsed."""
    pytest.importorskip("starlette", reason="the [mcp-http] extra is not installed")

    async def call(session):
        return await session.call_tool(tool, args)
    result = asyncio.run(seam._http_session(call))
    (text,) = [b.text for b in result.content if getattr(b, "text", None) is not None]
    return text


def _rest_body(tool: str, args: dict[str, Any]) -> str:
    """The REST door's whole body, as the bytes it sent, decoded."""
    pytest.importorskip("starlette", reason="the [rest] extra is not installed")
    from proximo.doors import rest as http
    status, text = asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER), f"/tools/{tool}", args))
    assert status == 200, text
    return text


EXITS = {"mcp-stdio": _mcp_stdio_text, "mcp-http": _mcp_http_text, "rest": _rest_body}


def _emitted(which: str, tool: str, args: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    text = EXITS[which](tool, args)
    return text, json.loads(text)


# --- (a), (b), (c) at every fixed exit, for every answer shape that carries the vendor's data -----------------

@pytest.mark.parametrize("which", EXITS)
def test_a_read_shows_a_hidden_character_as_its_escape_and_parses_to_the_vendors_value(vendor, which):
    text, answer = _emitted(which, "proximo_read", {"remote": "pve", "path": STATUS})
    assert _no_raw(text)
    assert answer["data"] == _vendor_answer()
    assert VISIBLE in text


@pytest.mark.parametrize("which", EXITS)
def test_a_plans_current_record_shows_a_hidden_character_as_its_escape(vendor, which):
    args = {"remote": "pve", "method": "PUT", "path": CONFIG, "args": {"memory": "8192"}}
    text, answer = _emitted(which, "proximo_plan", args)
    assert _no_raw(text)
    assert answer["current"]["description"] == S
    assert VISIBLE in text


@pytest.mark.parametrize("which", EXITS)
def test_a_call_without_confirm_shows_a_hidden_character_as_its_escape(vendor, which):
    args = {"remote": "pve", "method": "PUT", "path": CONFIG, "args": {"memory": "8192"}}
    text, answer = _emitted(which, "proximo_call", args)
    assert _no_raw(text)
    assert answer["current"]["description"] == S
    assert vendor.sent == []                       # a call without confirm sends nothing


@pytest.mark.parametrize("which", EXITS)
def test_ledger_entries_show_a_hidden_character_in_a_rows_path_as_its_escape(vendor, which):
    """An entry says its path and no detail; the path of a task row holds the vendor's own UPID text. The
    ledger writes the ESC as `?`; the answer gives back the path that the row holds."""
    from proximo.core.ledger import LedgerConfig
    from proximo.core.ledger_open import open_ledger
    open_ledger(LedgerConfig.from_environment()).record("task", path=f"pve:UPID:{S}:{VISIBLE}", outcome="ok",
                                                detail={})
    with open(os.environ["PROXIMO_LEDGER_LOG"], encoding="utf-8") as f:
        written = [json.loads(line).get("path", "") for line in f if '"task"' in line]
    assert len(written) == 1 and RAW[0] in written[0]
    text, answer = _emitted(which, "proximo_ledger_entries", {"limit": 5})
    assert _no_raw(text)
    assert [r.get("path", "") for r in answer["entries"] if r.get("action") == "task"] == written
    assert VISIBLE in text


@pytest.mark.parametrize("which", EXITS)
def test_a_calls_task_exit_text_shows_a_hidden_character_as_its_escape(vendor, which):
    vendor.upid = "UPID:pve1:00001234:00005678:6750A000:qmconfig:101:test@pam!t:"
    vendor.task = {"status": "stopped", "exitstatus": S, "upid": vendor.upid}
    text, answer = _emitted(which, "proximo_call", {"remote": "pve", "method": "PUT", "path": CONFIG,
                                                    "args": {"memory": "8192"}, "confirm": True, "wait": 2})
    assert _no_raw(text)
    assert answer["task"]["exitstatus"] == S


@pytest.mark.parametrize("which", EXITS)
def test_a_diagnosis_shows_a_hidden_character_in_its_batterys_reads_as_its_escape(vendor, which):
    guest = "/nodes/pve1/qemu/101"
    vendor.answers[guest + "/status/current"] = _vendor_answer()
    text, answer = _emitted(which, "proximo_read", {"remote": "pve", "path": guest, "diagnose": True})
    assert _no_raw(text)
    assert answer["battery"]["status"]["data"] == _vendor_answer()
    assert VISIBLE in text


# --- the plan, replayed as shown ------------------------------------------------------------------------------

@pytest.mark.parametrize("which", EXITS)
def test_a_value_taken_from_a_plan_as_shown_is_sent_as_the_vendors_bytes(vendor, which):
    """A client reads the current record from the plan the door emitted and sends a value of it back:
    the vendor receives its own bytes, not a spelling of them."""
    _, plan = _emitted(which, "proximo_plan", {"remote": "pve", "method": "PUT", "path": CONFIG,
                                                "args": {"description": "x"}})
    shown = plan["current"]["description"]
    _, done = _emitted(which, "proximo_call", {"remote": "pve", "method": "PUT", "path": CONFIG,
                                                "args": {"description": shown}, "confirm": True, "wait": 0})
    puts = [params for method, path, params in vendor.sent if method == "PUT" and path == CONFIG]
    assert puts and puts[-1]["description"] == S, (done, vendor.sent)


# --- size: nothing bounded, cut or refused ---------------------------------------------------------------------

def _big_answer() -> list[dict[str, Any]]:
    hidden = [*RAW, "\u200b", "\u200d", "\x7f", "\x9b", "\u2028", "\ufeff"]
    rows = []
    for i in range(30_000):
        name = f"{i:08d}" * 5 + hidden[i % len(hidden)] + VISIBLE
        rows.append({f"k{i}{hidden[(i * 7) % len(hidden)]}": name, "n": i, "list": [name, i]})
    return rows


@pytest.mark.parametrize("which", ["mcp-stdio", "rest"])
def test_a_three_megabyte_answer_with_hidden_characters_comes_through_whole(vendor, which):
    big = _big_answer()
    assert len(json.dumps(big, ensure_ascii=False)) > 3_000_000
    vendor.answers[STATUS] = big
    text, answer = _emitted(which, "proximo_read", {"remote": "pve", "path": STATUS, "fields": "all"})
    assert _no_raw(text) and "\x7f" not in text and "\x9b" not in text
    assert answer["data"] == big


# --- the helper itself ------------------------------------------------------------------------------------------

def test_dumps_escapes_every_hidden_character_and_parses_back_to_the_value():
    every = [chr(n) for n in range(0x110000) if not 0xD800 <= n <= 0xDFFF and echo._hidden(chr(n))]
    value = {"".join(every): every, "visible": VISIBLE, "nl": "a\nb\tc"}
    text = echo.dumps(value)
    assert not any(ch in text for ch in every)
    assert json.loads(text) == value
    assert VISIBLE in text


def test_dumps_writes_what_json_writes_when_nothing_is_hidden():
    value = {"visible": VISIBLE, "n": [1, 2.5, None, True], "nl": "a\nb\tc\"\\"}
    for kwargs in ({}, {"separators": (",", ":")}, {"indent": 2, "sort_keys": True}):
        assert echo.dumps(value, **kwargs) == json.dumps(value, ensure_ascii=False, **kwargs)


def test_dumps_writes_a_character_above_the_basic_product_as_its_surrogate_pair():
    assert echo.dumps("\U000e0041") == '"\\udb40\\udc41"'
    assert echo.dumps("\u202e") == '"\\u202e"'
    assert echo.dumps("\x7f\x9b") == '"\\u007f\\u009b"'


def test_dumps_does_not_crash_on_a_lone_surrogate():
    for value in ("\ud800", {"\udfff": ["x\ud800y"]}):
        text = echo.dumps(value)
        text.encode("utf-8")
        assert json.loads(text) == value


# --- a value in a plan or an undo is never rewritten; replayed as shown, the vendor gets its bytes --------
#
# Three doors whose serialisation is ours: the shell (`proximo-shell`, ASCII JSON), the MCP text block and REST.
# Each test reads the plan as the door emitted it, parses it as a client would, and sends a value of it back.

#: a caller's or a vendor's value holding an override and a tag character (no control character: the
#: shell's argv and the call's own checks are not what these tests are about)
R = "x\u202ey\U000e0041z"


def _shell_emitted(argv: list[str]) -> tuple[str, dict[str, Any]]:
    import contextlib
    import io

    from proximo.doors import shell as shell
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        shell.main(argv)
    return out.getvalue(), json.loads(out.getvalue())


def _shell_args(args: dict[str, Any]) -> list[str]:
    return [f"{k}={v}" for k, v in args.items()]


def _plan_on(which: str, method: str, path: str, args: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    if which == "shell":
        return _shell_emitted([method, path, *_shell_args(args), "--plan", *ON])
    return _emitted(which, "proximo_plan", {"remote": "pve", "method": method, "path": path, "args": args})


def _call_on(which: str, method: str, path: str, args: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    if which == "shell":
        argv = [method, path, *_shell_args(args), "--confirm", "--wait", "0", *ON]
        return _shell_emitted(argv)
    return _emitted(which, "proximo_call", {"remote": "pve", "method": method, "path": path, "args": args,
                                            "confirm": True, "wait": 0})


def _undo_on(which: str, ref: str, confirm: bool) -> tuple[str, dict[str, Any]]:
    if which == "shell":
        return _shell_emitted(["undo", ref, *(["--confirm", "--wait", "0"] if confirm else ["--plan"]), *ON])
    return _emitted(which, "proximo_call", {"remote": "pve", "method": "undo", "path": ref, "confirm": confirm,
                                            **({"wait": 0} if confirm else {})})


OURS = ["shell", *EXITS]


def _sent(vendor: _Vendor) -> list[Any]:
    return [params["description"] for method, path, params in vendor.sent
            if method == "PUT" and path == CONFIG and "description" in (params or {})]


@pytest.mark.parametrize("which", OURS)
def test_a_plans_arguments_replayed_as_shown_send_the_callers_bytes(vendor, which):
    text, plan = _plan_on(which, "PUT", CONFIG, {"description": R})
    assert _no_raw(text)
    assert plan["arguments"] == {"description": R}
    _call_on(which, "PUT", CONFIG, plan["arguments"])
    assert _sent(vendor) == [R]


@pytest.mark.parametrize("which", OURS)
def test_a_changes_from_value_replayed_as_shown_sends_the_vendors_bytes(vendor, which):
    vendor.answers[CONFIG] = {"description": R, "memory": "4096"}
    text, plan = _plan_on(which, "PUT", CONFIG, {"description": "new"})
    assert _no_raw(text)
    assert plan["change"]["description"]["from"] == R
    _call_on(which, "PUT", CONFIG, {"description": plan["change"]["description"]["from"]})
    assert _sent(vendor) == [R]


@pytest.mark.parametrize("which", OURS)
def test_an_undo_shows_and_puts_back_the_vendors_bytes(vendor, which):
    vendor.answers[CONFIG] = {"description": R, "memory": "4096"}
    _, done = _call_on(which, "PUT", CONFIG, {"description": "new"})
    vendor.answers[CONFIG] = {"description": "new", "memory": "4096"}
    text, plan = _undo_on(which, done["undo"]["id"], confirm=False)
    assert _no_raw(text)
    assert plan["change"]["description"] == {"from": "new", "to": R}
    assert plan["arguments"]["description"] == R
    _undo_on(which, done["undo"]["id"], confirm=True)
    assert _sent(vendor) == ["new", R]


# --- two real-world strings `_hidden` counts as holding a hidden character --------------------------------------

#: a family emoji: three emoji joined by ZERO WIDTH JOINER (U+200D)
FAMILY = "\U0001f468\u200d\U0001f469\u200d\U0001f467"
#: Persian "mikhaham" (I want): the prefix and the verb split by ZERO WIDTH NON-JOINER (U+200C)
PERSIAN = "می\u200cخواهم"
#: What each door writes for them. The shell's JSON is ASCII-only: it escapes every non-ASCII character. The MCP
#: text block and REST write the joiner as its escape and the rest as it is.
WRITTEN = {
    "shell": {FAMILY: '"\\ud83d\\udc68\\u200d\\ud83d\\udc69\\u200d\\ud83d\\udc67"',
              PERSIAN: '"\\u0645\\u06cc\\u200c\\u062e\\u0648\\u0627\\u0647\\u0645"'},
    "path_check": {FAMILY: '"\U0001f468\\u200d\U0001f469\\u200d\U0001f467"',
                PERSIAN: '"می\\u200cخواهم"'},
}


@pytest.mark.parametrize("which", OURS)
@pytest.mark.parametrize("word", [FAMILY, PERSIAN], ids=["family-emoji-zwj", "persian-zwnj"])
def test_a_joiner_in_real_text_is_written_as_its_escape_and_parses_back_unchanged(vendor, which, word):
    vendor.answers[STATUS] = {"name": word, word: [word]}
    if which == "shell":
        text, answer = _shell_emitted(["GET", STATUS, *ON])
    else:
        text, answer = _emitted(which, "proximo_read", {"remote": "pve", "path": STATUS})
    assert answer["data"] == {"name": word, word: [word]}
    assert WRITTEN["shell" if which == "shell" else "path_check"][word] in text
    assert "\u200d" not in text and "\u200c" not in text
