"""A vendor may send a lone surrogate (`"a\\ud800b"` is valid JSON). Its value comes back, the same value,
with the lone surrogate written as its escape (`\\ud800`) in the text: one more character the text exit writes as its
code. Every place Proximo itself turns an answer or a record into text holds it: the shell, REST, the ledger and
its checkers, an undo's capture, the since= store.

The MCP library cannot write one in a frame at all: pydantic refuses it in the structured copy and in the text block.
So MCP answers with a sentence that says so, and the door goes on. A2A carries the lone surrogate in its
application/json text part."""
from __future__ import annotations

import asyncio
import json
import os
import uuid
from typing import Any

import pytest

import test_hidden_characters_in_vendor_data as thc
import test_safety_holds_at_every_door as seam
import test_the_ledger_checker_needs_no_proximo as vls
import test_the_library_exits_escape_hidden_characters as lib
from proximo.core import ledger
from proximo.core.ledger import LedgerConfig
from proximo.core.ledger_open import open_ledger

vendor = thc.vendor
LONE = "a\ud800b"
GUESTS = "/nodes/pve1/qemu"


@pytest.fixture
def lone(vendor):
    vendor.answers[thc.STATUS] = {"name": LONE, "list": [LONE], LONE: 1, "visible": thc.VISIBLE}
    vendor.answers[thc.CONFIG] = {"description": LONE, "memory": "4096"}
    vendor.answers[GUESTS] = [{"vmid": 101, "name": LONE, "status": "running"}]
    return vendor


def _escaped(text: str) -> bool:
    """The text holds the escape and no surrogate itself, so it can be written as UTF-8."""
    text.encode("utf-8")
    return "\\ud800" in text


def _rest(tool: str, args: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    return thc._emitted("rest", tool, args)


def _shell_read(path: str, *more: str) -> tuple[str, dict[str, Any]]:
    return thc._shell_emitted(["GET", path, *more, *thc.ON])


def test_a_read_comes_back_the_vendors_value_on_the_shell_and_rest(lone):
    for text, answer in (_shell_read(thc.STATUS), _rest("proximo_read", {"remote": "pve", "path": thc.STATUS})):
        assert _escaped(text)
        assert answer["data"] == lone.answers[thc.STATUS]


@pytest.mark.parametrize("which", ["shell", "rest"])
def test_a_mutation_over_such_a_record_is_recorded_and_undone_to_the_vendors_bytes(lone, which):
    text, plan = thc._plan_on(which, "PUT", thc.CONFIG, {"description": "new"})
    assert _escaped(text) and plan["change"]["description"] == {"from": LONE, "to": "new"}
    text, done = thc._call_on(which, "PUT", thc.CONFIG, {"description": "new"})
    assert done["undo"]["captured"] is True, text
    assert thc._sent(lone) == ["new"]
    lone.answers[thc.CONFIG] = {"description": "new", "memory": "4096"}
    text, back = thc._undo_on(which, done["undo"]["id"], confirm=False)
    assert _escaped(text) and back["change"]["description"] == {"from": "new", "to": LONE}
    # The write back cannot be sent: a form body is UTF-8, which has no bytes for a lone surrogate. The plan says so,
    # because a plan never promises what the call refuses. Proximo refuses the call with the same sentence before it
    # sends or records the write. It writes nothing else in place of the write.
    assert back["allowed"] is False and CANNOT in back["reason"], back
    rows = len(_rows())
    said = _undo_refused(which, done["undo"]["id"])
    assert CANNOT in said and "'description'" in said, said
    assert thc._sent(lone) == ["new"]
    assert not [r for r in _rows()[rows:] if r.get("change") is not False], _rows()[rows:]   # the read, no write
    log = open_ledger(LedgerConfig(ledger_log_path=os.environ["PROXIMO_LEDGER_LOG"]))
    assert log.verify().ok


CANNOT = "cannot be written back: the value the vendor sent for"


def _rows() -> list[dict[str, Any]]:
    with open(os.environ["PROXIMO_LEDGER_LOG"], encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


def _undo_refused(which: str, ref: str) -> str:
    """What a confirmed undo that is refused says, on the shell (stderr) or REST (the body)."""
    if which == "shell":
        import contextlib
        import io

        from proximo.doors import shell as shell
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = shell.main(["undo", ref, "--confirm", "--wait", "0", *thc.ON])
        assert code != 0 and out.getvalue() == "", out.getvalue()
        return err.getvalue()
    from proximo.doors import rest as http
    status, text = asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER), "/tools/proximo_call", {
        "remote": "pve", "method": "undo", "path": ref, "confirm": True, "wait": 0}))
    assert status != 200, text
    return text


def test_a_kept_list_holding_one_answers_since(lone):
    _shell_read(GUESTS)
    lone.answers[GUESTS] = [{"vmid": 101, "name": "renamed", "status": "running"}]
    _shell_read(GUESTS)
    text, answer = _shell_read(GUESTS, "--since", "1h")
    assert _escaped(text), text
    assert LONE in json.dumps(answer, ensure_ascii=False)


def test_a_ledger_row_holding_one_is_written_escaped_and_every_checker_passes_it(tmp_path):
    path, keyfile, led = vls._keyed_log(tmp_path)
    led.record("execute", path="pve:PUT /x", change=True, detail={"from": LONE, "visible": thc.VISIBLE})
    raw = path.read_bytes()
    raw.decode("utf-8")
    assert b"a\\ud800b" in raw and thc.VISIBLE.encode() in raw  # the escape, and visible text unchanged
    live, arch, r = vls._three_way(tmp_path, path, keyfile)
    assert live.ok and arch.ok and r.returncode == 0, (live, arch, r.stdout, r.stderr)
    assert json.loads(raw.splitlines()[-1])["detail"]["from"] == LONE


def test_a_row_with_none_is_exactly_what_json_writes(tmp_path):
    path, _, led = vls._keyed_log(tmp_path, n=1)
    body = {"from": "x\u202ey " + thc.VISIBLE}
    led.record("execute", path="pve:PUT /x", change=True, detail=body)
    row = json.loads(path.read_bytes().splitlines()[-1])
    assert path.read_bytes().splitlines()[-1].decode() == json.dumps(row, separators=(",", ":"), ensure_ascii=False)
    assert ledger._canonical(body) == json.dumps(body, sort_keys=True, separators=(",", ":"),
                                                  ensure_ascii=False).encode()


SAYS = "the shell, REST and A2A doors return it"


@pytest.mark.parametrize("mode", lib.MODES)
def test_mcp_over_http_says_it_cannot_write_one_and_the_door_goes_on(lone, mode):
    r = asyncio.run(lib._mcp_post(lib.MODES[mode], "proximo_read", {"remote": "pve", "path": thc.STATUS}))
    assert r.status_code == 200
    body = r.text.split("data: ", 1)[-1] if mode == "sse" else r.text
    result = json.loads(body)["result"]
    assert result.get("isError") is True and SAYS in json.dumps(result), r.text[:500]
    _, answer = lib._mcp(mode, "proximo_read", {"remote": "pve", "path": thc.CONFIG.replace("101", "102")})
    assert isinstance(answer, dict)


def test_the_mcp_text_block_in_process_says_the_same(lone):
    from conftest import mcp_result
    result = asyncio.run(mcp_result("proximo_read", {"remote": "pve", "path": thc.STATUS}))
    assert result["isError"] is True and "structuredContent" not in result
    assert SAYS in result["content"][0]["text"]


def test_a2a_carries_it_in_its_json_text_part(lone):
    """The answer's application/json text part carries it, as REST writes it; no Struct copy is sent,
    since a Struct cannot hold one."""
    from proximo.doors import a2a as a2a
    app = a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER)
    body = {"jsonrpc": "2.0", "id": "b3", "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER", "parts": [{"data": {
                "tool": "proximo_read", "params": {"remote": "pve", "path": thc.STATUS}}}]}}}
    r = asyncio.run(lib._a2a_post(app, body))
    task = r.json()["result"]["task"]
    assert task["status"]["state"] == "TASK_STATE_COMPLETED", r.text[:400]
    (part,) = task["artifacts"][0]["parts"]           # the text part alone: a Struct cannot hold it
    assert _escaped(part["text"]) and json.loads(part["text"])["data"] == lone.answers[thc.STATUS]


def test_a_lone_surrogate_in_a_key_is_found_like_one_in_a_value(lone):
    """The vendor's key may hold one too: MCP says it cannot write that answer and goes on, REST returns it with
    the key written as its escape."""
    lone.answers[thc.STATUS] = {"k\ud800": 1}
    r = asyncio.run(lib._mcp_post(lib.MODES["json"], "proximo_read", {"remote": "pve", "path": thc.STATUS}))
    result = json.loads(r.text)["result"]
    assert result.get("isError") is True and SAYS in json.dumps(result), r.text[:400]
    text, answer = thc._emitted("rest", "proximo_read", {"remote": "pve", "path": thc.STATUS})
    assert answer["data"] == {"k\ud800": 1} and "k\\ud800" in text
