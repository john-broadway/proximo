"""A vendor may send a lone surrogate (`"a\\ud800b"` is valid JSON). Its value comes back, the same value,
with the lone surrogate written as its escape (`\\ud800`) in the text: one more character the text exit writes as its
code. Every place Proximo itself turns an answer or a record into text holds it: the shell, REST, the ledger and
its checkers, an undo's capture, the since= store. The MCP library cannot write one in a frame at all (pydantic
refuses it, in the structured copy and the text block alike), so MCP answers with a sentence that says so and
goes on; A2A carries it in its application/json text part."""
from __future__ import annotations

import asyncio
import json
import os
import uuid
from typing import Any

import pytest

import test_hidden_characters_in_vendor_data as thc
import test_safety_holds_at_every_door as seam
import test_the_library_exits_escape_hidden_characters as lib
import test_verify_ledger_script as vls
from proximo.core.engine import ledger
from proximo.core.engine.ledger import LedgerConfig, open_ledger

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
    return thc._shell_emitted(["pve", "GET", path, *more])


def test_a_read_comes_back_the_vendors_value_on_the_shell_and_rest(lone):
    for text, answer in (_shell_read(thc.STATUS), _rest("proximo_read", {"plane": "pve", "path": thc.STATUS})):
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
    # The write back cannot be sent: a form body is UTF-8, which has no bytes for a lone surrogate. The plan says so
    # (it never promises what the call refuses), and the call is refused with the same sentence before the write
    # is sent or recorded, and nothing else is written in its place.
    assert back["allowed"] is False and CANNOT in back["reason"], back
    rows = len(_rows())
    said = _undo_refused(which, done["undo"]["id"])
    assert CANNOT in said and "'description'" in said, said
    assert thc._sent(lone) == ["new"]
    assert not [r for r in _rows()[rows:] if r.get("mutation") is not False], _rows()[rows:]   # the read, no write
    log = open_ledger(LedgerConfig(audit_log_path=os.environ["PROXIMO_AUDIT_LOG"]))
    assert log.verify().ok


CANNOT = "cannot be written back: the value the vendor sent for"


def _rows() -> list[dict[str, Any]]:
    with open(os.environ["PROXIMO_AUDIT_LOG"], encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


def _undo_refused(which: str, ref: str) -> str:
    """What a confirmed undo that is refused says, on the shell (stderr) or REST (the body)."""
    if which == "shell":
        import contextlib
        import io

        from proximo.core.doors import cli
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["pve", "undo", ref, "--confirm", "--wait", "0"])
        assert code != 0 and out.getvalue() == "", out.getvalue()
        return err.getvalue()
    from proximo.core.doors import http
    status, text = asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER), "/tools/proximo_call", {
        "plane": "pve", "method": "undo", "path": ref, "confirm": True, "wait": 0}))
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
    led.record("core.execute", target="pve:PUT /x", mutation=True, detail={"from": LONE, "visible": thc.VISIBLE})
    raw = path.read_bytes()
    raw.decode("utf-8")
    assert b"a\\ud800b" in raw and thc.VISIBLE.encode() in raw  # the escape, and visible text as it was
    live, arch, r = vls._three_way(tmp_path, path, keyfile)
    assert live.ok and arch.ok and r.returncode == 0, (live, arch, r.stdout, r.stderr)
    assert json.loads(raw.splitlines()[-1])["detail"]["from"] == LONE


def test_a_row_with_none_is_exactly_what_json_writes(tmp_path):
    path, _, led = vls._keyed_log(tmp_path, n=1)
    body = {"from": "x\u202ey " + thc.VISIBLE}
    led.record("core.execute", target="pve:PUT /x", mutation=True, detail=body)
    row = json.loads(path.read_bytes().splitlines()[-1])
    assert path.read_bytes().splitlines()[-1].decode() == json.dumps(row, separators=(",", ":"), ensure_ascii=False)
    assert ledger._canonical(body) == json.dumps(body, sort_keys=True, separators=(",", ":"),
                                                  ensure_ascii=False).encode()


SAYS = "the shell, REST and A2A doors return it"


@pytest.mark.parametrize("mode", lib.MODES)
def test_mcp_over_http_says_it_cannot_write_one_and_the_door_goes_on(lone, mode):
    r = asyncio.run(lib._mcp_post(lib.MODES[mode], "proximo_read", {"plane": "pve", "path": thc.STATUS}))
    assert r.status_code == 200
    body = r.text.split("data: ", 1)[-1] if mode == "sse" else r.text
    result = json.loads(body)["result"]
    assert result.get("isError") is True and SAYS in json.dumps(result), r.text[:500]
    _, answer = lib._mcp(mode, "proximo_read", {"plane": "pve", "path": thc.CONFIG.replace("101", "102")})
    assert isinstance(answer, dict)


def test_the_mcp_text_block_in_process_says_the_same(lone):
    with pytest.raises(Exception, match=SAYS):
        thc._mcp_stdio_text("proximo_read", {"plane": "pve", "path": thc.STATUS})


def test_a2a_carries_it_in_its_json_text_part(lone):
    """The answer's application/json text part carries it, as REST writes it; no Struct copy is sent,
    since a Struct cannot hold one."""
    from proximo.core.doors.a2a import door as a2a
    app = a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER)
    body = {"jsonrpc": "2.0", "id": "b3", "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER", "parts": [{"data": {
                "tool": "proximo_read", "params": {"plane": "pve", "path": thc.STATUS}}}]}}}
    r = asyncio.run(lib._a2a_post(app, body))
    task = r.json()["result"]["task"]
    assert task["status"]["state"] == "TASK_STATE_COMPLETED", r.text[:400]
    (part,) = task["artifacts"][0]["parts"]           # the text part alone: a Struct cannot hold it
    assert _escaped(part["text"]) and json.loads(part["text"])["data"] == lone.answers[thc.STATUS]


def _consult_estate(lone, name: str) -> str:
    import test_consult as tc
    vol = "/nodes/pve1/storage/local-lvm/content/vm-101-disk-0"
    guest = {"id": "qemu/101", "type": "qemu", "vmid": 101, "node": "pve1", "status": "running"}
    config = {"scsi0": "local-lvm:vm-101-disk-1,size=32G", "virtio1": "local-lvm:vm-101-disk-0,size=8G",
              "name": name}                        # a guest's name comes from its own config
    lone.answers.update({"/cluster/resources": [guest], "/access/permissions": tc.SIGHTED,
                         "/nodes/pve1/qemu/101/pending": tc._pending(config), vol: {"format": "raw", "size": 1}})
    return vol


def test_consult_reads_and_records_a_guest_whose_name_holds_one(lone):
    """A plan's consult reads the estate as the vendor sent it, a guest named with a lone surrogate included, and
    names that guest with the vendor's value; the shell and REST write it as its escape, so their text encodes and
    parses back to the vendor's string. The confirmed call's executing receipt carries what the consult saw, and
    the ledger verifies."""
    vol = _consult_estate(lone, LONE)
    for which in ("shell", "rest"):
        text, plan = thc._plan_on(which, "DELETE", vol, {})
        c = plan["consult"]
        assert c["complete"] is True and [a["guest"] for a in c["affects"]] == ["qemu/101"], c
        assert c["affects"][0]["name"] == LONE and "\\ud800" in text and text.encode("utf-8"), c
    text, done = thc._call_on("shell", "DELETE", vol, {})
    executing = [r for r in _rows() if r.get("action") == "core.execute" and r.get("outcome") == "executing"]
    assert executing and executing[-1]["detail"].get("consult"), executing
    assert open_ledger(LedgerConfig(audit_log_path=os.environ["PROXIMO_AUDIT_LOG"])).verify().ok


def test_the_consult_on_the_receipt_holds_no_raw_hidden_character(lone):
    """The plan carries the vendor's value; the copy the executing receipt keeps is text with a hidden character
    as its escape, so the ledger's own text never holds one raw."""
    vol = _consult_estate(lone, "a\u202eb")
    thc._call_on("shell", "DELETE", vol, {})
    with open(os.environ["PROXIMO_AUDIT_LOG"], encoding="utf-8") as f:
        ledger = f.read()
    executing = [r for r in _rows() if r.get("action") == "core.execute" and r.get("outcome") == "executing"]
    assert executing[-1]["detail"]["consult"]["affects"][0]["name"] == "a\\u202eb"
    assert "\u202e" not in ledger


def test_a_lone_surrogate_in_a_key_is_found_like_one_in_a_value(lone):
    """The vendor's key may hold one too: MCP says it cannot write that answer and goes on, REST returns it with
    the key written as its escape."""
    lone.answers[thc.STATUS] = {"k\ud800": 1}
    r = asyncio.run(lib._mcp_post(lib.MODES["json"], "proximo_read", {"plane": "pve", "path": thc.STATUS}))
    result = json.loads(r.text)["result"]
    assert result.get("isError") is True and SAYS in json.dumps(result), r.text[:400]
    text, answer = thc._emitted("rest", "proximo_read", {"plane": "pve", "path": thc.STATUS})
    assert answer["data"] == {"k\ud800": 1} and "k\\ud800" in text
