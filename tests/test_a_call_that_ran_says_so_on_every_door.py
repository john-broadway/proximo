"""On every door: when a confirmed call RAN and its answer cannot be written, the door tells the caller the
call ran, truthfully about the ledger (its outcome recorded, or the answer's own "outcome not recorded" words, the
ones REST hands back), and never crashes, hangs or answers a bare protocol error. One place says it
(`proximo.core.engine.unwritable`); each door is tested here once, and the stdio door in a real subprocess
(test_the_stdio_door_escapes_hidden_characters.py).

The answer that cannot be written: the vendor answers the PUT with a number past the range of a double (`1e400`),
which Python reads as an infinity. No door writes such an answer (a JSON reader could not take it back, and `null`
in its place would not be the vendor's value)."""
from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import uuid
from typing import Any

import pytest

import test_hidden_characters_in_vendor_data as thc
import test_safety_holds_at_every_door as seam
import test_the_library_exits_escape_hidden_characters as lib

vendor = thc.vendor
INF = float("1e400")
PUT = {"plane": "pve", "method": "PUT", "path": thc.CONFIG, "args": {"description": "new"}, "confirm": True,
       "wait": 0}
DOORS = ["shell", "rest", "mcp-http", "a2a"]


#: What a program reads, per door, beside the sentence (`unwritable.shape` under `unwritable.CODE`).
FACTS: dict[str, Any] = {}


def _shell() -> tuple[int, str]:
    from proximo.core.doors import cli
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(["pve", "PUT", thc.CONFIG, "description=new", "--confirm", "--wait", "0"])
    FACTS["shell"] = json.loads(out.getvalue())                       # one line of JSON in place of the answer
    return code, err.getvalue()


def _rest() -> str:
    from proximo.core.doors import http
    status, text = asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER), "/tools/proximo_call", PUT))
    body = json.loads(text)
    assert status == 200 and body["error"], text                      # done, so never a 5xx a client sends again
    FACTS["rest"] = {k: v for k, v in body.items() if k != "error"}
    return body["error"]


def _mcp_http() -> str:
    r = asyncio.run(lib._mcp_post(lib.MODES["json"], "proximo_call", PUT))
    result = json.loads(r.text)["result"]                              # a tool result, not a JSON-RPC error
    assert result.get("isError") is True, r.text[:400]
    first, said = result["content"][0]["text"].split("\n", 1)        # a fixed first line, then the sentence
    word, facts = first.split(" ", 1)
    FACTS["mcp-http"] = {"code": word, **json.loads(facts)}
    return said


def _a2a() -> str:
    from proximo.core.doors.a2a import door as a2a
    app = a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER)
    body = {"jsonrpc": "2.0", "id": "ran", "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                   "parts": [{"data": {"tool": "proximo_call", "params": PUT}}]}}}
    task = asyncio.run(lib._a2a_post(app, body)).json()["result"]["task"]   # a task, not a JSON-RPC error
    assert task["status"]["state"] == "TASK_STATE_FAILED", task
    text, data = task["status"]["message"]["parts"]                   # the sentence, then the facts as data
    FACTS["a2a"] = data["data"]
    return text["text"]


def _said(which: str) -> str:
    FACTS.pop(which, None)
    if which == "shell":
        code, err = _shell()
        assert code == 0, (code, err)                                  # the call's own end: it ran
        return err
    return {"rest": _rest, "mcp-http": _mcp_http, "a2a": _a2a}[which]()


def _facts_are(which: str, *, recorded: bool) -> None:
    """The same facts on every door, by machine: the call ran, its intent and undo capture, whether it is recorded."""
    rows = [r for r in _rows(os.environ["PROXIMO_AUDIT_LOG"] + ".kept" if not recorded else None)
            if r.get("action") == "core.execute" and r.get("outcome") == "executing"]
    assert len(rows) == 1
    undo = rows[0]["detail"]["undo"]
    assert FACTS[which] == {"code": "ran_answer_unwritable", "ran": True, "intent": rows[0]["detail"]["intent"],
                            "undo": {"id": undo["id"]} if isinstance(undo, dict) and undo.get("id") else None,
                            "recorded": recorded}                # `undo` as in an answer: an object with its id


def _rows(path: str | None = None) -> list[dict[str, Any]]:
    with open(path or os.environ["PROXIMO_AUDIT_LOG"], encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


@pytest.mark.parametrize("which", DOORS)
def test_a_call_that_ran_says_its_outcome_is_recorded(vendor, which):
    vendor.upid = {"v": INF}
    said = _said(which)
    done = [r for r in _rows() if r.get("action") == "core.execute" and r.get("outcome") == "ok"]
    assert len(done) == 1 and len(vendor.sent) == 1
    assert f"the call ran and its outcome is in the ledger (intent {done[0]['detail']['intent']}" in said, said
    assert "do not send it again" in said and "NaN, or an infinity" in said, said
    _facts_are(which, recorded=True)


@pytest.mark.parametrize("which", DOORS)
def test_a_call_that_ran_says_its_outcome_is_not_recorded_when_the_ledger_failed(vendor, which):
    """The vendor takes the change, and then the ledger cannot be written (its path is a directory now): the door
    says the call ran and that its outcome was not recorded, in the engine's own receipt words."""
    vendor.upid = {"v": INF}
    log = os.environ["PROXIMO_AUDIT_LOG"]
    answer = vendor.call

    def call(method: str, path: str, params: Any = None) -> Any:
        out = answer(method, path, params)
        if method != "GET":                                            # the change is taken; now the ledger breaks
            os.rename(log, log + ".kept")
            os.mkdir(log)
        return out

    vendor.call = call
    said = _said(which)
    assert len(vendor.sent) == 1
    assert "the call ran (intent " in said and "outcome not recorded: the ledger could not be written" in said, said
    assert "its outcome is in the ledger" not in said and "do not send it again" in said, said
    _facts_are(which, recorded=False)


@pytest.mark.parametrize("which", DOORS)
def test_a_read_that_cannot_be_written_is_refused_alike_and_says_no_call_ran(vendor, which):
    vendor.answers[thc.STATUS] = {"v": INF, "w": float("nan")}
    if which == "shell":
        from proximo.core.doors import cli
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(["pve", "GET", thc.STATUS])
        said = err.getvalue()
        assert code == 2 and out.getvalue() == "", (code, out.getvalue())
    else:
        args = {"plane": "pve", "path": thc.STATUS}
        if which == "rest":
            from proximo.core.doors import http
            status, text = asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER),
                                                       "/tools/proximo_read", args))
            said = json.loads(text)["error"]
        elif which == "mcp-http":
            said = json.loads(asyncio.run(lib._mcp_post(lib.MODES["json"], "proximo_read", args)).text)[
                "result"]["content"][0]["text"]
        else:
            from proximo.core.doors.a2a import door as a2a
            body = {"jsonrpc": "2.0", "id": "r", "method": "SendMessage",
                    "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER", "parts": [
                        {"data": {"tool": "proximo_read", "params": args}}]}}}
            task = asyncio.run(lib._a2a_post(a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER), body)).json()
            said = task["result"]["task"]["status"]["message"]["parts"][0]["text"]
    assert "NaN, or an infinity" in said and "the call ran" not in said, said


def test_mcp_says_a_lone_surrogate_call_ran_without_its_outcome_when_the_ledger_failed(vendor):
    """MCP's own limit (a lone surrogate it cannot write in a frame) speaks through the same rule: the outcome row
    was not written, so the sentence says so, never that it is in the ledger."""
    vendor.upid = "a\ud800b"
    log = os.environ["PROXIMO_AUDIT_LOG"]
    answer = vendor.call

    def call(method: str, path: str, params: Any = None) -> Any:
        out = answer(method, path, params)
        if method != "GET":
            os.rename(log, log + ".kept")
            os.mkdir(log)
        return out

    vendor.call = call
    said = _mcp_http()
    assert "outcome not recorded" in said and "its outcome is in the ledger" not in said, said
    assert "the shell, REST and A2A doors return it" in said, said


@pytest.mark.parametrize("depth", range(26, 35))
def test_an_a2a_answer_the_library_cannot_carry_still_says_the_call_ran(vendor, depth):
    """A2A's own exit, past what `unwritable` foresees: a confirmed PUT whose answer is nested near the depth the
    protobuf library stops reading. Today the data part is judged on the wire and left out, so the task completes;
    if a copy the library cannot carry ever reached the SDK, the caller would still read that the call ran (held by
    a plant of the old in-memory judgement)."""
    deep: Any = "bottom"
    for _ in range(depth):
        deep = {"in": deep}
    vendor.upid = deep
    from proximo.core.doors.a2a import door as a2a
    app = a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER)
    body = {"jsonrpc": "2.0", "id": "deep", "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                   "parts": [{"data": {"tool": "proximo_call", "params": PUT}}]}}}
    r = asyncio.run(lib._a2a_post(app, body))
    task = r.json()["result"]["task"]                                  # a task, not a JSON-RPC error
    assert len(vendor.sent) == 1
    if task["status"]["state"] == "TASK_STATE_COMPLETED":
        return
    said = task["status"]["message"]["parts"][0]["text"]
    assert "the call ran and its outcome is in the ledger" in said, said


@pytest.mark.parametrize("which", DOORS)
def test_the_sentence_names_where_the_number_is_and_never_its_value(vendor, which):
    """One NaN in one row of many refuses the answer; the sentence names the key path where it is (the path only),
    so the operator knows which field to leave out with `fields=`."""
    vendor.answers[thc.STATUS] = {"rows": [{"name": "a", "v": 1.5}, {"name": "b", "v": float("nan")}]}
    args = {"plane": "pve", "path": thc.STATUS}
    if which == "shell":
        from proximo.core.doors import cli
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            cli.main(["pve", "GET", thc.STATUS])
        said = err.getvalue()
    elif which == "rest":
        from proximo.core.doors import http
        said = json.loads(asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER),
                                                      "/tools/proximo_read", args))[1])["error"]
    elif which == "mcp-http":
        said = json.loads(asyncio.run(lib._mcp_post(lib.MODES["json"], "proximo_read", args)).text)[
            "result"]["content"][0]["text"]
    else:
        from proximo.core.doors.a2a import door as a2a
        body = {"jsonrpc": "2.0", "id": "r", "method": "SendMessage",
                "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER", "parts": [
                    {"data": {"tool": "proximo_read", "params": args}}]}}}
        task = asyncio.run(lib._a2a_post(a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER), body)).json()
        said = task["result"]["task"]["status"]["message"]["parts"][0]["text"]
    assert "at data.rows[1].v" in said and "1.5" not in said, said


def _refused(which: str, tool: str, args: dict[str, Any], argv: list[str]) -> str:
    """What a door says when it does not answer: the shell's stderr, REST's error, the MCP or A2A error text."""
    if which == "shell":
        from proximo.core.doors import cli
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = cli.main(argv)
        assert code == 2 and out.getvalue() == "", (code, out.getvalue())
        return err.getvalue()
    if which == "rest":
        from proximo.core.doors import http
        return json.loads(asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER), f"/tools/{tool}",
                                                      args))[1])["error"]
    if which == "mcp-http":
        return json.loads(asyncio.run(lib._mcp_post(lib.MODES["json"], tool, args)).text)[
            "result"]["content"][0]["text"]
    from proximo.core.doors.a2a import door as a2a
    body = {"jsonrpc": "2.0", "id": "r", "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER", "parts": [
                {"data": {"tool": tool, "params": args}}]}}}
    task = asyncio.run(lib._a2a_post(a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER), body)).json()
    return task["result"]["task"]["status"]["message"]["parts"][0]["text"]


@pytest.mark.parametrize("which", DOORS)
def test_a_nan_in_the_record_a_call_captures_is_said_as_the_nan_not_as_the_ledger(vendor, which):
    """The record a confirmed call must capture first holds a NaN: the ledger cannot hold it, so the call does not
    run, and the door says why in the words of the NaN, never "fix PROXIMO_AUDIT_LOG" for a healthy ledger."""
    vendor.answers[thc.CONFIG] = {"description": "old", "v": float("nan")}
    said = _refused(which, "proximo_call", PUT,
                    ["pve", "PUT", thc.CONFIG, "description=new", "--confirm", "--wait", "0"])
    assert "NaN, or an infinity" in said and "PROXIMO_AUDIT_LOG" not in said, said
    assert " at v;" in said and "its approval is not spent" in said and vendor.sent == [], said


def test_the_open_document_describes_the_ran_and_the_unknown_body():
    """REST's OpenAPI document says what a 200 may be beside an answer: the facts of a call that ran, or of one not
    known to have run, with their two words; and that a 502 is a failure or a refusal, never one with `code`."""
    from types import SimpleNamespace

    from proximo.core.doors.rest import build_openapi
    tool = SimpleNamespace(name="proximo_call", description="", inputSchema={"type": "object"},
                           input_schema={"type": "object"})        # the field each mcp major spells
    doc = build_openapi([tool])
    responses = doc["paths"]["/tools/proximo_call"]["post"]["responses"]
    ran = responses["200"]["content"]["application/json"]["schema"]["oneOf"][1]
    assert set(ran["required"]) == {"error", "code", "ran", "intent", "undo", "recorded"}, ran
    assert ran["properties"]["code"]["enum"] == ["ran_answer_unwritable", "ran_unknown"], ran
    assert "ran_unknown" in responses["200"]["description"] and "code" in responses["502"]["description"]


EXEC_LOST = "exec outcome not recorded: the ledger could not be written after the status read"


def test_a_guest_execs_own_outcome_row_lost_is_not_said_recorded(capsys):
    """A guest exec whose status-read row could not be written carries that under `exec.receipt`, beside a call row
    that was written: `recorded` is false (not every outcome row the answer stands for is on the chain), and the
    sentence says which one is missing. On the shell: the facts on stdout, the sentence on stderr."""
    from proximo.core.doors import cli
    from proximo.core.engine import unwritable
    answer = {"intent": "i-exec", "undo": None, "data": {"pid": 7}, "bad": float("nan"),
              "exec": {"pid": 7, "exited": True, "receipt": EXEC_LOST}}
    facts = unwritable.shape(answer)
    assert facts == {"ran": True, "intent": "i-exec", "undo": None, "recorded": False}, facts
    said = unwritable.ran(answer)
    assert said is not None and EXEC_LOST in said and "outcome is in the ledger" not in said, said
    assert "its own row is in the ledger" in said and "do not send it again" in said, said
    cli._answer(answer)
    out, err = capsys.readouterr()
    assert json.loads(out) == {"code": "ran_answer_unwritable", **facts} and EXEC_LOST in err, (out, err)


def test_both_rows_lost_are_both_said():
    from proximo.core.engine import unwritable
    top = "outcome not recorded: the ledger could not be written after the vendor answered"
    said = unwritable.ran({"intent": "i", "receipt": top, "exec": {"receipt": EXEC_LOST}})
    assert said is not None and top in said and EXEC_LOST in said, said
    assert unwritable.shape({"intent": "i", "exec": {"receipt": EXEC_LOST}})["recorded"] is False
    assert unwritable.shape({"intent": "i", "exec": {"pid": 7}})["recorded"] is True
