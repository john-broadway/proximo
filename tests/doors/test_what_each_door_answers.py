"""What each door answers to one fixed set of calls: the answers that ran, and each kind of refusal.

Each door runs a call with `tools.run`, so a test that compares one door with another compares one
function with itself. This test compares each door with a record, `tests/data/each_door_answers.json`.
A change to the status, the sentence or the ledger rows of a door changes the record. A person reads
the change before they keep it.

For a call that ran, the record holds the keys of the answer. Other tests hold the values.
"""
from __future__ import annotations

import asyncio
import contextlib
import io
import json
import os
import re
import uuid
from pathlib import Path
from typing import Any

import pytest

import test_hidden_characters_in_vendor_data as thc
import test_safety_holds_at_every_door as seam
import test_the_library_exits_escape_hidden_characters as lib

vendor = thc.vendor
RECORD = Path(__file__).parent.parent / "data" / "each_door_answers.json"
ON = {"remote": "pve"}
ONE_PATH = "cluster backup"        # words that match one published POST path
PUT = {**ON, "method": "PUT", "path": thc.CONFIG, "args": {"memory": "8192"}}

#: name -> (tool, arguments). A tool or arguments that are not JSON text and a JSON object are sent as they are.
#: (None, None) is a line that only the shell has.
CALLS: dict[str, tuple[Any, Any]] = {
    # --- calls that run
    "find": ("proximo_find", {"query": "list datastores"}),
    "find, a limit": ("proximo_find", {"query": "stop vm", "limit": 2}),
    "plan": ("proximo_plan", PUT),
    "read": ("proximo_read", {**ON, "path": thc.STATUS}),
    "read, an optional argument is null": ("proximo_read", {**ON, "path": thc.STATUS, "fields": None}),
    "call, no confirm": ("proximo_call", PUT),
    "call, confirm is false": ("proximo_call", {**PUT, "confirm": False}),
    "call, confirm": ("proximo_call", {**PUT, "confirm": True}),
    "call, confirm and a wait of 0": ("proximo_call", {**PUT, "confirm": True, "wait": 0}),
    "read, since": ("proximo_read", {**ON, "path": thc.STATUS, "since": "24h"}),
    "read, a wait": ("proximo_read", {**ON, "path": thc.STATUS, "wait": 5}),
    "read, diagnose": ("proximo_read", {**ON, "path": "/nodes/pve1", "diagnose": True}),
    "read, words for the path": ("proximo_read", {**ON, "path": "storage content"}),
    "plan, words for the path": ("proximo_plan", {**ON, "method": "POST", "path": "storage content"}),
    "plan, words that match one path": ("proximo_plan", {**ON, "method": "POST", "path": ONE_PATH}),
    "ledger entries": ("proximo_ledger_entries", {"limit": 3}),
    "ledger verify": ("proximo_ledger_verify", {}),
    # --- the tool or the arguments are wrong
    "no tool has that name": ("pve_list_guests", {}),
    "the name of the tool is a list": (["proximo_read"], {}),
    "the arguments are a list": ("proximo_find", ["list datastores"]),
    "a required argument is not there": ("proximo_read", dict(ON)),
    "a required argument is null": ("proximo_read", {**ON, "path": None}),
    "an argument that the tool does not declare": ("proximo_read", {**ON, "path": thc.STATUS, "target": "other"}),
    "a number as text": ("proximo_find", {"query": "list datastores", "limit": "5"}),
    "true for a number": ("proximo_find", {"query": "list datastores", "limit": True}),
    "5.0 for a whole number": ("proximo_find", {"query": "list datastores", "limit": 5.0}),
    "5.5 for a whole number": ("proximo_find", {"query": "list datastores", "limit": 5.5}),
    "a number for text": ("proximo_find", {"query": 5}),
    "text for an object": ("proximo_plan", {**PUT, "args": "memory=8192"}),
    "confirm is the text yes": ("proximo_call", {**PUT, "confirm": "yes"}),
    "confirm is the number 1": ("proximo_call", {**PUT, "confirm": 1}),
    "confirm is the text true": ("proximo_call", {**PUT, "confirm": "true"}),
    "a product that is not one": ("proximo_find", {"query": "list datastores", "product": "esxi"}),
    "a remote that is not one": ("proximo_read", {"remote": "nope", "path": thc.STATUS}),
    "a remote is not named": ("proximo_read", {"path": thc.STATUS}),
    # --- the tool refuses
    "a path that Proxmox does not publish": ("proximo_read", {**ON, "path": "/nodes/pve1/no-such-thing"}),
    "a field that no row has": ("proximo_read", {**ON, "path": thc.STATUS, "fields": "nope"}),
    "a ledger filter with an old name": ("proximo_ledger_entries", {"action": "core.execute"}),
    "call, words for the path": ("proximo_call", {**PUT, "path": "storage content", "confirm": True}),
    "call, a path with no slash": ("proximo_call", {**PUT, "path": thc.CONFIG[1:], "confirm": True}),
    "undo, no capture has that id": ("proximo_call", {**ON, "method": "undo", "path": "0" * 32}),
    "undo with confirm, no capture has that id": (
        "proximo_call", {**ON, "method": "undo", "path": "0" * 32, "confirm": True}),
    "undo with arguments": ("proximo_call", {**ON, "method": "undo", "path": "0" * 32, "args": {"a": "1"}}),
    # --- lines that only the shell has (no tool takes them)
    "shell: a confirmed call with --fields": (None, None),
    "shell: a confirmed call with --since": (None, None),
    "shell: --plan and --confirm": (None, None),
    "shell: diagnose with a parameter": (None, None),
    "shell: a parameter two times": (None, None),
}

#: name -> the same call as a line of the shell. The shell has no line for a wrong JSON type: each
#: word of a line is text, and the shell makes the type that the tool takes.
AT = ["--remote", "pve"]
SHELL: dict[str, list[str]] = {
    "find": ["find", "list", "datastores"],
    "find, a limit": ["find", "stop", "vm", "--limit", "2"],
    "plan": ["PUT", thc.CONFIG, "memory=8192", "--plan", *AT],
    "read": ["GET", thc.STATUS, *AT],
    "call, no confirm": ["PUT", thc.CONFIG, "memory=8192", *AT],
    "a remote is not named": ["GET", thc.STATUS],
    "ledger entries": ["ledger", "entries", "--limit", "3"],
    "ledger verify": ["ledger", "verify"],
    "no tool has that name": ["pve_list_guests"],
    "a required argument is not there": ["GET"],
    "a number as text": ["find", "list", "datastores", "--limit", "five"],
    "a product that is not one": ["find", "list", "datastores", "--product", "esxi"],
    "a remote that is not one": ["GET", thc.STATUS, "--remote", "nope"],
    "a path that Proxmox does not publish": ["GET", "/nodes/pve1/no-such-thing", *AT],
    "a field that no row has": ["GET", thc.STATUS, "--fields", "nope", *AT],
    "a ledger filter with an old name": ["ledger", "entries", "--action", "core.execute"],
    "call, confirm": ["PUT", thc.CONFIG, "memory=8192", "--confirm", *AT],
    "call, confirm and a wait of 0": ["PUT", thc.CONFIG, "memory=8192", "--confirm", "--wait", "0", *AT],
    "read, since": ["GET", thc.STATUS, "--since", "24h", *AT],
    "read, a wait": ["GET", thc.STATUS, "--wait", "5", *AT],
    "read, diagnose": ["GET", "/nodes/pve1", "--diagnose", *AT],
    "read, words for the path": ["GET", "storage content", *AT],
    "plan, words for the path": ["POST", "storage content", "--plan", *AT],
    "plan, words that match one path": ["POST", ONE_PATH, *AT],
    "call, words for the path": ["PUT", "storage content", "memory=8192", "--confirm", *AT],
    "call, a path with no slash": ["PUT", thc.CONFIG[1:], "memory=8192", "--confirm", *AT],
    "undo, no capture has that id": ["undo", "0" * 32, *AT],
    "undo with confirm, no capture has that id": ["undo", "0" * 32, "--confirm", *AT],
    "undo with arguments": ["undo", "0" * 32, "a=1", *AT],
    "shell: a confirmed call with --fields": ["PUT", thc.CONFIG, "memory=8192", "--confirm", "--fields", "a,b", *AT],
    "shell: a confirmed call with --since": ["PUT", thc.CONFIG, "memory=8192", "--confirm", "--since", "24h", *AT],
    "shell: --plan and --confirm": ["PUT", thc.CONFIG, "memory=8192", "--plan", "--confirm", *AT],
    "shell: diagnose with a parameter": ["GET", "/nodes/pve1", "a=1", "--diagnose", *AT],
    "shell: a parameter two times": ["PUT", thc.CONFIG, "memory=8192", "memory=4096", "--confirm", *AT],
}

_ID = re.compile(r"\b[0-9a-f]{12,64}\b|\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b")


def _said(text: Any) -> Any:
    """A sentence with each id in it made one fixed word, and the path of the ledger made one too."""
    if not isinstance(text, str):
        return text
    return _ID.sub("<id>", text.replace(os.environ["PROXIMO_LEDGER_LOG"], "<ledger>"))


def _rows() -> list[dict[str, Any]]:
    path = os.environ["PROXIMO_LEDGER_LOG"]
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def _rest(tool: Any, args: Any) -> dict[str, Any]:
    from proximo.doors import rest
    if not isinstance(tool, str):
        return {"not sent": "the name of the tool is the path of the request"}
    status, text = asyncio.run(seam._asgi_post(rest.build_app(token=seam.NET_BEARER), f"/tools/{tool}", args))
    body = json.loads(text)
    if status == 200:
        return {"status": status, "keys": sorted(body)}
    return {"status": status, "error": _said(body.get("error")), "keys": sorted(body)}


def _mcp(tool: Any, args: Any) -> dict[str, Any]:
    r = asyncio.run(lib._mcp_post(True, tool, args))
    frame = r.json()
    if "error" in frame:                            # the frame itself was refused: a JSON-RPC error
        return {"status": r.status_code, "rpc error": frame["error"]["code"],
                "message": _said(frame["error"]["message"])}
    result = frame["result"]
    if result.get("isError"):
        return {"status": r.status_code, "isError": True, "text": [_said(b.get("text")) for b in result["content"]]}
    return {"status": r.status_code, "isError": False, "keys": sorted(result["structuredContent"]),
            "text is the answer": json.loads(result["content"][0]["text"]) == result["structuredContent"]}


def _a2a(tool: Any, args: Any) -> dict[str, Any]:
    from proximo.doors import a2a
    app = a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER)
    body = {"jsonrpc": "2.0", "id": "call", "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                   "parts": [{"data": {"tool": tool, "params": args}}]}}}
    r = asyncio.run(lib._a2a_post(app, body))
    frame = r.json()
    if "error" in frame:
        return {"status": r.status_code, "rpc error": frame["error"]["code"],
                "message": _said(frame["error"]["message"])}
    task = frame["result"]["task"]
    state = task["status"]["state"]
    if state != "TASK_STATE_COMPLETED":
        parts = task["status"].get("message", {}).get("parts", [])
        return {"state": state, "text": [_said(p.get("text")) for p in parts]}
    (text,) = [p for p in task["artifacts"][0]["parts"] if p.get("mediaType") == "application/json"]
    return {"state": state, "keys": sorted(json.loads(text["text"]))}


def _shell(argv: list[str]) -> dict[str, Any]:
    """The exit code, the keys of the JSON on stdout and the lines on stderr of one line of the shell."""
    from proximo.doors import shell
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = shell.main(argv)
    try:
        printed = json.loads(out.getvalue())
        stdout: Any = {"keys": sorted(printed)} if isinstance(printed, dict) else type(printed).__name__
    except ValueError:
        stdout = _said(out.getvalue())
    return {"exit": code, "stdout": stdout, "stderr": _said(err.getvalue()).splitlines()}


DOORS = {"rest": _rest, "mcp-http": _mcp, "a2a": _a2a}


def _observed(call: str) -> dict[str, Any]:
    """What each door answers to `call`, and the actions of the ledger rows that the call wrote."""
    from proximo.core.ledger import LedgerConfig
    from proximo.core.ledger_open import open_ledger
    tool, args = CALLS[call]
    out: dict[str, Any] = {"call": call}
    open_ledger(LedgerConfig.from_environment()).record("task", path="pve:a-row-from-before", outcome="ok", detail={})
    for door, send in DOORS.items():
        if tool is None:            # a line that only the shell has
            break
        before = len(_rows())
        answer = send(tool, args)
        answer["rows"] = [row["action"] for row in _rows()[before:] if not row["action"].startswith("door_")]
        out[door] = answer
    if call in SHELL:
        before = len(_rows())
        out["shell"] = _shell(SHELL[call])
        out["shell"]["rows"] = [row["action"] for row in _rows()[before:]]
    return out


def _recorded(call: str) -> dict[str, Any] | None:
    if not RECORD.exists():
        return None
    return json.loads(RECORD.read_text(encoding="utf-8")).get(call)


@pytest.mark.parametrize("call", CALLS, ids=CALLS)
def test_each_door_answers_what_the_record_says(vendor, call):
    pytest.importorskip("a2a", reason="the [a2a] extra is not installed")
    assert _observed(call) == _recorded(call)


def test_the_record_holds_no_call_that_is_not_made():
    assert sorted(json.loads(RECORD.read_text(encoding="utf-8"))) == sorted(CALLS)
    assert set(SHELL) <= set(CALLS)
