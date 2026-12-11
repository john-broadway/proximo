"""The same call answers the same object on every door: A2A's answer parses to exactly what
REST's body and the MCP text block (stdio's call path and over HTTP) parse to, compared as parsed values. A
confirmed call writes a new undo capture each time it runs, so `undo.id` is set aside; nothing else is."""
from __future__ import annotations

import asyncio
import json
import uuid

import pytest

import test_hidden_characters_in_vendor_data as thc
import test_safety_holds_at_every_door as seam
import test_the_library_exits_escape_hidden_characters as lib

vendor = thc.vendor
LONG = "comment-" + "c" * 2000

CALLS = {
    "read": ("proximo_read", {"plane": "pve", "path": thc.STATUS}),
    "plan, a long argument": ("proximo_plan", {"plane": "pve", "method": "PUT", "path": thc.CONFIG,
                                               "args": {"description": LONG}}),
    "call, a long argument": ("proximo_call", {"plane": "pve", "method": "PUT", "path": thc.CONFIG,
                                               "args": {"description": LONG}}),
    "call, confirmed": ("proximo_call", {"plane": "pve", "method": "PUT", "path": thc.CONFIG,
                                         "args": {"description": LONG}, "confirm": True, "wait": 0}),
}

def _a2a_text(tool: str, args: dict) -> object:
    """The A2A answer from its application/json text part, the part a Struct cannot change."""
    from proximo.core.doors.a2a import door as a2a
    app = a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER)
    body = {"jsonrpc": "2.0", "id": "same", "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                   "parts": [{"data": {"tool": tool, "params": args}}]}}}
    task = asyncio.run(lib._a2a_post(app, body)).json()["result"]["task"]
    assert task["status"]["state"] == "TASK_STATE_COMPLETED", task["status"]
    (text,) = [p for p in task["artifacts"][0]["parts"] if p.get("mediaType") == "application/json"]
    return json.loads(text["text"])


def _exact(a: object, b: object) -> bool:
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


@pytest.mark.parametrize("call", CALLS, ids=CALLS)
def test_a2a_rest_and_mcp_hand_back_one_identical_object(vendor, call):
    """Compared as JSON values, exactly: an integer only to an integer. A2A's answer is its application/json text
    part, the bytes REST writes, so 87 is 87 there too, not the Struct's 87.0."""
    tool, args = CALLS[call]
    confirmed = bool(args.get("confirm"))
    answers = {which: thc._emitted(which, tool, args)[1] for which in ("rest", "mcp-stdio", "mcp-http")}
    answers["a2a"] = _a2a_text(tool, args)
    # a confirmed call writes a new undo capture each run (one run per door here): its id is the one field set aside
    shown = {which: {**answer, "undo": {**answer["undo"], "id": "<run>"}} if confirmed else answer
             for which, answer in answers.items()}
    assert all(_exact(shown[which], shown["rest"]) for which in shown), {
        w: sorted(k for k in set(shown[w]) | set(shown["rest"]) if shown[w].get(k) != shown["rest"].get(k))
        for w in shown}
    if not confirmed and tool != "proximo_read":
        assert answers["a2a"]["arguments"]["description"] == LONG



@pytest.mark.parametrize("value", [{"name": "a\ud800b", "list": ["a\ud800b"], "a\ud800b": 1},
                                   {"n": 87, "huge": 2**60 + 1, "neg": -(2**62)}], ids=["lone-surrogate", "numbers"])
def test_a_vendors_value_is_the_same_on_the_shell_rest_and_a2a(vendor, value):
    """A vendor's lone surrogate and an integer past 2**53 come back, the same value, on every door
    that writes its own text, A2A's application/json part included. MCP cannot write a lone surrogate in a frame
    and says so (test_a_lone_surrogate_from_the_vendor_comes_back.py)."""
    vendor.answers[thc.STATUS] = value
    rest = thc._emitted("rest", "proximo_read", {"plane": "pve", "path": thc.STATUS})[1]
    shell = thc._shell_emitted(["pve", "GET", thc.STATUS])[1]
    a2a = _a2a_text("proximo_read", {"plane": "pve", "path": thc.STATUS})
    assert _exact(rest, shell) and _exact(rest, a2a) and _exact(rest["data"], value)


def test_a_callers_integer_is_the_same_call_on_every_door(vendor):
    """A caller's 8192 is the integer 8192 on every door, A2A's Struct included, so the plan and its
    consent id are one; A2A's text part is the compared value."""
    args = {"plane": "pve", "method": "PUT", "path": thc.CONFIG, "args": {"memory": 8192}}
    plans = {which: thc._emitted(which, "proximo_plan", args)[1] for which in ("rest", "mcp-stdio", "mcp-http")}
    plans["a2a"] = _a2a_text("proximo_plan", args)
    assert len({plan["consent_id"] for plan in plans.values()}) == 1
    assert all(_exact(plan, plans["rest"]) for plan in plans.values())
    assert _exact(plans["a2a"]["arguments"], {"memory": 8192})


REFUSED = "holds NaN or an infinity, a number JSON cannot write"


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity", "1e400"])
@pytest.mark.parametrize("which", ["rest", "mcp-http", "a2a-text", "a2a-data"])
def test_nan_or_an_infinity_in_an_argument_is_refused_alike_on_every_door(vendor, which, token):
    """Python's JSON reader takes the bare tokens NaN and Infinity, and reads 1e400 as an infinity; none is a JSON
    number. Every door that reads a JSON request refuses such an argument with one sentence, before anything is
    planned or sent. (The shell sends every k=v value as text, so it never holds one. The MCP library of major 1
    turns such a number into null before Proximo sees the call, so there the plan shows null: the library's
    change, stated in known-issues.md.)"""
    args = {"plane": "pve", "method": "PUT", "path": thc.CONFIG, "args": {"memory": 1}}
    body = json.dumps(args).replace('"memory": 1', f'"memory": {token}')
    if which == "rest":
        from proximo.core.doors import http
        status, text = asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER), "/tools/proximo_plan",
                                                   json.loads(body)))
        said = json.loads(text)["error"]
        assert status != 200
    elif which == "mcp-http":
        from proximo.core.doors import mcpcompat
        r = asyncio.run(lib._mcp_post(lib.MODES["json"], "proximo_plan", json.loads(body)))
        result = json.loads(r.text)["result"]
        if mcpcompat.MCP_MAJOR == 1:
            assert json.loads(result["content"][0]["text"])["arguments"] == {"memory": None}, r.text[:300]
            assert vendor.sent == []
            return
        assert result.get("isError") is True, r.text[:300]
        said = result["content"][0]["text"]
    else:
        from proximo.core.doors.a2a import door as a2a
        call = {"tool": "proximo_plan", "params": json.loads(body)}
        part = {"text": json.dumps(call), "mediaType": "application/json"} if which == "a2a-text" else {"data": call}
        message = {"messageId": str(uuid.uuid4()), "role": "ROLE_USER", "parts": [part]}
        r = asyncio.run(lib._a2a_post(a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER), {
            "jsonrpc": "2.0", "id": "n", "method": "SendMessage", "params": {"message": message}}))
        task = r.json()["result"]["task"]
        assert task["status"]["state"] == "TASK_STATE_FAILED", r.text[:300]
        said = task["status"]["message"]["parts"][0]["text"]
    assert REFUSED in said and "memory" in said, said
    assert vendor.sent == []
