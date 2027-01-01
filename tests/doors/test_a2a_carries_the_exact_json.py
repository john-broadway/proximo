"""A2A carries an answer as the JSON text every door writes, and takes a call as JSON text too.

The `result` artifact's last part is the answer as `application/json` text, the bytes REST writes for the same
call. The protobuf `Struct` data part before it is sent only when it holds the same values. A call sent as a data part
has its integral doubles sent on as integers, so the consent id is the same on every door."""
from __future__ import annotations

import asyncio
import json
import os
import uuid
from time import monotonic
from typing import Any

import pytest

import test_hidden_characters_in_vendor_data as thc
import test_safety_holds_at_every_door as seam
import test_the_library_exits_escape_hidden_characters as lib
from conftest import DOOR_WAIT_SECONDS

vendor = thc.vendor
HUGE = 2**60 + 1
NUMBERS = {"n": 87, "huge": HUGE, "neg": -(2**62), "small": -3, "real": 0.5}


def _deep(n: int) -> Any:
    value: Any = "bottom"
    for _ in range(n):
        value = {"in": value}
    return value


def _send(tool: str, params: dict[str, Any], as_text: bool = False) -> dict[str, Any]:
    """A blocking SendMessage, the call as a data part or as JSON text; the finished task as JSON."""
    from proximo.doors import a2a as a2a
    app = a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER)
    call = {"tool": tool, "params": params}
    part = {"text": json.dumps(call), "mediaType": "application/json"} if as_text else {"data": call}
    body = {"jsonrpc": "2.0", "id": "b2", "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER", "parts": [part]}}}
    r = asyncio.run(lib._a2a_post(app, body))
    task = r.json()["result"]["task"]
    assert task["status"]["state"] == "TASK_STATE_COMPLETED", r.text[:600]
    return task


def _parts(task: dict[str, Any]) -> list[dict[str, Any]]:
    (result,) = [a for a in task["artifacts"] if a.get("name") == "result"]
    return result["parts"]


def _text(task: dict[str, Any]) -> dict[str, Any]:
    last = _parts(task)[-1]
    assert last.get("mediaType") == "application/json", last
    return json.loads(last["text"])


def _data(task: dict[str, Any]) -> list[Any]:
    return [p["data"] for p in _parts(task) if "data" in p]


def _rest(tool: str, args: dict[str, Any]) -> dict[str, Any]:
    return thc._emitted("rest", tool, args)[1]


def _exact(a: Any, b: Any) -> bool:
    """Equal as JSON values, an integer only to an integer (87 is not 87.0)."""
    return json.dumps(a, sort_keys=True) == json.dumps(b, sort_keys=True)


@pytest.mark.parametrize("value", [NUMBERS, _deep(150), {"name": "a\ud800b"}], ids=["numbers", "150-deep", "lone"])
def test_the_text_part_is_rests_answer_value_for_value(vendor, value):
    vendor.answers[thc.STATUS] = value
    task = _send("proximo_read", {"remote": "pve", "path": thc.STATUS})
    rest = _rest("proximo_read", {"remote": "pve", "path": thc.STATUS})
    assert _exact(_text(task), rest) and _exact(rest["data"], value)
    assert _data(task) == []                       # a Struct cannot hold any of these exactly: no copy is sent


def test_the_data_part_is_sent_beside_when_it_is_exact(vendor):
    vendor.answers[thc.STATUS] = {"n": 87, "name": "x", "on": True, "none": None}
    task = _send("proximo_read", {"remote": "pve", "path": thc.STATUS})
    (data,) = _data(task)
    assert _parts(task)[0]["data"] == data == _text(task)   # the first part; the same values (87 == 87.0)


@pytest.mark.parametrize("as_text", [False, True], ids=["data-part", "json-text"])
def test_a_callers_integer_reaches_the_engine_as_an_integer(vendor, as_text):
    args = {"remote": "pve", "method": "PUT", "path": thc.CONFIG, "args": {"memory": 8192}}
    plan = _text(_send("proximo_plan", args, as_text))
    rest = _rest("proximo_plan", args)
    assert plan["consent_id"] == rest["consent_id"]
    assert _exact(plan["arguments"], {"memory": 8192})
    _send("proximo_call", {**args, "confirm": True, "wait": 0}, as_text)
    (sent,) = [params for _, _, params in vendor.sent]
    assert sent == {"memory": 8192} and type(sent["memory"]) is int


def test_an_integer_past_2_53_sent_as_json_text_is_the_callers(vendor):
    args = {"remote": "pve", "method": "PUT", "path": thc.CONFIG, "args": {"memory": HUGE}}
    plan = _text(_send("proximo_plan", args, as_text=True))
    assert plan["arguments"]["memory"] == HUGE and plan["consent_id"] == _rest("proximo_plan", args)["consent_id"]


def test_a_struct_double_at_or_past_2_53_is_sent_on_as_the_double_it_is(vendor):
    """The door claims no digits that the Struct lost. 2**60 + 1 in a Struct is already 2.0**60. 2**53 + 1 is already
    2.0**53, the double that stands for both integers. Each value stays that double. JSON text carries the integer.
    Below 2**53 a whole double is the integer it can only be."""
    args = {"remote": "pve", "method": "PUT", "path": thc.CONFIG,
            "args": {"memory": HUGE, "cores": 2**53 + 1, "sockets": 2**53 - 1}}
    plan = _text(_send("proximo_plan", args))
    assert plan["arguments"] == {"memory": float(2**60), "cores": float(2**53), "sockets": 2**53 - 1}
    assert [type(plan["arguments"][k]) for k in ("memory", "cores", "sockets")] == [float, float, int]


def _send_parts(parts: list[dict[str, Any]]) -> dict[str, Any]:
    from proximo.doors import a2a as a2a
    app = a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER)
    body = {"jsonrpc": "2.0", "id": "p", "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER", "parts": parts}}}
    return asyncio.run(lib._a2a_post(app, body)).json()["result"]["task"]


@pytest.mark.parametrize("text_first", [True, False], ids=["text-then-data", "data-then-text"])
def test_a_call_sent_both_ways_runs_the_text_parts_call_and_records_exactly_that(vendor, text_first):
    """A message can carry a call as JSON text and as a data part. The door then runs the call of the text part, in
    either order. The ledger's rows record what ran."""
    call = {"remote": "pve", "method": "PUT", "path": thc.CONFIG, "confirm": True, "wait": 0}
    text = {"text": json.dumps({"tool": "proximo_call", "params": {**call, "args": {"memory": 8192}}}),
            "mediaType": "Application/JSON"}
    data = {"data": {"tool": "proximo_call", "params": {**call, "args": {"memory": 1024}}}}
    task = _send_parts([text, data] if text_first else [data, text])
    assert task["status"]["state"] == "TASK_STATE_COMPLETED", task
    assert [params for _, _, params in vendor.sent] == [{"memory": 8192}]
    with open(os.environ["PROXIMO_LEDGER_LOG"], encoding="utf-8") as f:
        rows = [r for r in map(json.loads, f) if r.get("action") == "execute" and r.get("outcome") == "executing"]
    assert len(rows) == 1 and rows[0]["detail"]["args"] == {"memory": 8192}


@pytest.mark.parametrize("how", ["data-part", "json-text-nan", "json-text-1e400"])
def test_nan_or_an_infinity_as_an_argument_is_refused_with_the_sentence_every_door_gives(vendor, how):
    params = {"remote": "pve", "method": "PUT", "path": thc.CONFIG, "args": {"memory": 1}}
    part: dict[str, Any]
    if how == "data-part":                               # the request's own JSON carries the bare token NaN
        part = {"data": {"tool": "proximo_plan", "params": {**params, "args": {"memory": float("nan")}}}}
    else:
        token = "NaN" if how == "json-text-nan" else "1e400"
        call = json.dumps({"tool": "proximo_plan", "params": params}).replace('"memory": 1', f'"memory": {token}')
        part = {"text": call, "mediaType": "application/json"}
    task = _send_parts([part])
    said = json.dumps(task["status"])
    assert task["status"]["state"] == "TASK_STATE_FAILED" and "holds NaN or an infinity" in said, said
    assert vendor.sent == []


async def _official(app: Any, call: dict[str, Any], keep: bool) -> Any:
    """The official client sends `call` (returnImmediately when `keep`, then GetTask until it is done)."""
    import httpx
    from a2a.client import A2ACardResolver, ClientConfig, ClientFactory
    from a2a.helpers.proto_helpers import new_data_message
    from a2a.types.a2a_pb2 import GetTaskRequest, SendMessageConfiguration, SendMessageRequest, TaskState
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=seam.BASE,
                                 headers=seam.BEARER, timeout=20) as hx:
        card = await A2ACardResolver(hx, seam.BASE).get_agent_card()
        client = ClientFactory(ClientConfig(httpx_client=hx, streaming=False, polling=False)).create(card)
        request = SendMessageRequest(message=new_data_message(call),
                                     configuration=SendMessageConfiguration(return_immediately=keep))
        task = None
        async for resp in client.send_message(request):
            if resp.HasField("task"):
                task = resp.task
        assert task is not None
        # The wait ends when the task ends. Its limit only stops a hang, so a loaded box does not fail the test.
        end = monotonic() + DOOR_WAIT_SECONDS
        while keep:
            task = await client.get_task(GetTaskRequest(id=task.id))
            if task.status.state not in (TaskState.TASK_STATE_SUBMITTED, TaskState.TASK_STATE_WORKING):
                break
            assert monotonic() < end, f"the task did not end in {DOOR_WAIT_SECONDS:.0f} seconds"
            await asyncio.sleep(0.02)
        return task


@pytest.mark.parametrize("keep", [False, True], ids=["blocking", "kept-then-GetTask"])
def test_the_official_client_reads_the_exact_answer(vendor, keep):
    from a2a.helpers.proto_helpers import get_data_parts, get_text_parts

    from proximo.doors import a2a as a2a
    vendor.answers[thc.STATUS] = NUMBERS
    app = a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER)
    call = {"tool": "proximo_read", "params": {"remote": "pve", "path": thc.STATUS}}
    task = asyncio.run(_official(app, call, keep))
    (result,) = [a for a in task.artifacts if a.name == "result"]
    assert result.parts[-1].media_type == "application/json"
    (text,) = get_text_parts(result.parts)
    assert _exact(json.loads(text), _rest("proximo_read", {"remote": "pve", "path": thc.STATUS}))
    assert json.loads(text)["data"]["huge"] == HUGE and get_data_parts(result.parts) == []


def test_every_depth_from_1_to_200_completes_with_its_text_part_and_an_exact_copy_or_none(vendor):
    """The door judges the data part as it goes on the wire. At a depth that the protobuf library cannot read back,
    the door leaves the data part out. The task still completes with its text part. Below that depth, the door sends
    the copy, and the copy holds the same values."""
    from proximo.doors import a2a as a2a
    app = a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER)
    kept = []
    for depth in range(1, 201):
        vendor.answers[thc.STATUS] = _deep(depth)
        body = {"jsonrpc": "2.0", "id": depth, "method": "SendMessage", "params": {"message": {
            "messageId": str(uuid.uuid4()), "role": "ROLE_USER",
            "parts": [{"data": {"tool": "proximo_read", "params": {"remote": "pve", "path": thc.STATUS}}}]}}}
        r = asyncio.run(lib._a2a_post(app, body))
        task = r.json()["result"]["task"]
        assert task["status"]["state"] == "TASK_STATE_COMPLETED", (depth, r.text[:300])
        assert _text(task)["data"] == _deep(depth), depth
        data = _data(task)
        assert data in ([], [_text(task)]), depth
        kept.append(bool(data))
    assert kept[0] and not kept[-1] and kept == sorted(kept, reverse=True)   # a copy up to a depth, none past it


@pytest.mark.parametrize("keep", [False, True], ids=["blocking", "kept-then-GetTask"])
@pytest.mark.parametrize("depth", [29, 30, 31, 32, 33, 34])
def test_the_official_client_reads_an_answer_at_the_depth_where_the_copy_stops(vendor, keep, depth):
    from a2a.helpers.proto_helpers import get_data_parts, get_text_parts

    from proximo.doors import a2a as a2a
    vendor.answers[thc.STATUS] = _deep(depth)
    app = a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER)
    call = {"tool": "proximo_read", "params": {"remote": "pve", "path": thc.STATUS}}
    task = asyncio.run(_official(app, call, keep))
    (result,) = [a for a in task.artifacts if a.name == "result"]
    (text,) = get_text_parts(result.parts)
    assert json.loads(text)["data"] == _deep(depth)
    assert get_data_parts(result.parts) in ([], [json.loads(text)])


def test_a_message_with_two_json_text_parts_is_refused_and_nothing_runs(vendor):
    """One message, one call: two `application/json` text parts are two calls, and which would run is no caller's
    guess. The message is refused, in either order, before anything is planned or sent."""
    call = {"remote": "pve", "method": "PUT", "path": thc.CONFIG, "confirm": True, "wait": 0}
    first = {"text": json.dumps({"tool": "proximo_call", "params": {**call, "args": {"memory": 8192}}}),
             "mediaType": "application/json"}
    second = {"text": json.dumps({"tool": "proximo_call", "params": {**call, "args": {"memory": 1024}}}),
              "mediaType": "application/json; charset=utf-8"}
    for parts in ([first, second], [second, first]):
        task = _send_parts(parts)
        assert task["status"]["state"] == "TASK_STATE_FAILED", task
        said = task["status"]["message"]["parts"][0]["text"]
        assert "one application/json text part" in said, said
    assert vendor.sent == []
