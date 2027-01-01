"""The A2A door: the six tools as the card's skills behind the shared perimeter, the core's engine
behind them, and who asked on the row.

The official a2a-sdk client drives it in process (httpx ASGITransport): resolve the card, send a
DataPart message, read the task back. A refused mutation fails the task with the spine's own sentence.
A message with no tool, or an unknown one, fails the task. It leaves a `call_rejected` row in the CORE ledger.
"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys
from time import monotonic  # the real clock, also when a test gives the door its own

import httpx
import pytest

from conftest import DOOR_BEARER, DOOR_TOKEN, DOOR_WAIT_SECONDS, give_door_tokens

pytest.importorskip("a2a", reason="the [a2a] extra is not installed")

from a2a.client import A2ACardResolver, ClientConfig, ClientFactory  # noqa: E402
from a2a.helpers.proto_helpers import get_data_parts, get_text_parts, new_data_message  # noqa: E402
from a2a.types.a2a_pb2 import SendMessageRequest, TaskState  # noqa: E402

from proximo.core import principal  # noqa: E402
from proximo.doors import a2a as door  # noqa: E402
from proximo.doors import (
    a2a_agent,  # noqa: E402
    dispatch,  # noqa: E402
)

BASE = "http://localhost"
SIX = ["proximo_call", "proximo_find", "proximo_ledger_entries", "proximo_ledger_verify", "proximo_plan",
       "proximo_read"]
MUTATE = {"remote": "pve", "method": "DELETE", "path": "/nodes/x/qemu/1", "confirm": True}


def _until_the_limit():
    """The turns of a poll: each one is a new look, and there is no more of them after `DOOR_WAIT_SECONDS`."""
    end = monotonic() + DOOR_WAIT_SECONDS
    while monotonic() < end:
        yield


@pytest.fixture
def env(monkeypatch, tmp_path):
    for var in list(os.environ):
        # the pin on the real env file stays, and so does the sites file of the test
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES"):
            monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    give_door_tokens(monkeypatch, tmp_path)          # a network door does not start without a token
    real = dispatch.call
    yield tmp_path
    dispatch.call = real                             # a test that holds calls (`_HeldCalls`) puts its own here
    principal.set_serving_door("mcp-stdio")


def _rows(tmp_path):
    log = tmp_path / "audit.log"
    return [json.loads(x) for x in log.read_text().splitlines() if x.strip()] if log.exists() else []


async def _send(app, payload, headers=None):
    """Resolve the card, send one data message, return (card, final state, status text, artifacts)."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers={**DOOR_BEARER, **(headers or {})}, timeout=20) as hx:
        card = await A2ACardResolver(hx, BASE).get_agent_card()
        client = ClientFactory(ClientConfig(httpx_client=hx, streaming=False, polling=False)).create(card)
        req = SendMessageRequest(message=new_data_message(payload))
        task, artifacts, state, text = None, [], None, ""
        async for resp in client.send_message(req):
            if resp.HasField("task"):
                task = resp.task
            if resp.HasField("artifact_update"):
                artifacts.append(resp.artifact_update.artifact)
            if resp.HasField("status_update"):
                state = resp.status_update.status.state
                text += "".join(get_text_parts(resp.status_update.status.message.parts))
        if task is not None:
            artifacts = list(task.artifacts) + artifacts
            if state is None:
                state = task.status.state
                text += "".join(get_text_parts(task.status.message.parts))
        return card, state, text, artifacts


async def test_the_card_advertises_the_six_core_tools(env):
    card, state, _, artifacts = await _send(door.build_app(token="t0k"), {"tool": "proximo_ledger_verify",
                                                                          "params": {}},
                                            {"Authorization": "Bearer t0k"})
    assert card.name == "Proximo"
    assert sorted(s.id for s in card.skills) == SIX
    assert "bearerAuth" in card.security_schemes
    assert state == TaskState.TASK_STATE_COMPLETED
    result = next(a for a in artifacts if a.name == "result")
    answer = get_data_parts(result.parts)[0]          # a fresh box, no ledger: nothing is verified
    assert answer["ok"] is None and answer["entries"] == 0


async def test_a_refused_mutation_fails_the_task_with_the_spines_sentence(env, monkeypatch):
    monkeypatch.setenv("PROXIMO_PRINCIPAL", "agent-a")
    principal.set_serving_door(door.DOOR)
    _, state, text, _ = await _send(door.build_app(token=DOOR_TOKEN), {"tool": "proximo_call", "params": MUTATE})
    assert state == TaskState.TASK_STATE_FAILED
    assert "not armed" in text and "ProximoError" not in text
    row = _rows(env)[-1]
    assert row["action"] == "refuse"
    assert row["principal"] == {"id": "agent-a", "via": "spawn", "door": "a2a"}


async def test_rejections_land_in_the_core_ledger(env):
    from proximo import echo
    app = door.build_app(token=DOOR_TOKEN)
    _, s1, t1, _ = await _send(app, {"tool": "pve_list_guests", "params": {}})
    _, s2, t2, _ = await _send(app, {"nothing": "here"})
    assert (s1, s2) == (TaskState.TASK_STATE_FAILED, TaskState.TASK_STATE_FAILED)
    assert "unknown tool" in t1 and "DataPart" in t2
    rows = [(r["action"], r["part"], r["detail"]["tool"], r["outcome"]) for r in _rows(env)]
    unknown = f"<unknown tool: {len('pve_list_guests')} chars sha256:{echo.fingerprint('pve_list_guests')}>"
    assert rows == [("call_rejected", "door/a2a", unknown, "rejected"),
                    ("call_rejected", "door/a2a", "<none>", "rejected")]


async def test_the_bearer_is_the_shared_perimeter(env):
    app = door.build_app(token="t0k")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as hx:
        body = {"jsonrpc": "2.0", "id": 1, "method": "tasks/get", "params": {"id": "x"}}
        wrong = await hx.post("/", json=body, headers={"Authorization": "Bearer nope"})
        none = await hx.post("/", json=body)
        card = await hx.get("/.well-known/agent-card.json")
    assert (wrong.status_code, none.status_code, card.status_code) == (401, 401, 200)
    assert [m.cls.__name__ for m in app.user_middleware] == [
        "TrustedHostMiddleware", "CrossOriginGuardMiddleware", "BearerAuthMiddleware"]


@pytest.mark.parametrize("host", ["0.0.0.0", "127.0.0.1", "::1", "localhost", ""])  # noqa: S104 -- the refusal
@pytest.mark.parametrize("held", [None, "", "   \n"])
def test_a_door_with_no_token_never_starts_on_any_host(env, monkeypatch, capsys, host, held):
    """No token variable, or a token file that is empty or only spaces: the door does not start, on
    a loopback host also. Nothing is served and no `door_start` row is written."""
    import uvicorn
    ran = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: ran.append(1))
    monkeypatch.setenv("PROXIMO_A2A_HOST", host)
    if held is None:
        monkeypatch.delenv("PROXIMO_A2A_TOKEN_FILE")
    else:
        (env / "blank.token").write_text(held)
        (env / "blank.token").chmod(0o600)
        monkeypatch.setenv("PROXIMO_A2A_TOKEN_FILE", str(env / "blank.token"))
    assert door.main([]) == 3
    said = capsys.readouterr().err
    assert ran == [] and ("does not start without a token, on any host" in said or "is empty" in said), said
    assert "PROXIMO_A2A_TOKEN_FILE" in said
    assert not [r for r in _rows(env) if r["action"] == "door_start"]


def test_a_door_with_a_token_starts_on_loopback(env, monkeypatch):
    """The control of the test before: the same start with the token file of the fixture."""
    import uvicorn
    ran = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: ran.append(1))
    assert door.main([]) == 0
    assert ran == [1] and [r["action"] for r in _rows(env) if r["action"].startswith("door_")] == [
        "door_start", "door_end"]


def test_session_rows_land_even_when_serving_crashes(env, monkeypatch):
    import uvicorn

    def boom(*a, **k):
        raise RuntimeError("bind failed")

    monkeypatch.setattr(uvicorn, "run", boom)
    with pytest.raises(RuntimeError, match="bind failed"):
        door.main([])
    kinds = [(r["action"], r["detail"].get("door"), r["part"]) for r in _rows(env)
             if r["action"].startswith("door_")]
    assert kinds == [("door_start", "a2a", "door/a2a"), ("door_end", "a2a", "door/a2a")]


def test_an_unknown_argument_refuses_and_help_exits_clean(env, capsys):
    assert door.main(["--port", "1"]) == 3
    assert door.main(["--help"]) == 0
    assert "_ALLOWED_HOSTS" in capsys.readouterr().out


_PROBE = """
import asyncio, sys, httpx
from a2a.client import A2ACardResolver, ClientConfig, ClientFactory
from a2a.helpers.proto_helpers import new_data_message
from a2a.types.a2a_pb2 import SendMessageRequest
{build}
async def go(payload):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost",
                                 headers={{"Authorization": "Bearer t0k"}}) as hx:
        card = await A2ACardResolver(hx, "http://localhost").get_agent_card()
        client = ClientFactory(ClientConfig(httpx_client=hx, streaming=False, polling=False)).create(card)
        async for _ in client.send_message(SendMessageRequest(message=new_data_message(payload))):
            pass
asyncio.run(go({{"tool": "proximo_call", "params": {mutate!r}}}))
asyncio.run(go({{"tool": "no_such_tool", "params": {{}}}}))
print("done")
"""


def _probe(env, build: str) -> str:
    code = _PROBE.format(build=build, mutate=MUTATE)
    out = subprocess.run([sys.executable, "-c", code],  # noqa: S603 -- our own interpreter, our literal
                         env={**os.environ, "PROXIMO_LEDGER_LOG": str(env / "audit.log")},
                         capture_output=True, text=True, check=True).stdout.strip()
    return out.splitlines()[-1]


def test_the_door_serves_refuses_and_rejects_in_a_fresh_interpreter(env):
    assert _probe(env, "from proximo.doors import a2a as f; app = f.build_app(token='t0k')") == "done"
    assert {r["action"] for r in _rows(env)} == {"refuse", "call_rejected"}


# A new task is built with no history, so the caller's message is not kept in it. Each planted
# value below is the caller's own. The answer is kept with the task (for every holder of the
# bearer, until the store deletes it): a plan's answer names its arguments, a secret-named one by
# its fingerprint, any other one as it was sent, whatever its length.

BEARER = {"Authorization": "Bearer t0k"}
PLANTED_PASSWORD = "PLANTED-password-7f3a9c2d"
PLANTED_COMMENT = "PLANTED-comment-" + "c" * 2000
LONG = "q" * 90000


def _create_user(**args):
    return {"tool": "proximo_plan",
            "params": {"remote": "pve", "method": "POST", "path": "/access/users",
                       "args": {"userid": "u@pve", **args}}}


def _json(msg) -> str:
    from google.protobuf.json_format import MessageToJson
    return MessageToJson(msg)


def _client(hx, card):
    return ClientFactory(ClientConfig(httpx_client=hx, streaming=False, polling=False)).create(card)


async def _send_whole(app, payload, keep=False):
    """One client sends one message; return (the task, every response serialised whole). With
    `keep`, the client sends the message returnImmediately. That is the only send whose task the store
    keeps after its answer. The task returned is then the finished one GetTask reads."""
    from a2a.types.a2a_pb2 import GetTaskRequest, SendMessageConfiguration
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        card = await A2ACardResolver(hx, BASE).get_agent_card()
        client = _client(hx, card)
        request = SendMessageRequest(message=new_data_message(payload),
                                     configuration=SendMessageConfiguration(return_immediately=keep))
        task, whole = None, ""
        async for resp in client.send_message(request):
            whole += _json(resp)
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
        if keep:
            whole += _json(task)
        return task, whole


async def _store_lists(app):
    """Every task the door's own store holds, read from that store: no caller may list on the wire
    (LIST_REFUSED), so a test that looks at the whole store looks there."""
    from a2a.types.a2a_pb2 import ListTasksResponse
    (store,) = [r.endpoint.__self__.request_handler.task_store for r in app.routes
                if getattr(getattr(r.endpoint, "__self__", None), "request_handler", None) is not None]
    store._purge()
    return ListTasksResponse(tasks=[task for _, task in store._tasks.values()])


async def _read_back(app, task_id):
    """A second, separately built client on the same bearer: GetTask on the id, and ListTasks
    (refused); then everything the door's store holds."""
    from a2a.types.a2a_pb2 import GetTaskRequest, ListTasksRequest
    from a2a.utils.errors import A2AError
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        card = await A2ACardResolver(hx, BASE).get_agent_card()
        client = _client(hx, card)
        got = await client.get_task(GetTaskRequest(id=task_id))
        refused = None
        try:
            await client.list_tasks(ListTasksRequest(include_artifacts=True))
        except A2AError as e:
            refused = e
        assert refused is not None and refused.message == LIST_REFUSED
        listed = await _store_lists(app)
        assert got.id == task_id and task_id in [t.id for t in listed.tasks]   # the reads did reach the task
        return _json(got), _json(listed)


async def test_a_secret_named_argument_comes_back_nowhere_in_the_send_response(env):
    task, whole = await _send_whole(door.build_app(token="t0k"), _create_user(password=PLANTED_PASSWORD))
    assert task.status.state == TaskState.TASK_STATE_COMPLETED        # it reached the core and was planned
    answer = get_data_parts(task.artifacts[0].parts)[0]
    assert answer["arguments"]["password"].startswith("[redacted sha256:")
    assert PLANTED_PASSWORD not in whole


async def test_a_second_client_on_the_same_bearer_reads_no_argument_back(env):
    app = door.build_app(token="t0k")
    task, _ = await _send_whole(app, _create_user(password=PLANTED_PASSWORD), keep=True)
    got, listed = await _read_back(app, task.id)
    assert PLANTED_PASSWORD not in got
    assert PLANTED_PASSWORD not in listed


async def _rest_answer(payload) -> str:
    """The REST door's answer to the same call, as its body: what every door hands back for it."""
    from proximo.doors import rest as rest_door
    app = rest_door.build_app(token="t0k")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE, headers=BEARER) as hx:
        r = await hx.post(f"/tools/{payload['tool']}", json=payload["params"])
    assert r.status_code == 200, r.text[:300]
    return r.text


PLANTED_LONG_PASSWORD = "PLANTED-password-" + "p" * 2000


def _parts_are_rests(task, rest: str, value: str, whole_task: list[str]) -> None:
    """What a kept answer may hold. Each part of the `result` artifact, parsed, is REST's answer for the same call.
    `value` appears in each part as many times as in REST's body, and nowhere else in the task. Each text in
    `whole_task` is a serialised response of the task or a read-back of it."""
    from google.protobuf.json_format import MessageToJson
    expected = json.loads(rest)
    (result,) = [a for a in task.artifacts if a.name == "result"]
    parts = list(result.parts)
    assert parts and parts[-1].media_type == "application/json"         # the exact answer, always last
    for part in parts:
        parsed = get_data_parts([part])[0] if part.HasField("data") else json.loads(part.text)
        assert parsed == expected
        assert MessageToJson(part).count(value) == rest.count(value)
    for seen in whole_task:
        assert seen.count(value) == rest.count(value) * len(parts)


async def test_a_long_non_secret_argument_is_kept_only_as_the_answers_own_echo(env):
    """Every door hands the core's whole answer, so the plan's answer echoes a long non-secret
    argument whole, as REST does: in each part of the answer, once, its own `arguments`. The message is not kept
    (no history), and a secret-named argument of the same length is only its fingerprint, as on REST."""
    payload = _create_user(comment=PLANTED_COMMENT, password=PLANTED_LONG_PASSWORD)
    app = door.build_app(token="t0k")
    task, whole = await _send_whole(app, payload, keep=True)
    assert task.status.state == TaskState.TASK_STATE_COMPLETED
    assert len(task.history) == 0
    got, listed = await _read_back(app, task.id)
    rest = await _rest_answer(payload)
    assert rest.count(PLANTED_COMMENT) == 1                        # once: the answer's own `arguments`
    _parts_are_rests(task, rest, PLANTED_COMMENT, [whole, got, listed])  # once in each part, nowhere else
    for seen in (whole, got, listed):
        assert PLANTED_LONG_PASSWORD not in seen
    answers = get_data_parts(task.artifacts[0].parts) + [json.loads(t) for t in get_text_parts(task.artifacts[0].parts)]
    assert len(answers) == 2                                        # the Struct copy and the exact text
    for answer in answers:                                          # the fingerprint in EVERY part
        assert answer["arguments"]["comment"] == PLANTED_COMMENT
        assert answer["arguments"]["password"] == json.loads(rest)["arguments"]["password"]
        assert answer["arguments"]["password"].startswith("[redacted sha256:")


async def test_a_short_non_secret_argument_is_kept_in_the_answer_and_nowhere_else(env):
    """What IS kept: the plan's answer names a short non-secret argument as it was sent, once in each part. Every
    holder of the bearer reads that answer back. The store does not keep the message that carried the argument."""
    short = "PLANTED-comment-short"
    app = door.build_app(token="t0k")
    task, whole = await _send_whole(app, _create_user(comment=short), keep=True)
    got, listed = await _read_back(app, task.id)
    answer = get_data_parts(task.artifacts[0].parts)[0]
    assert answer["arguments"]["comment"] == short
    assert len(task.history) == 0
    rest = await _rest_answer(_create_user(comment=short))
    assert rest.count(short) == 1                                  # once: the answer's own line
    _parts_are_rests(task, rest, short, [whole, got, listed])      # once in each part, nowhere else


@pytest.mark.parametrize("payload", [
    {"skill": LONG, "params": {}},                    # refused: the name is the long string
], ids=["refused-name"])
async def test_a_90000_character_input_is_not_carried_back(env, payload):
    app = door.build_app(token="t0k")
    task, whole = await _send_whole(app, payload, keep=True)
    got, listed = await _read_back(app, task.id)
    for seen in (whole, got, listed):
        assert "q" * 1000 not in seen and len(seen) < len(LONG)


async def test_a_90000_character_argument_is_carried_back_only_as_the_answers_own_echo(env):
    """The long string IS the value of an argument here. It comes back as every door hands it: in the answer's own
    `arguments`, once in each part, as on REST. The store does not keep the message that carried it (no history)."""
    payload = _create_user(comment=LONG)
    app = door.build_app(token="t0k")
    task, whole = await _send_whole(app, payload, keep=True)
    assert len(task.history) == 0
    got, listed = await _read_back(app, task.id)
    rest = await _rest_answer(payload)
    assert rest.count(LONG) == 1
    _parts_are_rests(task, rest, LONG, [whole, got, listed])       # once in each part, nowhere else


def _answer_only(task) -> dict:
    """The answer a caller reads (status and artifacts), with the SDK's random ids and times blanked."""
    from google.protobuf.json_format import MessageToDict

    def blank(o):
        if isinstance(o, dict):
            return {k: ("<id>" if k in ("contextId", "taskId", "artifactId", "messageId")
                        else "<ts>" if k == "timestamp" else blank(v)) for k, v in o.items()}
        return [blank(x) for x in o] if isinstance(o, list) else o
    whole = MessageToDict(task)
    return blank({"status": whole["status"], "artifacts": whole.get("artifacts", [])})


# The whole answer to each of two calls, as a caller reads it. The plan holds each fact of the core's answer,
# `channel`, `needs` and `untrusted` included.
# The same answer again, last, as the exact JSON text REST writes for it.
_PLAN_VERSION_TEXT = (
    '{"method":"GET","published_path":"/version","product":"pve","access":"read",'
    '"description":"API version details, including some parts of the global datacenter config.","untrusted":false,'
    '"channel":null,"allowed":true,"reason":"read","needs":null,"arguments":{},"published_parameters":{}}')
_PLAN_VERSION = {
    "status": {"state": "TASK_STATE_COMPLETED", "timestamp": "<ts>"},
    "artifacts": [{"artifactId": "<id>", "name": "result", "parts": [{"data": {
        "access": "read", "method": "GET", "published_path": "/version", "allowed": True, "arguments": {},
        "channel": None, "needs": None, "product": "pve", "untrusted": False,
        "published_parameters": {}, "reason": "read",
        "description": "API version details, including some parts of the global datacenter config."}},
        {"mediaType": "application/json", "text": _PLAN_VERSION_TEXT}]}],
}
_UNKNOWN_TOOL = {
    "status": {"state": "TASK_STATE_FAILED", "timestamp": "<ts>",
               "message": {"contextId": "<id>", "messageId": "<id>", "role": "ROLE_AGENT", "taskId": "<id>",
                           "parts": [{"text": "unknown tool 'nosuch'; the tools are: proximo_find, proximo_plan, "
                                              "proximo_read, proximo_call, proximo_ledger_entries, "
                                              "proximo_ledger_verify"}]}},
    "artifacts": [],
}


@pytest.mark.parametrize(("payload", "expected"), [
    ({"tool": "proximo_plan", "params": {"remote": "pve", "method": "GET", "path": "/version"}},
     _PLAN_VERSION),
    ({"tool": "nosuch", "params": {}}, _UNKNOWN_TOOL),
], ids=["completed", "refused"])
async def test_a_call_with_no_secret_gets_the_answer_the_fix_leaves_as_it_was(env, estate, payload, expected):
    estate.change("pve", token_path=str(env / "absent.token"))     # no secret: the token file is not there
    task, _ = await _send_whole(door.build_app(token="t0k"), payload)
    assert _answer_only(task) == expected


# One message per task: the door refuses a message that names a task id before anything runs. So no
# second message lands in a task's history, and the door dispatches nothing for it.

ONE_PER_TASK = "this door takes one message per task; send a new message without a task id"


def _follow_up(task_id):
    message = new_data_message(_create_user(password=PLANTED_PASSWORD))
    message.task_id = task_id
    return SendMessageRequest(message=message)


class _HeldCalls:
    """Each call of the door, held until `go` is set, and counted. It stands in the place of
    `dispatch.call`, the one function that the door runs a call with; the fixture `env` puts the
    real one back."""

    def __init__(self):
        self._real = dispatch.call
        self.entered, self.go, self.calls, self.cancelled = asyncio.Event(), asyncio.Event(), [], []
        dispatch.call = self.call

    async def call(self, name, params, *, estate):
        self.calls.append(name)
        self.entered.set()
        try:
            await self.go.wait()
        except asyncio.CancelledError:
            self.cancelled.append(name)
            raise
        return await self._real(name, params, estate=estate)


async def test_a_follow_up_into_a_running_task_is_refused_and_kept_nowhere(env):
    from a2a.types.a2a_pb2 import GetTaskRequest, SendMessageConfiguration
    from a2a.utils.errors import A2AError

    from proximo.doors.a2a_agent import perimeter as build_app
    core, rows = _HeldCalls(), []
    app = build_app("http://127.0.0.1:41241/", token="t0k", token_env="T", record=lambda *a, **k: rows.append((a, k)))
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        first = SendMessageRequest(message=new_data_message({"tool": "proximo_find", "params": {"query": "version"}}),
                                   configuration=SendMessageConfiguration(return_immediately=True))
        task_id = [r.task.id async for r in client.send_message(first) if r.HasField("task")][0]
        await asyncio.wait_for(core.entered.wait(), 10)            # the first call is running

        async def send_follow_up():
            return [r async for r in client.send_message(_follow_up(task_id))]
        follow_up = asyncio.create_task(send_follow_up())
        await asyncio.sleep(0.3)                                   # the follow-up arrives while the first runs
        core.go.set()
        refused = None
        try:
            await asyncio.wait_for(follow_up, 10)
        except A2AError as e:
            refused = e
        for _ in _until_the_limit():                                       # the first call finishes on its own
            got = await client.get_task(GetTaskRequest(id=task_id))
            if got.status.state == TaskState.TASK_STATE_COMPLETED:
                break
            await asyncio.sleep(0.05)
        listed = await _store_lists(app)
    assert PLANTED_PASSWORD not in _json(got)
    assert PLANTED_PASSWORD not in _json(listed)
    assert got.status.state == TaskState.TASK_STATE_COMPLETED and len(got.artifacts) == 1
    assert core.calls == ["proximo_find"] and rows == []           # nothing ran or was recorded for it
    assert refused is not None and refused.message == ONE_PER_TASK


@pytest.mark.parametrize("named", ["finished", "unknown"])
async def test_a_message_naming_a_task_id_is_refused_with_the_doors_sentence(env, named):
    from a2a.types.a2a_pb2 import GetTaskRequest
    from a2a.utils.errors import A2AError
    app = door.build_app(token="t0k")
    task, _ = await _send_whole(app, {"tool": "proximo_find", "params": {"query": "version"}}, keep=True)
    before = _rows(env)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        refused = None
        try:
            [r async for r in client.send_message(_follow_up(task.id if named == "finished" else "no-such-task"))]
        except A2AError as e:
            refused = e
        got = await client.get_task(GetTaskRequest(id=task.id))
        listed = await _store_lists(app)
    assert PLANTED_PASSWORD not in _json(got) and PLANTED_PASSWORD not in _json(listed)
    assert _rows(env) == before                                    # no ledger row for it
    assert refused is not None and refused.message == ONE_PER_TASK


def test_the_door_as_it_ships_has_no_a2a_logger_at_debug(env, monkeypatch):
    """The door starts from a fresh process's root logger. uvicorn's own logging is set up from what the
    door hands it. The test runs in process and starts no server.

    No `a2a` logger is on at DEBUG, and the root logger is not. At that level the SDK logs these:
    - each request body (its dispatcher)
    - each call's headers, the bearer among them (its agent_execution)

    A call with a planted argument puts no DEBUG record on the dispatcher."""
    import logging

    import uvicorn
    handed = {}
    monkeypatch.setattr(uvicorn, "run", lambda app, **kw: handed.update(app=app, **kw))
    names = ("", "uvicorn", "uvicorn.error", "uvicorn.access")
    saved = [(n, logging.getLogger(n).level, list(logging.getLogger(n).handlers),
              logging.getLogger(n).propagate) for n in names]
    dispatcher = logging.getLogger("a2a.server.routes.jsonrpc_dispatcher")
    seen: list[logging.LogRecord] = []

    class Catch(logging.Handler):
        def emit(self, record):
            seen.append(record)
    catch = Catch(logging.DEBUG)
    dispatcher.addHandler(catch)
    root = logging.getLogger()
    root.handlers[:] = []                                          # the root logger of a fresh process
    root.setLevel(logging.WARNING)
    try:
        assert door.main([]) == 0
        app = handed.pop("app")
        uvicorn.Config(app, **handed)                              # uvicorn's own logging setup, no socket
        asyncio.run(_send_whole(app, _create_user(password=PLANTED_PASSWORD)))
        a2a_loggers = ["a2a"] + [n for n in logging.root.manager.loggerDict if n.startswith("a2a.")]
        at_debug = [n for n in a2a_loggers if logging.getLogger(n).isEnabledFor(logging.DEBUG)]
        root_at_debug = root.isEnabledFor(logging.DEBUG)
    finally:
        dispatcher.removeHandler(catch)
        for n, level, handlers, propagate in saved:
            logger = logging.getLogger(n)
            logger.setLevel(level)
            logger.handlers[:] = handlers
            logger.propagate = propagate
    assert at_debug == [] and not root_at_debug
    assert "a2a.server.agent_execution.active_task" in a2a_loggers   # the loggers were there to look at
    assert [r for r in seen if r.levelno <= logging.DEBUG] == []


# The store keeps no message in any task's history, whatever path saves the task: here the
# executor fails before it has queued its own task, so the SDK builds one from the message.

async def test_a_call_that_fails_before_its_task_keeps_no_message_in_the_store(env, monkeypatch):
    from a2a.types.a2a_pb2 import GetTaskRequest, SendMessageConfiguration
    from a2a.utils.errors import A2AError

    from proximo.doors import a2a_agent as executor

    async def fails_first(self, context, event_queue):
        raise RuntimeError("the executor failed before its task")
    monkeypatch.setattr(executor.ProximoAgentExecutor, "_run", fails_first)
    app = door.build_app(token="t0k")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        refused = None
        try:
            [r async for r in client.send_message(SendMessageRequest(
                message=new_data_message(_create_user(password=PLANTED_PASSWORD)),
                configuration=SendMessageConfiguration(return_immediately=True)))]
        except A2AError as e:
            refused = e
        await asyncio.sleep(0.05)
        listed = await _store_lists(app)
        got = [await client.get_task(GetTaskRequest(id=t.id, history_length=100)) for t in listed.tasks]
    assert PLANTED_PASSWORD not in _json(listed)
    assert all(PLANTED_PASSWORD not in _json(t) for t in got)
    assert [len(t.history) for t in got] == [0]                    # the one task, there to look at
    assert refused is not None and PLANTED_PASSWORD not in str(refused)


async def test_the_doors_store_saves_a_task_without_its_history():
    from a2a.helpers.proto_helpers import new_task
    from a2a.server.context import ServerCallContext

    from proximo.doors.a2a_agent import DoorTaskStore
    store, context = DoorTaskStore(), ServerCallContext()
    task = new_task("t1", "c1", TaskState.TASK_STATE_SUBMITTED,
                    history=[new_data_message(_create_user(password=PLANTED_PASSWORD))])
    await store.save(task, context)
    kept = await store.get("t1", context)
    assert kept is not None and len(kept.history) == 0 and PLANTED_PASSWORD not in _json(kept)
    assert len(task.history) == 1                                  # the caller's object is left as it was


# The store keeps a task while it runs and for a short grace after its answer, then deletes it. The store
# holds a bounded number of tasks. It does not keep the caller's context id.

class _Clock:
    """The store's clock, moved by hand (asyncio's own clock is never touched)."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def _door_clock(monkeypatch):
    from proximo.doors import a2a_agent as store
    clock = _Clock()
    monkeypatch.setattr(store, "_now", clock)
    return clock


def _grace():
    from proximo.doors import a2a_agent as store
    return store.TASK_GRACE_SECONDS


async def test_a_finished_task_is_gone_for_every_client_after_the_grace(env, monkeypatch):
    from a2a.types.a2a_pb2 import GetTaskRequest
    from a2a.utils.errors import A2AError
    clock = _door_clock(monkeypatch)
    app = door.build_app(token="t0k")
    task, _ = await _send_whole(app, _create_user(comment="kept-in-the-answer"), keep=True)
    got, _ = await _read_back(app, task.id)                        # within the grace: still there
    assert "kept-in-the-answer" in got
    clock.now += _grace() + 1
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        listed = await _store_lists(app)
        missing = None
        try:
            await client.get_task(GetTaskRequest(id=task.id))
        except A2AError as e:
            missing = e
    assert list(listed.tasks) == [] and "kept-in-the-answer" not in _json(listed)
    assert missing is not None and type(missing).__name__ == "TaskNotFoundError"


async def test_a_running_task_is_never_deleted_however_long_it_runs(env, monkeypatch):
    from a2a.types.a2a_pb2 import GetTaskRequest, SendMessageConfiguration

    from proximo.doors.a2a_agent import perimeter as build_app
    clock, core = _door_clock(monkeypatch), _HeldCalls()
    app = build_app("http://127.0.0.1:41241/", token="t0k", token_env="T", record=lambda *a, **k: None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        first = SendMessageRequest(message=new_data_message({"tool": "proximo_find", "params": {"query": "version"}}),
                                   configuration=SendMessageConfiguration(return_immediately=True))
        task_id = [r.task.id async for r in client.send_message(first) if r.HasField("task")][0]
        await asyncio.wait_for(core.entered.wait(), 10)
        clock.now += 100 * _grace()
        running = await client.get_task(GetTaskRequest(id=task_id))
        core.go.set()
        for _ in _until_the_limit():
            got = await client.get_task(GetTaskRequest(id=task_id))
            if got.status.state == TaskState.TASK_STATE_COMPLETED:
                break
            await asyncio.sleep(0.05)
    assert running.status.state not in (TaskState.TASK_STATE_COMPLETED, TaskState.TASK_STATE_FAILED)
    assert got.status.state == TaskState.TASK_STATE_COMPLETED and len(got.artifacts) == 1


async def test_the_store_holds_no_more_tasks_than_its_bound(env, monkeypatch):
    from a2a.types.a2a_pb2 import SendMessageConfiguration
    from a2a.utils.errors import A2AError

    from proximo.doors import a2a_agent as store
    from proximo.doors.a2a_agent import perimeter as build_app
    monkeypatch.setattr(store, "MAX_TASKS", 3)
    _door_clock(monkeypatch)
    core = _HeldCalls()
    app = build_app("http://127.0.0.1:41241/", token="t0k", token_env="T", record=lambda *a, **k: None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())

        async def one():
            req = SendMessageRequest(message=new_data_message({"tool": "proximo_find", "params": {"query": "v"}}),
                                     configuration=SendMessageConfiguration(return_immediately=True))
            try:
                return [r async for r in client.send_message(req)]
            except A2AError as e:
                return e
        outcomes = await asyncio.gather(*(one() for _ in range(8)))   # a burst, all at once
        listed = await _store_lists(app)
        core.go.set()
    refused = [o for o in outcomes if isinstance(o, A2AError)]
    assert len(listed.tasks) <= 3 and len(core.calls) <= 3
    assert len(refused) == 8 - len(listed.tasks)
    assert {getattr(r, "message", "") for r in refused} == {"this door holds its most tasks, 3; send again later"}


async def test_stored_bytes_stay_bounded_across_many_calls(env, monkeypatch):
    clock = _door_clock(monkeypatch)
    app = door.build_app(token="t0k")
    sizes = []
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        for _ in range(30):
            [r async for r in client.send_message(SendMessageRequest(
                message=new_data_message({"tool": "proximo_find", "params": {"query": "version"}})))]
            listed = await _store_lists(app)
            sizes.append(sum(t.ByteSize() for t in listed.tasks))
            clock.now += _grace() + 1
    assert max(sizes) <= 2 * sizes[0]                              # one call's task at a time, not thirty


async def test_the_callers_context_id_is_not_kept(env):
    from a2a.types.a2a_pb2 import GetTaskRequest
    long_context = "x" * 120000
    app = door.build_app(token="t0k")
    from a2a.types.a2a_pb2 import SendMessageConfiguration
    message = new_data_message({"tool": "proximo_find", "params": {"query": "version"}})
    message.context_id = long_context
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        sent = [r async for r in client.send_message(SendMessageRequest(
            message=message, configuration=SendMessageConfiguration(return_immediately=True)))]
        for _ in _until_the_limit():
            task = await client.get_task(GetTaskRequest(id=sent[0].task.id))
            if task.status.state == TaskState.TASK_STATE_COMPLETED:
                break
            await asyncio.sleep(0.02)
        got = task
        listed = await _store_lists(app)
    for seen in (_json(sent[0]), _json(got), _json(listed)):
        assert "x" * 1000 not in seen
    assert task.status.state == TaskState.TASK_STATE_COMPLETED and task.context_id and task.context_id != long_context


async def test_a_cancel_is_refused_and_the_running_call_ends_as_it_would(env):
    from a2a.types.a2a_pb2 import CancelTaskRequest, GetTaskRequest, SendMessageConfiguration
    from a2a.utils.errors import A2AError

    from proximo.doors import a2a_agent as perimeter
    core = _HeldCalls()
    app = perimeter.perimeter("http://127.0.0.1:41241/", token="t0k", token_env="T", record=lambda *a, **k: None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        first = SendMessageRequest(message=new_data_message({"tool": "proximo_find", "params": {"query": "version"}}),
                                   configuration=SendMessageConfiguration(return_immediately=True))
        task_id = [r.task.id async for r in client.send_message(first) if r.HasField("task")][0]
        await asyncio.wait_for(core.entered.wait(), 10)
        refused = None
        try:
            await client.cancel_task(CancelTaskRequest(id=task_id))
        except A2AError as e:
            refused = e
        core.go.set()
        for _ in _until_the_limit():
            got = await client.get_task(GetTaskRequest(id=task_id))
            if got.status.state in (TaskState.TASK_STATE_COMPLETED, TaskState.TASK_STATE_FAILED):
                break
            await asyncio.sleep(0.05)
    assert core.cancelled == []                                    # the call was not touched
    assert got.status.state == TaskState.TASK_STATE_COMPLETED and len(got.artifacts) == 1
    assert refused is not None and type(refused).__name__ == "TaskNotCancelableError"
    assert refused.message == "this door does not cancel a call; it runs to its end"


@pytest.mark.parametrize("name", [
    {"name": "proximo_call", "password": PLANTED_PASSWORD},
    ["proximo_call", PLANTED_PASSWORD],
], ids=["dict", "list"])
async def test_a_tool_name_that_is_not_a_string_is_recorded_by_its_type_alone(env, name):
    app = door.build_app(token="t0k")
    task, whole = await _send_whole(app, {"tool": name, "params": {}}, keep=True)
    got, listed = await _read_back(app, task.id)
    _, entries = await _send_whole(app, {"tool": "proximo_ledger_entries", "params": {"action": "call_rejected"}})
    ledger = (env / "audit.log").read_text()
    assert task.status.state == TaskState.TASK_STATE_FAILED
    for seen in (ledger, entries, whole, got, listed):
        assert PLANTED_PASSWORD not in seen
    rows = [r for r in _rows(env) if r["action"] == "call_rejected"]
    assert [r["detail"]["tool"] for r in rows] == [f"<{type(name).__name__}>"]


@pytest.mark.parametrize("ending", ["raises", "returns-submitted", "returns-working"])
async def test_a_call_that_ends_without_a_final_state_gives_its_place_back(env, monkeypatch, ending):
    """When a call has returned, its task is a finished task, whatever state it was last saved in. A finished
    task never keeps a new call out: a store full of tasks no call is running refuses no one."""
    from a2a.helpers.proto_helpers import new_task
    from a2a.server.tasks import TaskUpdater
    from a2a.utils.errors import A2AError

    from proximo.doors import a2a_agent as executor
    from proximo.doors import a2a_agent as store
    monkeypatch.setattr(store, "MAX_TASKS", 3)
    clock = _door_clock(monkeypatch)

    async def ends_early(self, context, event_queue):
        await event_queue.enqueue_event(new_task(context.task_id, context.context_id, TaskState.TASK_STATE_SUBMITTED))
        if ending == "raises":
            raise RuntimeError("the executor failed after its first save")
        if ending == "returns-working":
            await TaskUpdater(event_queue, context.task_id, context.context_id).start_work()
    monkeypatch.setattr(executor.ProximoAgentExecutor, "_run", ends_early)
    app = door.build_app(token="t0k")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())

        async def one():
            try:
                [r async for r in client.send_message(_tiny(return_immediately=True))]
                await asyncio.sleep(0.05)                          # the call returns
                return "taken"
            except A2AError as e:
                return "full" if e.message.startswith("this door holds ") else "taken"
        first = [await one() for _ in range(4)]
        clock.now += _grace() + 1
        later = await one()
    assert first == ["taken", "taken", "taken", "taken"]
    assert later == "taken"


async def test_a_streaming_message_is_refused_and_runs_nothing(env):
    app = door.build_app(token="t0k")
    body = {"jsonrpc": "2.0", "id": 1, "method": "SendStreamingMessage", "params": {"message": {
        "messageId": "m1", "role": "ROLE_USER", "taskId": "some-task",
        "parts": [{"data": _create_user(password=PLANTED_PASSWORD)}]}}}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers={**BEARER, "A2A-Version": "1.0"}, timeout=20) as hx:
        answer = (await hx.post("/", json=body)).json()
    assert answer["error"]["message"] == "Streaming is not supported by the agent"
    assert PLANTED_PASSWORD not in json.dumps(answer)
    assert (await _store_lists(app)).tasks == [] and _rows(env) == []


# A blocking send carries its whole answer in its response, so the door deletes its task when it sends
# that response. Only the task of a returnImmediately send keeps the grace. A blocking send counts
# once against the bound.

def _tiny(**config):
    from a2a.types.a2a_pb2 import SendMessageConfiguration
    return SendMessageRequest(message=new_data_message({"tool": "proximo_find", "params": {"query": "version"}}),
                              configuration=SendMessageConfiguration(**config))


async def test_a_blocking_sends_task_is_gone_once_its_answer_is_sent(env, monkeypatch):
    from a2a.types.a2a_pb2 import GetTaskRequest
    from a2a.utils.errors import A2AError
    _door_clock(monkeypatch)
    app = door.build_app(token="t0k")
    task, _ = await _send_whole(app, {"tool": "proximo_find", "params": {"query": "version"}})
    assert task.status.state == TaskState.TASK_STATE_COMPLETED and len(task.artifacts) == 1
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        missing = None
        try:
            await client.get_task(GetTaskRequest(id=task.id))
        except A2AError as e:
            missing = e
    assert missing is not None and type(missing).__name__ == "TaskNotFoundError"


async def test_a_thousand_tiny_blocking_sends_lock_no_one_out(env, monkeypatch):
    """1000 messages with no tool (as many as the store holds), sent one after another and each answered.
    Once they have returned, the next caller is let in at once."""
    from a2a.types.a2a_pb2 import Message, Part, Role
    from a2a.utils.errors import A2AError
    _door_clock(monkeypatch)
    app = door.build_app(token="t0k")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=60) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        for i in range(1000):
            text = Message(message_id=f"m{i}", role=Role.ROLE_USER, parts=[Part(text="x")])
            [r async for r in client.send_message(SendMessageRequest(message=text))]
        refused = None
        try:
            answered = [r async for r in client.send_message(_tiny())]
        except A2AError as e:
            refused = e
    assert refused is None and answered[-1].task.status.state == TaskState.TASK_STATE_COMPLETED


async def test_a_return_immediately_answer_is_there_for_the_grace(env, monkeypatch):
    from a2a.types.a2a_pb2 import GetTaskRequest
    from a2a.utils.errors import A2AError
    clock = _door_clock(monkeypatch)
    app = door.build_app(token="t0k")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        task_id = [r.task.id async for r in client.send_message(_tiny(return_immediately=True))][0]
        for _ in _until_the_limit():
            got = await client.get_task(GetTaskRequest(id=task_id))
            if got.status.state == TaskState.TASK_STATE_COMPLETED:
                break
            await asyncio.sleep(0.05)
        clock.now += _grace() - 1
        late = await client.get_task(GetTaskRequest(id=task_id))
        clock.now += 2
        missing = None
        try:
            await client.get_task(GetTaskRequest(id=task_id))
        except A2AError as e:
            missing = e
    assert got.status.state == TaskState.TASK_STATE_COMPLETED and len(got.artifacts) == 1
    assert late.status.state == TaskState.TASK_STATE_COMPLETED and len(late.artifacts) == 1
    assert missing is not None and type(missing).__name__ == "TaskNotFoundError"


async def test_ten_blocking_sends_at_a_bound_of_ten_all_run(env, monkeypatch):
    from a2a.utils.errors import A2AError

    from proximo.doors import a2a_agent as store
    from proximo.doors.a2a_agent import perimeter as build_app
    monkeypatch.setattr(store, "MAX_TASKS", 10)
    _door_clock(monkeypatch)
    core = _HeldCalls()
    app = build_app("http://127.0.0.1:41241/", token="t0k", token_env="T", record=lambda *a, **k: None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        refused = []

        async def one():
            try:
                return [r async for r in client.send_message(_tiny())][-1].task.status.state
            except A2AError as e:
                refused.append(e)
                return None
        sends = []
        for n in range(1, 11):                                     # one after another, each in before the next
            sends.append(asyncio.create_task(one()))
            for _ in _until_the_limit():
                if len(core.calls) + len(refused) == n:
                    break
                await asyncio.sleep(0.01)
        entered = len(core.calls)
        core.go.set()
        ends = await asyncio.wait_for(asyncio.gather(*sends), 20)
    assert entered == 10 and refused == []
    assert ends == [TaskState.TASK_STATE_COMPLETED] * 10


@pytest.mark.parametrize("immediately", [False, True], ids=["blocking", "return-immediately"])
async def test_the_send_response_carries_no_history_whatever_the_executors_order(env, monkeypatch, immediately):
    """An executor that queues an artifact first and no task: the SDK then builds the
    task it answers with from the caller's message; the door's answer carries none of it."""
    from a2a.helpers.proto_helpers import new_text_part
    from a2a.server.tasks import TaskUpdater
    from a2a.types.a2a_pb2 import SendMessageConfiguration

    from proximo.doors import a2a_agent as executor

    async def artifact_first(self, context, event_queue):
        updater = TaskUpdater(event_queue, context.task_id, context.context_id)
        await updater.add_artifact(parts=[new_text_part("answer")], name="result")
        await updater.complete()
    monkeypatch.setattr(executor.ProximoAgentExecutor, "_run", artifact_first)
    app = door.build_app(token="t0k")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        sent = [r async for r in client.send_message(SendMessageRequest(
            message=new_data_message(_create_user(password=PLANTED_PASSWORD)),
            configuration=SendMessageConfiguration(return_immediately=immediately)))]
    assert sent and all(PLANTED_PASSWORD not in _json(r) for r in sent)
    assert [len(r.task.history) for r in sent if r.HasField("task")] == [0] * len(sent)


async def test_a_task_saved_finished_is_deleted_after_the_grace_with_no_word_from_its_call(monkeypatch):
    """The store's own rule, apart from the executor's `ended`: a task saved in a final state
    starts its grace at that save."""
    from a2a.helpers.proto_helpers import new_task
    from a2a.server.context import ServerCallContext

    from proximo.doors.a2a_agent import DoorTaskStore
    clock = _door_clock(monkeypatch)
    store, context = DoorTaskStore(), ServerCallContext()
    await store.save(new_task("t1", "c1", TaskState.TASK_STATE_COMPLETED), context)
    clock.now += _grace() - 1
    kept = await store.get("t1", context)
    clock.now += 2
    gone = await store.get("t1", context)
    assert kept is not None and gone is None


async def test_an_unknown_tool_name_is_recorded_by_its_length_and_fingerprint(env):
    from proximo import echo
    name = "Bearer " + PLANTED_PASSWORD
    app = door.build_app(token="t0k")
    task, _ = await _send_whole(app, {"tool": name, "params": {}})
    _, entries = await _send_whole(app, {"tool": "proximo_ledger_entries", "params": {"action": "call_rejected"}})
    ledger = (env / "audit.log").read_text()
    assert task.status.state == TaskState.TASK_STATE_FAILED
    assert PLANTED_PASSWORD not in ledger and PLANTED_PASSWORD not in entries
    rows = [r for r in _rows(env) if r["action"] == "call_rejected"]
    unknown = f"<unknown tool: {len(name)} chars sha256:{echo.fingerprint(name)}>"
    assert [r["detail"]["tool"] for r in rows] == [unknown]


async def test_a_known_tool_name_is_recorded_as_it_is(env):
    app = door.build_app(token="t0k")
    task, _ = await _send_whole(app, {"tool": "proximo_read", "params": {}})   # a required param missing
    assert task.status.state == TaskState.TASK_STATE_FAILED
    assert [r["detail"]["tool"] for r in _rows(env) if r["action"] == "call_rejected"] == ["proximo_read"]


# A finished task in its grace never keeps a new call out: at the bound, the oldest finished
# answer makes room. Only running calls fill the store.

async def test_finished_answers_in_their_grace_never_keep_a_new_call_out(env, monkeypatch):
    from a2a.types.a2a_pb2 import GetTaskRequest
    from a2a.utils.errors import A2AError

    from proximo.doors import a2a_agent as store
    monkeypatch.setattr(store, "MAX_TASKS", 3)
    _door_clock(monkeypatch)
    app = door.build_app(token="t0k")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        ids = []
        for _ in range(3):                                         # three answers that end at once
            ids.append([r.task.id async for r in client.send_message(_tiny(return_immediately=True))][0])
        for task_id in ids:
            for _ in _until_the_limit():
                if (await client.get_task(GetTaskRequest(id=task_id))).status.state == TaskState.TASK_STATE_COMPLETED:
                    break
                await asyncio.sleep(0.02)
        refused = None
        try:
            answered = [r async for r in client.send_message(_tiny())]
        except A2AError as e:
            refused = e
    assert refused is None and answered[-1].task.status.state == TaskState.TASK_STATE_COMPLETED


async def test_a_store_full_of_running_calls_refuses_a_new_one(env, monkeypatch):
    from a2a.utils.errors import A2AError

    from proximo.doors import a2a_agent as store
    from proximo.doors.a2a_agent import perimeter as build_app
    monkeypatch.setattr(store, "MAX_TASKS", 3)
    _door_clock(monkeypatch)
    core = _HeldCalls()
    app = build_app("http://127.0.0.1:41241/", token="t0k", token_env="T", record=lambda *a, **k: None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        for _ in range(3):
            [r async for r in client.send_message(_tiny(return_immediately=True))]
        for _ in _until_the_limit():
            if len(core.calls) == 3:
                break
            await asyncio.sleep(0.01)
        refused = None
        try:
            [r async for r in client.send_message(_tiny(return_immediately=True))]
        except A2AError as e:
            refused = e
        core.go.set()
    assert len(core.calls) == 3
    assert refused is not None
    assert refused.message == "this door holds its most tasks, 3; send again later"


# Each holder of the bearer is one caller: it may not list, and it reads a task only by the id its
# send was given.

LIST_REFUSED = "this door does not list tasks; read a task by its id with GetTask"
TASK_NOT_FOUND = (b'{"error":{"code":-32001,"message":"Task not found","data":[{"@type":'
                  b'"type.googleapis.com/google.rpc.ErrorInfo","reason":"TASK_NOT_FOUND",'
                  b'"domain":"a2a-protocol.org","metadata":{}}]},"id":7,"jsonrpc":"2.0"}')



def _hold():
    from a2a.types.a2a_pb2 import SendMessageConfiguration
    return SendMessageRequest(message=new_data_message({"tool": "proximo_find", "params": {"query": "hold"}}),
                              configuration=SendMessageConfiguration(return_immediately=True))


def _as(app):
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE, headers=BEARER, timeout=20)


async def _finished(client, request):
    """Send returnImmediately, poll GetTask until the call has ended, return the task."""
    from a2a.types.a2a_pb2 import GetTaskRequest
    task_id = [r.task.id async for r in client.send_message(request)][0]
    for _ in _until_the_limit():
        task = await client.get_task(GetTaskRequest(id=task_id))
        if task.status.state not in (TaskState.TASK_STATE_SUBMITTED, TaskState.TASK_STATE_WORKING):
            return task
        await asyncio.sleep(0.02)
    raise AssertionError("the call did not end")


async def _raw_get(hx, task_id) -> bytes:
    body = {"jsonrpc": "2.0", "id": 7, "method": "GetTask", "params": {"id": task_id}}
    return (await hx.post("/", json=body, headers={"A2A-Version": "1.0"})).content


async def test_a_bare_bearer_lists_nothing_and_reads_a_task_only_by_its_id(env, monkeypatch):
    import uuid

    from a2a.types.a2a_pb2 import GetTaskRequest, ListTasksRequest
    from a2a.utils.errors import A2AError
    clock = _door_clock(monkeypatch)
    app = door.build_app(token="t0k")
    marker = "A-private-note-zz9"
    async with _as(app) as hx:
        a = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        answer = await _finished(a, _tiny(return_immediately=True))
        sent = await _finished(a, SendMessageRequest(message=new_data_message(_create_user(comment=marker)),
                                                     configuration=_tiny(return_immediately=True).configuration))
    clock.now += _grace() - 1
    async with _as(app) as hx:
        b = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        refused = None
        try:
            await b.list_tasks(ListTasksRequest(include_artifacts=True))
        except A2AError as e:
            refused = e
        got = await b.get_task(GetTaskRequest(id=sent.id))
        wrong = await _raw_get(hx, str(uuid.uuid4()))
    assert answer.status.state == TaskState.TASK_STATE_COMPLETED
    assert refused is not None and refused.message == LIST_REFUSED
    assert got.status.state == TaskState.TASK_STATE_COMPLETED and marker in _json(got)
    assert wrong == TASK_NOT_FOUND


async def test_an_answer_past_its_grace_is_deleted_whoever_asks_next(env, monkeypatch):
    """The purge that the next read starts deletes the answer from the store, not only from its count."""
    clock = _door_clock(monkeypatch)
    app = door.build_app(token="t0k")
    async with _as(app) as hx:
        answer = await _finished(_client(hx, await A2ACardResolver(hx, BASE).get_agent_card()),
                                 _tiny(return_immediately=True))
        clock.now += _grace() + 1
        await _raw_get(hx, "another-id")                           # this read purges
        clock.now -= _grace() + 1                                  # back inside the grace of the answer
        assert await _raw_get(hx, answer.id) == TASK_NOT_FOUND


# Each holder of the bearer is one caller, so the flood of one holder lets go of the unread answer of
# another: the stated design.

async def test_a_flood_lets_go_of_the_oldest_answer(env, monkeypatch):
    from proximo.doors import a2a_agent as store
    monkeypatch.setattr(store, "MAX_TASKS", 4)
    _door_clock(monkeypatch)
    app = door.build_app(token="t0k")
    async with _as(app) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        answers = [await _finished(client, _tiny(return_immediately=True)) for _ in range(5)]
        read = [await _raw_get(hx, t.id) for t in answers]
    assert [t.status.state for t in answers] == [TaskState.TASK_STATE_COMPLETED] * 5
    assert read[0] == TASK_NOT_FOUND                               # the oldest was let go
    assert all(b'"TASK_STATE_COMPLETED"' in r for r in read[1:])   # and no other


# The bound, the row of a rejected call and the grace, each on the real store or the real door.

async def test_running_calls_and_answers_in_their_grace_never_exceed_the_bound(env, monkeypatch):
    from proximo.doors import a2a_agent as store
    monkeypatch.setattr(store, "MAX_TASKS", 3)
    _door_clock(monkeypatch)
    app = door.build_app(token="t0k")
    held = []
    async with _as(app) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        ended = []
        for _ in range(10):
            ended.append(await _finished(client, _tiny(return_immediately=True)))
            held.append(len((await _store_lists(app)).tasks))
    assert [t.status.state for t in ended] == [TaskState.TASK_STATE_COMPLETED] * 10
    assert held == [1, 2, 3, 3, 3, 3, 3, 3, 3, 3]


async def test_a_refused_runbook_call_is_recorded_by_its_name(env):
    from proximo.doors.a2a_agent import perimeter as build_app
    from proximo.operator.runbooks import Runbook
    rows = []
    books = (Runbook("restart", "Restart", "pve", "the operator's text"),)
    app = build_app("http://127.0.0.1:41241/", token="t0k", token_env="T", runbooks=books,
                    record=lambda action, **k: rows.append((action, k["part"], k["detail"]["tool"])))
    task, _ = await _send_whole(app, {"tool": "runbook.restart", "params": {"x": 1}})
    assert task.status.state == TaskState.TASK_STATE_FAILED
    assert rows == [("call_rejected", "door/a2a", "runbook.restart")]


async def test_a_call_that_returned_before_its_first_save_keeps_its_answer_for_the_grace(monkeypatch):
    """The store's own rule for a call whose return it heard before the SDK saved its task: the
    grace starts at the return, whatever state the task is saved in after."""
    from a2a.helpers.proto_helpers import new_task
    from a2a.server.context import ServerCallContext

    from proximo.doors.a2a_agent import DoorTaskStore
    clock = _door_clock(monkeypatch)
    store, context = DoorTaskStore(), ServerCallContext()
    store.mark_ended("t1")
    await store.save(new_task("t1", "c1", TaskState.TASK_STATE_WORKING), context)
    clock.now += _grace() - 1
    kept = await store.get("t1", context)
    clock.now += 2
    gone = await store.get("t1", context)
    assert kept is not None and gone is None


async def test_the_answer_of_a_long_call_has_its_whole_grace(monkeypatch):
    """A call can run longer than the grace after the last save of its task. Its time in the store starts
    when it returns, so a read at that moment does not delete it."""
    from a2a.helpers.proto_helpers import new_task
    from a2a.server.context import ServerCallContext
    clock = _door_clock(monkeypatch)
    store, context = a2a_agent.DoorTaskStore(), ServerCallContext()
    store.mark_began("t1")
    await store.save(new_task("t1", "c1", TaskState.TASK_STATE_WORKING), context)
    clock.now += 10 * _grace()
    store.mark_ended("t1")
    clock.now += _grace() - 1
    kept = await store.get("t1", context)
    clock.now += 2
    assert kept is not None and await store.get("t1", context) is None


async def test_a_task_that_a_caller_reads_is_a_copy(monkeypatch):
    from a2a.helpers.proto_helpers import new_task
    from a2a.server.context import ServerCallContext
    store, context = a2a_agent.DoorTaskStore(), ServerCallContext()
    await store.save(new_task("t1", "c1", TaskState.TASK_STATE_WORKING), context)
    (await store.get("t1", context)).context_id = "changed"
    assert (await store.get("t1", context)).context_id == "c1"


async def test_the_row_of_an_unknown_tool_does_not_quote_its_name(env):
    await _send(door.build_app(token=DOOR_TOKEN), {"tool": "the caller wrote this", "params": {}})
    (row,) = [r for r in _rows(env) if r["action"] == "call_rejected"]
    assert row["detail"]["reason"] == "unknown tool" and "the caller wrote this" not in json.dumps(row)


async def test_a_fault_of_the_door_is_said_by_its_type_alone(env, monkeypatch):
    async def broken(name, params, *, estate):
        raise LookupError("/the/text/of/the/fault")
    monkeypatch.setattr(dispatch, "call", broken)
    _, state, text, _ = await _send(door.build_app(token=DOOR_TOKEN), {"tool": "proximo_find", "params": {}})
    assert state == TaskState.TASK_STATE_FAILED and text == "tool 'proximo_find' failed: LookupError"


async def test_a_call_that_ran_and_cannot_be_written_gives_its_facts(env, monkeypatch):
    """The library can fail on an answer in a way that no door foresees. The call ran, so the task says so,
    and the facts follow as data."""
    async def ran(name, params, *, estate):
        return {"intent": "abc123", "undo": {"captured": True, "id": "u1"}, "data": object()}
    monkeypatch.setattr(dispatch, "call", ran)
    task, _ = await _send_whole(door.build_app(token="t0k"), {"tool": "proximo_call", "params": {}})
    assert task.status.state == TaskState.TASK_STATE_FAILED
    (facts,) = get_data_parts(task.status.message.parts)
    assert facts["ran"] is True and facts["intent"] == "abc123"


async def test_the_path_of_the_calls_is_never_open_when_it_is_the_path_of_the_card(env):
    app = a2a_agent.perimeter(f"{BASE}/.well-known/agent-card.json", token="t0k", token_env="T",
                              record=lambda *a, **k: None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as hx:
        got = await hx.post("/.well-known/agent-card.json", json={"jsonrpc": "2.0", "id": 1, "method": "GetTask"})
    assert got.status_code == 401


def test_the_open_card_says_what_proximo_is_in_the_words_of_today():
    """The card opens with the sentence that the package says of itself. It does not say "faces" or "audited",
    because Proximo has doors and the record is the ledger. No call is reversible "by construction": UNDO
    puts back what has a read to capture."""
    import tomllib
    from pathlib import Path
    said = tomllib.loads((Path(__file__).resolve().parents[2] / "pyproject.toml").read_text())["project"]["description"]
    described = a2a_agent.build_agent_card("http://127.0.0.1:1/").description
    assert described.startswith(said)
    for old in ("faces", "audited", "by construction", "ethical"):
        assert old not in described
