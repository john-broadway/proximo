"""The core door as an A2A agent: the six tools as the card's skills behind the 0.44 A2A perimeter,
the core's engine behind them, the 0.44 server never loaded, and who asked on every row.

The official a2a-sdk client drives it in process (httpx ASGITransport), the way test_a2a_e2e drives
the 0.44 face: resolve the card, send a DataPart message, read the task back. A refused mutation
fails the task with the spine's own sentence; a message with no tool, or an unknown one, fails the
task and leaves an `a2a_rejected` row in the CORE ledger. The control for the "never loaded" probe
is the 0.44 face itself.
"""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
import sys

import httpx
import pytest

pytest.importorskip("a2a", reason="the [a2a] extra is not installed")

from a2a.client import A2ACardResolver, ClientConfig, ClientFactory  # noqa: E402
from a2a.helpers.proto_helpers import get_data_parts, get_text_parts, new_data_message  # noqa: E402
from a2a.types.a2a_pb2 import SendMessageRequest, TaskState  # noqa: E402

from proximo.core.doors.a2a import door as face  # noqa: E402
from proximo.core.engine import principal  # noqa: E402

BASE = "http://localhost"
SIX = ["audit_entries", "audit_verify", "proximo_call", "proximo_find", "proximo_plan", "proximo_read"]
MUTATE = {"plane": "pve", "method": "DELETE", "path": "/nodes/x/qemu/1", "confirm": True}


@pytest.fixture
def env(monkeypatch, tmp_path):
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var != "PROXIMO_ENV_FILE":   # the pin on the real file stays
            monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_AUDIT_LOG", str(tmp_path / "audit.log"))
    yield tmp_path
    principal.set_serving_face("stdio")


def _rows(tmp_path):
    log = tmp_path / "audit.log"
    return [json.loads(x) for x in log.read_text().splitlines() if x.strip()] if log.exists() else []


async def _send(app, payload, headers=None):
    """Resolve the card, send one data message, return (card, final state, status text, artifacts)."""
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=headers, timeout=20) as hx:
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
    card, state, _, artifacts = await _send(face.build_app(token="t0k"), {"tool": "audit_verify", "params": {}},
                                            {"Authorization": "Bearer t0k"})
    assert card.name == "Proximo"
    assert sorted(s.id for s in card.skills) == SIX
    assert "bearerAuth" in card.security_schemes
    assert state == TaskState.TASK_STATE_COMPLETED
    result = next(a for a in artifacts if a.name == "result")
    answer = get_data_parts(result.parts)[0]          # a fresh box, no ledger: nothing verified (since 2026-11-19)
    assert answer["ok"] is None and answer["entries"] == 0


async def test_a_refused_mutation_fails_the_task_with_the_spines_sentence(env, monkeypatch):
    monkeypatch.setenv("PROXIMO_PRINCIPAL", "agent-a")
    principal.set_serving_face(face.FACE)
    _, state, text, _ = await _send(face.build_app(), {"tool": "proximo_call", "params": MUTATE})
    assert state == TaskState.TASK_STATE_FAILED
    assert "not armed" in text and "ProximoError" not in text
    row = _rows(env)[-1]
    assert row["action"] == "core.refuse"
    assert row["principal"] == {"id": "agent-a", "via": "spawn", "face": "a2a"}


async def test_rejections_land_in_the_core_ledger(env):
    from proximo.core.engine import rawdoor
    app = face.build_app()
    _, s1, t1, _ = await _send(app, {"tool": "pve_list_guests", "params": {}})
    _, s2, t2, _ = await _send(app, {"nothing": "here"})
    assert (s1, s2) == (TaskState.TASK_STATE_FAILED, TaskState.TASK_STATE_FAILED)
    assert "unknown tool" in t1 and "DataPart" in t2
    rows = [(r["action"], r["target"], r["outcome"]) for r in _rows(env)]
    unknown = f"<unknown tool: {len('pve_list_guests')} chars sha256:{rawdoor.fingerprint('pve_list_guests')}>"
    assert rows == [("a2a_rejected", unknown, "rejected"), ("a2a_rejected", "<none>", "rejected")]


async def test_the_bearer_is_the_shared_perimeter(env):
    app = face.build_app(token="t0k")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE) as hx:
        body = {"jsonrpc": "2.0", "id": 1, "method": "tasks/get", "params": {"id": "x"}}
        wrong = await hx.post("/", json=body, headers={"Authorization": "Bearer nope"})
        none = await hx.post("/", json=body)
        card = await hx.get("/.well-known/agent-card.json")
    assert (wrong.status_code, none.status_code, card.status_code) == (401, 401, 200)
    assert [m.cls.__name__ for m in app.user_middleware] == [
        "TrustedHostMiddleware", "CrossOriginGuardMiddleware", "BearerAuthMiddleware"]


def test_a_public_bind_with_no_token_never_starts(env, monkeypatch, capsys):
    import uvicorn
    ran = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: ran.append(1))
    monkeypatch.setenv("PROXIMO_A2A_HOST", "0.0.0.0")  # noqa: S104 -- the refusal under test
    assert face.main([]) == 3
    assert ran == [] and "no auth token" in capsys.readouterr().err


def test_a_signing_key_that_is_set_but_unreadable_refuses_to_start(env, monkeypatch, capsys):
    """The 0.44 loader's rule, carried: never serve unsigned when signing was intended."""
    import uvicorn
    ran = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: ran.append(1))
    monkeypatch.setenv("PROXIMO_A2A_SIGNING_KEY_FILE", str(env / "absent.pem"))
    assert face.main([]) == 3
    assert ran == [] and "SIGNING_KEY" in capsys.readouterr().err


def test_session_rows_land_even_when_serving_crashes(env, monkeypatch):
    import uvicorn

    def boom(*a, **k):
        raise RuntimeError("bind failed")

    monkeypatch.setattr(uvicorn, "run", boom)
    with pytest.raises(RuntimeError, match="bind failed"):
        face.main([])
    kinds = [(r["action"], r["detail"].get("face"), r["target"]) for r in _rows(env)
             if r["action"].startswith("session_")]
    assert kinds == [("session_start", "a2a", "face/a2a"), ("session_end", "a2a", "face/a2a")]


def test_an_unknown_argument_refuses_and_help_exits_clean(env, capsys):
    assert face.main(["--port", "1"]) == 3
    assert face.main(["--help"]) == 0
    assert "PROXIMO_A2A_SIGNING_KEY_FILE" in capsys.readouterr().out


_PROBE = """
import asyncio, sys, httpx
from a2a.client import A2ACardResolver, ClientConfig, ClientFactory
from a2a.helpers.proto_helpers import new_data_message
from a2a.types.a2a_pb2 import SendMessageRequest
{build}
async def go(payload):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://localhost") as hx:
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
                         env={**os.environ, "PROXIMO_AUDIT_LOG": str(env / "audit.log")},
                         capture_output=True, text=True, check=True).stdout.strip()
    return out.splitlines()[-1]


def test_the_door_serves_refuses_and_rejects_in_a_fresh_interpreter(env):
    assert _probe(env, "from proximo.core.doors.a2a import door as f; app = f.build_app()") == "done"
    assert {r["action"] for r in _rows(env)} == {"core.refuse", "a2a_rejected"}


def _badge(env):
    """A real caller key pinned for the camera, and a badge minted with it."""
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from proximo.core.doors.badge import mint_badge, public_jwk

    pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    pins = env / "pins"
    pins.mkdir()
    (pins / "agent-x.jwk").write_text(json.dumps(public_jwk(pem, "agent-x")))
    return pins, mint_badge(pem, "agent-x")


async def test_a_badge_is_verified_by_the_camera_and_its_rows_land_in_the_core_ledger(env, monkeypatch):
    pins, badge = _badge(env)
    monkeypatch.setenv("PROXIMO_CALLER_KEYS_DIR", str(pins))
    monkeypatch.setenv("PROXIMO_PRINCIPAL", "name-tag")
    _, state, text, _ = await _send(face.build_app(), {"tool": "proximo_call", "params": MUTATE},
                                    {"Proximo-Principal": badge})
    assert state == TaskState.TASK_STATE_FAILED and "not armed" in text
    rows = {r["action"]: r for r in _rows(env)}
    assert rows["caller_arrived"]["detail"] == {"caller": "agent-x"}
    assert rows["core.refuse"]["principal"]["id"] == "agent-x"
    assert rows["core.refuse"]["principal"]["via"] == "verified"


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
            "params": {"plane": "pve", "method": "POST", "path": "/access/users", "args": {"userid": "u@pve", **args}}}


def _json(msg) -> str:
    from google.protobuf.json_format import MessageToJson
    return MessageToJson(msg)


def _client(hx, card):
    return ClientFactory(ClientConfig(httpx_client=hx, streaming=False, polling=False)).create(card)


async def _send_whole(app, payload, keep=False):
    """One client sends one message; return (the task, every response serialised whole). With
    `keep`, the message is sent returnImmediately, the only send whose task the store keeps after
    its answer, and the task returned is the finished one GetTask reads."""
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
        for _ in range(200 if keep else 0):
            task = await client.get_task(GetTaskRequest(id=task.id))
            if task.status.state not in (TaskState.TASK_STATE_SUBMITTED, TaskState.TASK_STATE_WORKING):
                break
            await asyncio.sleep(0.02)
        if keep:
            whole += _json(task)
        return task, whole


async def _store_lists(app):
    """Every task the door's own store holds for a bare bearer, read from that store: on the wire a
    bare bearer may not list (LIST_REFUSED), so a test that looks at the whole store looks there."""
    from a2a.server.context import ServerCallContext
    from a2a.types.a2a_pb2 import ListTasksRequest
    (store,) = [r.endpoint.__self__.request_handler.task_store for r in app.routes
                if getattr(getattr(r.endpoint, "__self__", None), "request_handler", None) is not None]
    return await store.list(ListTasksRequest(page_size=100), ServerCallContext())


async def _read_back(app, task_id):
    """A second, separately built client on the same bearer: GetTask on the id, and ListTasks
    (refused on a bare bearer); then everything the door's store holds."""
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
    task, whole = await _send_whole(face.build_app(token="t0k"), _create_user(password=PLANTED_PASSWORD))
    assert task.status.state == TaskState.TASK_STATE_COMPLETED        # it reached the core and was planned
    answer = get_data_parts(task.artifacts[0].parts)[0]
    assert answer["arguments"]["password"].startswith("[redacted sha256:")
    assert PLANTED_PASSWORD not in whole


async def test_a_second_client_on_the_same_bearer_reads_no_argument_back(env):
    app = face.build_app(token="t0k")
    task, _ = await _send_whole(app, _create_user(password=PLANTED_PASSWORD), keep=True)
    got, listed = await _read_back(app, task.id)
    assert PLANTED_PASSWORD not in got
    assert PLANTED_PASSWORD not in listed


async def _rest_answer(payload) -> str:
    """The REST door's answer to the same call, as its body: what every door hands back for it."""
    from proximo.core.doors import http as rest_door
    app = rest_door.build_app(token="t0k")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE, headers=BEARER) as hx:
        r = await hx.post(f"/tools/{payload['tool']}", json=payload["params"])
    assert r.status_code == 200, r.text[:300]
    return r.text


PLANTED_LONG_PASSWORD = "PLANTED-password-" + "p" * 2000


def _parts_are_rests(task, rest: str, value: str, whole_task: list[str]) -> None:
    """What a kept answer may hold: each part of the `result` artifact, parsed, is REST's answer for the
    same call; `value` appears in each part as many times as in REST's body, and nowhere else in the task (each
    text in `whole_task` is a serialised response or read-back of it)."""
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
    """Since every door hands the core's whole answer (5152260a), the plan's answer echoes a long non-secret
    argument whole, as REST does: in each part of the answer, once, its own `arguments`. The message is not kept
    (no history), and a secret-named argument of the same length is only its fingerprint, as on REST."""
    payload = _create_user(comment=PLANTED_COMMENT, password=PLANTED_LONG_PASSWORD)
    app = face.build_app(token="t0k")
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
    """What IS kept: the plan's answer names a short non-secret argument as it was sent, once in each part, and
    every holder of the bearer reads that answer back; the message that carried it is not kept."""
    short = "PLANTED-comment-short"
    app = face.build_app(token="t0k")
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
    app = face.build_app(token="t0k")
    task, whole = await _send_whole(app, payload, keep=True)
    got, listed = await _read_back(app, task.id)
    for seen in (whole, got, listed):
        assert "q" * 1000 not in seen and len(seen) < len(LONG)


async def test_a_90000_character_argument_is_carried_back_only_as_the_answers_own_echo(env):
    """An argument the long string IS comes back as every door hands it, in the answer's own `arguments`, once in
    each part, as on REST; the message that carried it is not kept (no history)."""
    payload = _create_user(comment=LONG)
    app = face.build_app(token="t0k")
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


# Captured from the released 0.57.0 (88a554ff) for these two calls; the fix leaves the answer as it was. The plan
# also carries the four facts every door hands whole since the core's whole answer (5152260a): `channel`, `needs`,
# `tier` and `untrusted`, which 0.57.0's A2A answer left out.
# The same answer again, last, as the exact JSON text REST writes for it.
_PLAN_VERSION_TEXT = (
    '{"address":"GET /version","plane":"pve","access":"read","tier":null,"why":null,"untrusted":false,'
    '"channel":null,"allowed":true,"reason":"read","needs":null,"arguments":{},"published_parameters":{},'
    '"vendor_door":{"verdict":"unknown","token":"none served","why":"no usable credential on this box (none set,'
    ' or the file floor refused it): what a token holds is not read"}}')
_PLAN_VERSION = {
    "status": {"state": "TASK_STATE_COMPLETED", "timestamp": "<ts>"},
    "artifacts": [{"artifactId": "<id>", "name": "result", "parts": [{"data": {
        "access": "read", "address": "GET /version", "allowed": True, "arguments": {}, "channel": None,
        "needs": None, "plane": "pve", "tier": None, "untrusted": False,
        "published_parameters": {}, "reason": "read",
        "vendor_door": {"token": "none served", "verdict": "unknown",
                        "why": "no usable credential on this box (none set, or the file floor refused it):"
                               " what a token holds is not read"},
        "why": None}}, {"mediaType": "application/json", "text": _PLAN_VERSION_TEXT}]}],
}
_UNKNOWN_TOOL_AT_0_57_0 = {
    "status": {"state": "TASK_STATE_FAILED", "timestamp": "<ts>",
               "message": {"contextId": "<id>", "messageId": "<id>", "role": "ROLE_AGENT", "taskId": "<id>",
                           "parts": [{"text": "unknown tool 'nosuch'"}]}},
    "artifacts": [],
}


@pytest.mark.parametrize(("payload", "expected"), [
    ({"tool": "proximo_plan", "params": {"plane": "pve", "method": "GET", "path": "/version"}},
     _PLAN_VERSION),
    ({"tool": "nosuch", "params": {}}, _UNKNOWN_TOOL_AT_0_57_0),
], ids=["completed", "refused"])
async def test_a_call_with_no_secret_gets_the_answer_the_fix_leaves_as_it_was(env, payload, expected):
    task, _ = await _send_whole(face.build_app(token="t0k"), payload)
    assert _answer_only(task) == expected


# One message per task: a message that names a task id is refused before anything runs, so no
# second message lands in a task's history and nothing is dispatched for it.

ONE_PER_TASK = "this door takes one message per task; send a new message without a task id"


def _follow_up(task_id):
    message = new_data_message(_create_user(password=PLANTED_PASSWORD))
    message.task_id = task_id
    return SendMessageRequest(message=message)


class _HeldCore:
    """The core's card and calls, with each call held until `go` is set, and every call counted."""

    def __init__(self):
        from proximo.core.doors.dispatch import Core
        self._core = Core()
        self.entered, self.go, self.calls, self.cancelled = asyncio.Event(), asyncio.Event(), [], []

    def list_sync(self):
        return self._core.list_sync()

    async def call(self, name, params):
        self.calls.append(name)
        self.entered.set()
        try:
            await self.go.wait()
        except asyncio.CancelledError:
            self.cancelled.append(name)
            raise
        return await self._core.call(name, params)


async def test_a_follow_up_into_a_running_task_is_refused_and_kept_nowhere(env):
    from a2a.types.a2a_pb2 import GetTaskRequest, SendMessageConfiguration
    from a2a.utils.errors import A2AError

    from proximo.core.doors.a2a.app import build_app
    core, rows = _HeldCore(), []
    app = build_app(None, token="t0k", dispatch=core, record=lambda *a, **k: rows.append((a, k)), words=None)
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
        for _ in range(100):                                       # the first call finishes on its own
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
    app = face.build_app(token="t0k")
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
    """The door's own start from a fresh process's root logger, with uvicorn's own logging set up
    from what the door hands it (in process; no server is started): no `a2a` logger and not the
    root is on at DEBUG, the level at which the SDK logs each request body (its dispatcher) and
    each call's headers, the bearer among them (its agent_execution), and a call with a planted
    argument puts no DEBUG record on the dispatcher."""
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
        assert face.main([]) == 0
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

    from proximo.core.doors.a2a import executor

    async def fails_first(self, context, event_queue):
        raise RuntimeError("the executor failed before its task")
    monkeypatch.setattr(executor.ProximoAgentExecutor, "execute", fails_first)
    app = face.build_app(token="t0k")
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

    from proximo.core.doors.a2a.store import DoorTaskStore
    store, context = DoorTaskStore(), ServerCallContext()
    task = new_task("t1", "c1", TaskState.TASK_STATE_SUBMITTED,
                    history=[new_data_message(_create_user(password=PLANTED_PASSWORD))])
    await store.save(task, context)
    kept = await store.get("t1", context)
    assert kept is not None and len(kept.history) == 0 and PLANTED_PASSWORD not in _json(kept)
    assert len(task.history) == 1                                  # the caller's object is left as it was


# A task is kept while it runs and for a short grace after its answer, then deleted; the store
# holds a bounded number of tasks; the caller's context id is not kept.

class _Clock:
    """The store's clock, moved by hand (asyncio's own clock is never touched)."""

    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def _door_clock(monkeypatch):
    from proximo.core.doors.a2a import store
    clock = _Clock()
    monkeypatch.setattr(store, "_monotonic", clock, raising=False)
    return clock


def _grace():
    from proximo.core.doors.a2a import store
    return getattr(store, "TASK_GRACE_SECONDS", 60.0)


async def test_a_finished_task_is_gone_for_every_client_after_the_grace(env, monkeypatch):
    from a2a.types.a2a_pb2 import GetTaskRequest
    from a2a.utils.errors import A2AError
    clock = _door_clock(monkeypatch)
    app = face.build_app(token="t0k")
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

    from proximo.core.doors.a2a.app import build_app
    clock, core = _door_clock(monkeypatch), _HeldCore()
    app = build_app(None, token="t0k", dispatch=core, record=lambda *a, **k: None, words=None)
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
        for _ in range(100):
            got = await client.get_task(GetTaskRequest(id=task_id))
            if got.status.state == TaskState.TASK_STATE_COMPLETED:
                break
            await asyncio.sleep(0.05)
    assert running.status.state not in (TaskState.TASK_STATE_COMPLETED, TaskState.TASK_STATE_FAILED)
    assert got.status.state == TaskState.TASK_STATE_COMPLETED and len(got.artifacts) == 1


async def test_the_store_holds_no_more_tasks_than_its_bound(env, monkeypatch):
    from a2a.types.a2a_pb2 import SendMessageConfiguration
    from a2a.utils.errors import A2AError

    from proximo.core.doors.a2a import store
    from proximo.core.doors.a2a.app import build_app
    monkeypatch.setattr(store, "MAX_TASKS", 3, raising=False)
    _door_clock(monkeypatch)
    core = _HeldCore()
    app = build_app(None, token="t0k", dispatch=core, record=lambda *a, **k: None, words=None)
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
    app = face.build_app(token="t0k")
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
    app = face.build_app(token="t0k")
    from a2a.types.a2a_pb2 import SendMessageConfiguration
    message = new_data_message({"tool": "proximo_find", "params": {"query": "version"}})
    message.context_id = long_context
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        sent = [r async for r in client.send_message(SendMessageRequest(
            message=message, configuration=SendMessageConfiguration(return_immediately=True)))]
        for _ in range(200):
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

    from proximo.core.doors.a2a import app as perimeter
    core = _HeldCore()
    app = perimeter.build_app(None, token="t0k", dispatch=core, record=lambda *a, **k: None, words=None)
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
        for _ in range(100):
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
    app = face.build_app(token="t0k")
    task, whole = await _send_whole(app, {"tool": name, "params": {}}, keep=True)
    got, listed = await _read_back(app, task.id)
    _, audit = await _send_whole(app, {"tool": "audit_entries", "params": {"action": "a2a_rejected"}})
    ledger = (env / "audit.log").read_text()
    assert task.status.state == TaskState.TASK_STATE_FAILED
    for seen in (ledger, audit, whole, got, listed):
        assert PLANTED_PASSWORD not in seen
    rows = [r for r in _rows(env) if r["action"] == "a2a_rejected"]
    assert [r["target"] for r in rows] == [f"<{type(name).__name__}>"]


@pytest.mark.parametrize("ending", ["raises", "returns-submitted", "returns-working"])
async def test_a_call_that_ends_without_a_final_state_gives_its_place_back(env, monkeypatch, ending):
    """Whatever state a call's task was last saved in, once its call has returned it is a finished
    task, and a finished task never keeps a new call out: a store full of tasks no call is running
    refuses no one."""
    from a2a.helpers.proto_helpers import new_task
    from a2a.server.tasks import TaskUpdater
    from a2a.utils.errors import A2AError

    from proximo.core.doors.a2a import executor, store
    monkeypatch.setattr(store, "MAX_TASKS", 3, raising=False)
    clock = _door_clock(monkeypatch)

    async def ends_early(self, context, event_queue):
        await event_queue.enqueue_event(new_task(context.task_id, context.context_id, TaskState.TASK_STATE_SUBMITTED))
        if ending == "raises":
            raise RuntimeError("the executor failed after its first save")
        if ending == "returns-working":
            await TaskUpdater(event_queue, context.task_id, context.context_id).start_work()
    monkeypatch.setattr(executor.ProximoAgentExecutor, "execute", ends_early)
    app = face.build_app(token="t0k")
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


async def test_a_streaming_message_naming_a_task_id_is_refused_with_the_doors_sentence(env):
    app = face.build_app(token="t0k")
    body = {"jsonrpc": "2.0", "id": 1, "method": "SendStreamingMessage", "params": {"message": {
        "messageId": "m1", "role": "ROLE_USER", "taskId": "some-task",
        "parts": [{"data": _create_user(password=PLANTED_PASSWORD)}]}}}
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers={**BEARER, "A2A-Version": "1.0"}, timeout=20) as hx:
        answer = (await hx.post("/", json=body)).json()
    assert answer["error"]["message"] == ONE_PER_TASK
    assert PLANTED_PASSWORD not in json.dumps(answer)


# A blocking send carries its whole answer in its response, so its task is deleted when that
# response is sent; only a returnImmediately send's task keeps the grace. A blocking send counts
# once against the bound, and a verified caller is also held to its own bound.

def _tiny(**config):
    from a2a.types.a2a_pb2 import SendMessageConfiguration
    return SendMessageRequest(message=new_data_message({"tool": "proximo_find", "params": {"query": "version"}}),
                              configuration=SendMessageConfiguration(**config))


async def test_a_blocking_sends_task_is_gone_once_its_answer_is_sent(env, monkeypatch):
    from a2a.types.a2a_pb2 import GetTaskRequest
    from a2a.utils.errors import A2AError
    _door_clock(monkeypatch)
    app = face.build_app(token="t0k")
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
    """The reviewer's fill: 1000 messages with no tool, sent one after another and each answered.
    Once they have returned, the next caller is let in at once."""
    from a2a.types.a2a_pb2 import Message, Part, Role
    from a2a.utils.errors import A2AError
    _door_clock(monkeypatch)
    app = face.build_app(token="t0k")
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
    app = face.build_app(token="t0k")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        task_id = [r.task.id async for r in client.send_message(_tiny(return_immediately=True))][0]
        for _ in range(100):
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

    from proximo.core.doors.a2a import store
    from proximo.core.doors.a2a.app import build_app
    monkeypatch.setattr(store, "MAX_TASKS", 10, raising=False)
    _door_clock(monkeypatch)
    core = _HeldCore()
    app = build_app(None, token="t0k", dispatch=core, record=lambda *a, **k: None, words=None)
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
            for _ in range(200):
                if len(core.calls) + len(refused) == n:
                    break
                await asyncio.sleep(0.01)
        entered = len(core.calls)
        core.go.set()
        ends = await asyncio.wait_for(asyncio.gather(*sends), 20)
    assert entered == 10 and refused == []
    assert ends == [TaskState.TASK_STATE_COMPLETED] * 10


def _two_badges(env):
    """Two real caller keys pinned for the camera, and a badge minted with each."""
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from proximo.core.doors.badge import mint_badge, public_jwk
    pins = env / "pins"
    pins.mkdir()
    badges = []
    for name in ("agent-a", "agent-b"):
        pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        (pins / f"{name}.jwk").write_text(json.dumps(public_jwk(pem, name)))
        badges.append(mint_badge(pem, name))
    return pins, badges


async def test_one_verified_caller_cannot_take_every_place(env, monkeypatch):
    from a2a.utils.errors import A2AError

    from proximo.core.doors.a2a import store
    from proximo.core.doors.a2a.app import build_app
    pins, (badge_a, badge_b) = _two_badges(env)
    monkeypatch.setenv("PROXIMO_CALLER_KEYS_DIR", str(pins))
    monkeypatch.setattr(store, "MAX_TASKS", 4, raising=False)
    monkeypatch.setattr(store, "MAX_TASKS_PER_CALLER", 2, raising=False)
    _door_clock(monkeypatch)
    core = _HeldCore()
    app = build_app(None, token="t0k", dispatch=core, record=lambda *a, **k: None, words=None)

    async def sends(badge, n):
        out = []
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                     headers={**BEARER, "Proximo-Principal": badge}, timeout=20) as hx:
            client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
            for _ in range(n):
                try:
                    out.append([r async for r in client.send_message(_tiny(return_immediately=True))][0].task.id)
                except A2AError as e:
                    out.append(e)
        return out
    a = await sends(badge_a, 3)
    b = await sends(badge_b, 1)
    core.go.set()
    assert [isinstance(x, str) for x in a] == [True, True, False]
    assert a[2].message == ("this caller is running 2 calls on this door, and its most is 2; "
                            "send again when one has ended")
    assert isinstance(b[0], str)                                   # the other caller is let in


@pytest.mark.parametrize("immediately", [False, True], ids=["blocking", "return-immediately"])
async def test_the_send_response_carries_no_history_whatever_the_executors_order(env, monkeypatch, immediately):
    """The executor's order before 2026-10-04: an artifact first, no task. The SDK then builds the
    task it answers with from the caller's message; the door's answer carries none of it."""
    from a2a.helpers.proto_helpers import new_text_part
    from a2a.server.tasks import TaskUpdater
    from a2a.types.a2a_pb2 import SendMessageConfiguration

    from proximo.core.doors.a2a import executor

    async def artifact_first(self, context, event_queue):
        updater = TaskUpdater(event_queue, context.task_id, context.context_id)
        await updater.add_artifact(parts=[new_text_part("answer")], name="result")
        await updater.complete()
    monkeypatch.setattr(executor.ProximoAgentExecutor, "execute", artifact_first)
    app = face.build_app(token="t0k")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        sent = [r async for r in client.send_message(SendMessageRequest(
            message=new_data_message(_create_user(password=PLANTED_PASSWORD)),
            configuration=SendMessageConfiguration(return_immediately=immediately)))]
    assert sent and all(PLANTED_PASSWORD not in _json(r) for r in sent)
    assert [len(r.task.history) for r in sent if r.HasField("task")] == [0] * len(sent)


async def test_a_stream_closed_from_another_task_gives_its_place_back(env, monkeypatch):
    """A streaming send suspended at an event, then closed from a different task (a client that went
    away): the message's place comes back, so the bound cannot fill one leak at a time."""
    from a2a.server.context import ServerCallContext
    from a2a.server.request_handlers import DefaultRequestHandler
    from a2a.types.a2a_pb2 import SendMessageConfiguration

    from proximo.core.doors.a2a import app as perimeter
    from proximo.core.doors.a2a import store
    from proximo.core.doors.a2a.executor import ProximoAgentExecutor
    monkeypatch.setattr(store, "MAX_TASKS", 1, raising=False)

    async def one_event(self, params, context):
        yield "an event"
    monkeypatch.setattr(DefaultRequestHandler, "on_message_send_stream", one_event)
    door = store.DoorTaskStore()
    handler = perimeter._OneMessagePerTask(
        agent_executor=ProximoAgentExecutor(dispatch=_HeldCore(), record=lambda *a, **k: None),
        task_store=door, agent_card=perimeter.build_agent_card(BASE, secured=True, tools=[]))
    request = SendMessageRequest(message=new_data_message({"tool": "proximo_find", "params": {"query": "v"}}),
                                 configuration=SendMessageConfiguration(return_immediately=True))
    stream = handler.on_message_send_stream(request, ServerCallContext())
    assert await stream.__anext__() == "an event"                 # the place is taken, the stream waits

    async def close_elsewhere():
        try:
            await stream.aclose()
        except (ValueError, RuntimeError):
            pass
    await asyncio.create_task(close_elsewhere())
    assert not isinstance(door.reserve("", blocking=True), str)    # the place came back


async def test_a_task_saved_finished_is_deleted_after_the_grace_with_no_word_from_its_call(monkeypatch):
    """The store's own rule, apart from the executor's `ended`: a task saved in a final state
    starts its grace at that save."""
    from a2a.helpers.proto_helpers import new_task
    from a2a.server.context import ServerCallContext

    from proximo.core.doors.a2a.store import DoorTaskStore
    clock = _door_clock(monkeypatch)
    store, context = DoorTaskStore(), ServerCallContext()
    await store.save(new_task("t1", "c1", TaskState.TASK_STATE_COMPLETED), context)
    clock.now += _grace() - 1
    kept = await store.get("t1", context)
    clock.now += 2
    gone = await store.get("t1", context)
    assert kept is not None and gone is None


async def test_an_unknown_tool_name_is_recorded_by_its_length_and_fingerprint(env):
    from proximo.core.engine import rawdoor
    name = "Bearer " + PLANTED_PASSWORD
    app = face.build_app(token="t0k")
    task, _ = await _send_whole(app, {"tool": name, "params": {}})
    _, audit = await _send_whole(app, {"tool": "audit_entries", "params": {"action": "a2a_rejected"}})
    ledger = (env / "audit.log").read_text()
    assert task.status.state == TaskState.TASK_STATE_FAILED
    assert PLANTED_PASSWORD not in ledger and PLANTED_PASSWORD not in audit
    rows = [r for r in _rows(env) if r["action"] == "a2a_rejected"]
    assert [r["target"] for r in rows] == [f"<unknown tool: {len(name)} chars sha256:{rawdoor.fingerprint(name)}>"]


async def test_a_known_tool_name_is_recorded_as_it_is(env):
    app = face.build_app(token="t0k")
    task, _ = await _send_whole(app, {"tool": "proximo_read", "params": {}})   # a required param missing
    assert task.status.state == TaskState.TASK_STATE_FAILED
    assert [r["target"] for r in _rows(env) if r["action"] == "a2a_rejected"] == ["proximo_read"]


# A finished task in its grace never keeps a new call out: at the bound, the oldest finished
# answer makes room. Only running calls fill the store.

async def test_finished_answers_in_their_grace_never_keep_a_new_call_out(env, monkeypatch):
    from a2a.types.a2a_pb2 import GetTaskRequest
    from a2a.utils.errors import A2AError

    from proximo.core.doors.a2a import store
    monkeypatch.setattr(store, "MAX_TASKS", 3, raising=False)
    _door_clock(monkeypatch)
    app = face.build_app(token="t0k")
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        ids = []
        for _ in range(3):                                         # three answers that end at once
            ids.append([r.task.id async for r in client.send_message(_tiny(return_immediately=True))][0])
        for task_id in ids:
            for _ in range(100):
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

    from proximo.core.doors.a2a import store
    from proximo.core.doors.a2a.app import build_app
    monkeypatch.setattr(store, "MAX_TASKS", 3, raising=False)
    _door_clock(monkeypatch)
    core = _HeldCore()
    app = build_app(None, token="t0k", dispatch=core, record=lambda *a, **k: None, words=None)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                 headers=BEARER, timeout=20) as hx:
        client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        for _ in range(3):
            [r async for r in client.send_message(_tiny(return_immediately=True))]
        for _ in range(200):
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


async def test_a_caller_who_floods_lets_go_of_its_own_answers_not_another_callers(env, monkeypatch):
    from a2a.types.a2a_pb2 import GetTaskRequest
    from a2a.utils.errors import A2AError

    from proximo.core.doors.a2a import store
    from proximo.core.doors.a2a.app import build_app
    pins, (badge_a, badge_b) = _two_badges(env)
    monkeypatch.setenv("PROXIMO_CALLER_KEYS_DIR", str(pins))
    monkeypatch.setattr(store, "MAX_TASKS", 4, raising=False)
    monkeypatch.setattr(store, "MAX_TASKS_PER_CALLER", 4, raising=False)   # so B can flood alone
    _door_clock(monkeypatch)
    from proximo.core.doors.dispatch import Core
    app = build_app(None, token="t0k", dispatch=Core(), record=lambda *a, **k: None, words=None)

    async def as_caller(badge, n):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                     headers={**BEARER, "Proximo-Principal": badge}, timeout=20) as hx:
            client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
            ids = []
            for _ in range(n):
                task_id = [r.task.id async for r in client.send_message(_tiny(return_immediately=True))][0]
                for _ in range(100):                               # it ends at once
                    got = await client.get_task(GetTaskRequest(id=task_id))
                    if got.status.state == TaskState.TASK_STATE_COMPLETED:
                        break
                    await asyncio.sleep(0.02)
                ids.append(task_id)
            return ids

    async def found(badge, task_id):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE,
                                     headers={**BEARER, "Proximo-Principal": badge}, timeout=20) as hx:
            client = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
            try:
                got = await client.get_task(GetTaskRequest(id=task_id))
                return got.status.state == TaskState.TASK_STATE_COMPLETED
            except A2AError:
                return False
    (a_answer,) = await as_caller(badge_a, 1)
    b_answers = await as_caller(badge_b, 4)                        # the store is full at B's fourth
    assert await found(badge_a, a_answer)                          # A's answer is still there to poll
    assert [await found(badge_b, t) for t in b_answers] == [False, True, True, True]


# A caller reads only its own tasks. With badges, GetTask, ListTasks and every read by a task id
# answer a caller only of its own tasks, and of another's exactly as of an id that never was. A bare
# bearer is one caller: it may not list, and it reads a task only by the id its send was given.

LIST_REFUSED = "this door lists tasks only to a verified caller; read a task by its id with GetTask"
TASK_NOT_FOUND = (b'{"error":{"code":-32001,"message":"Task not found","data":[{"@type":'
                  b'"type.googleapis.com/google.rpc.ErrorInfo","reason":"TASK_NOT_FOUND",'
                  b'"domain":"a2a-protocol.org","metadata":{}}]},"id":7,"jsonrpc":"2.0"}')


def _badges(env, names):
    """Real caller keys pinned for the camera, one per name, and a badge minted with each."""
    pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    from proximo.core.doors.badge import mint_badge, public_jwk
    pins = env / "pins"
    pins.mkdir()
    badges = []
    for name in names:
        pem = ec.generate_private_key(ec.SECP256R1()).private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        (pins / f"{name}.jwk").write_text(json.dumps(public_jwk(pem, name)))
        badges.append(mint_badge(pem, name))
    return pins, badges


class _HoldsWhatItIsTold:
    """The core's card and calls; a `proximo_find` for "hold" is held until `go` is set."""

    def __init__(self):
        from proximo.core.doors.dispatch import Core
        self._core = Core()
        self.held, self.go = 0, asyncio.Event()

    def list_sync(self):
        return self._core.list_sync()

    async def call(self, name, params):
        if params.get("query") == "hold":
            self.held += 1
            await self.go.wait()
        return await self._core.call(name, params)


def _hold():
    from a2a.types.a2a_pb2 import SendMessageConfiguration
    return SendMessageRequest(message=new_data_message({"tool": "proximo_find", "params": {"query": "hold"}}),
                              configuration=SendMessageConfiguration(return_immediately=True))


def _as(app, badge=None):
    headers = {**BEARER, "Proximo-Principal": badge} if badge else BEARER
    return httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=BASE, headers=headers, timeout=20)


async def _finished(client, request):
    """Send returnImmediately, poll GetTask until the call has ended, return the task."""
    from a2a.types.a2a_pb2 import GetTaskRequest
    task_id = [r.task.id async for r in client.send_message(request)][0]
    for _ in range(200):
        task = await client.get_task(GetTaskRequest(id=task_id))
        if task.status.state not in (TaskState.TASK_STATE_SUBMITTED, TaskState.TASK_STATE_WORKING):
            return task
        await asyncio.sleep(0.02)
    raise AssertionError("the call did not end")


async def _raw_get(hx, task_id) -> bytes:
    body = {"jsonrpc": "2.0", "id": 7, "method": "GetTask", "params": {"id": task_id}}
    return (await hx.post("/", json=body, headers={"A2A-Version": "1.0"})).content


async def test_a_verified_caller_reads_nothing_of_another_callers_tasks(env, monkeypatch):
    import uuid

    from a2a.types.a2a_pb2 import ListTasksRequest, SendMessageConfiguration

    from proximo.core.doors.a2a.app import build_app
    pins, (badge_a, badge_b) = _badges(env, ("agent-a", "agent-b"))
    monkeypatch.setenv("PROXIMO_CALLER_KEYS_DIR", str(pins))
    core = _HoldsWhatItIsTold()
    app = build_app(None, token="t0k", dispatch=core, record=lambda *a, **k: None, words=None)
    marker = "A-private-note-zz9"
    async with _as(app, badge_a) as hx:
        a = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        answer = await _finished(a, SendMessageRequest(message=new_data_message(_create_user(comment=marker)),
                                                       configuration=SendMessageConfiguration(return_immediately=True)))
        running = [r.task.id async for r in a.send_message(_hold())][0]
        for _ in range(200):
            if core.held:
                break
            await asyncio.sleep(0.01)
        a_lists = await a.list_tasks(ListTasksRequest(include_artifacts=True))
        a_reads = await _raw_get(hx, answer.id)
    async with _as(app, badge_b) as hx:
        b = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        b_lists = await b.list_tasks(ListTasksRequest(include_artifacts=True))
        b_reads = [await _raw_get(hx, t) for t in (answer.id, running, str(uuid.uuid4()))]
    core.go.set()
    assert answer.status.state == TaskState.TASK_STATE_COMPLETED and marker in _json(answer)
    assert {t.id for t in a_lists.tasks} == {answer.id, running} and marker.encode() in a_reads
    assert list(b_lists.tasks) == [] and marker not in _json(b_lists)
    assert b_reads == [TASK_NOT_FOUND] * 3


async def test_a_bare_bearer_lists_nothing_and_reads_a_task_only_by_its_id(env, monkeypatch):
    import uuid

    from a2a.types.a2a_pb2 import GetTaskRequest, ListTasksRequest
    from a2a.utils.errors import A2AError
    clock = _door_clock(monkeypatch)
    app = face.build_app(token="t0k")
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
    """The purge that B's read starts deletes A's answer from the store, not only from its count."""
    from proximo.core.doors.a2a.app import build_app
    pins, (badge_a, badge_b) = _badges(env, ("agent-a", "agent-b"))
    monkeypatch.setenv("PROXIMO_CALLER_KEYS_DIR", str(pins))
    clock = _door_clock(monkeypatch)
    from proximo.core.doors.dispatch import Core
    app = build_app(None, token="t0k", dispatch=Core(), record=lambda *a, **k: None, words=None)
    async with _as(app, badge_a) as hx:
        answer = await _finished(_client(hx, await A2ACardResolver(hx, BASE).get_agent_card()),
                                 _tiny(return_immediately=True))
    clock.now += _grace() + 1
    async with _as(app, badge_b) as hx:
        await _raw_get(hx, answer.id)                              # B's read purges
    clock.now -= _grace() + 1                                      # back inside A's grace
    async with _as(app, badge_a) as hx:
        a_reads = await _raw_get(hx, answer.id)
    assert a_reads == TASK_NOT_FOUND


# A finished answer never keeps its own caller out: only running calls count against a verified
# caller's own bound; its answers in their grace count against the store's, where room is made.

async def test_a_verified_callers_own_finished_answers_never_keep_it_out(env, monkeypatch):
    from a2a.utils.errors import A2AError

    from proximo.core.doors.a2a import store
    from proximo.core.doors.a2a.app import build_app
    pins, (badge_a, _) = _badges(env, ("agent-a", "agent-b"))
    monkeypatch.setenv("PROXIMO_CALLER_KEYS_DIR", str(pins))
    monkeypatch.setattr(store, "MAX_TASKS", 4, raising=False)
    monkeypatch.setattr(store, "MAX_TASKS_PER_CALLER", 2, raising=False)    # the shipped ratio
    _door_clock(monkeypatch)
    from proximo.core.doors.dispatch import Core
    app = build_app(None, token="t0k", dispatch=Core(), record=lambda *a, **k: None, words=None)
    async with _as(app, badge_a) as hx:
        a = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        ended = [await _finished(a, _tiny(return_immediately=True)) for _ in range(2)]
        refused = None
        try:
            answered = [r async for r in a.send_message(_tiny())]
        except A2AError as e:
            refused = e
    assert [t.status.state for t in ended] == [TaskState.TASK_STATE_COMPLETED] * 2
    assert refused is None and answered[-1].task.status.state == TaskState.TASK_STATE_COMPLETED



# With a bare bearer every holder is one caller, so one holder's flood lets go of another's unread
# answer: the stated design. With badges the door lets go first from the caller holding the most
# places; here that is the flooder, so the other caller's answer stays.

@pytest.mark.parametrize("mode", ["bare-bearer", "badges"])
async def test_a_flood_lets_go_of_another_holders_answer_only_on_a_bare_bearer(env, monkeypatch, mode):
    from proximo.core.doors.a2a import store
    from proximo.core.doors.a2a.app import build_app
    badge_a = badge_b = None
    if mode == "badges":
        pins, (badge_a, badge_b) = _badges(env, ("agent-a", "agent-b"))
        monkeypatch.setenv("PROXIMO_CALLER_KEYS_DIR", str(pins))
    monkeypatch.setattr(store, "MAX_TASKS", 4, raising=False)
    monkeypatch.setattr(store, "MAX_TASKS_PER_CALLER", 2, raising=False)    # the shipped ratio
    _door_clock(monkeypatch)
    from proximo.core.doors.dispatch import Core
    app = build_app(None, token="t0k", dispatch=Core(), record=lambda *a, **k: None, words=None)
    async with _as(app, badge_a) as hx:
        a_answer = await _finished(_client(hx, await A2ACardResolver(hx, BASE).get_agent_card()),
                                   _tiny(return_immediately=True))
    async with _as(app, badge_b) as hx:
        b = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        flood = [await _finished(b, _tiny(return_immediately=True)) for _ in range(4)]
    async with _as(app, badge_a) as hx:
        a_reads = await _raw_get(hx, a_answer.id)
    assert [t.status.state for t in flood] == [TaskState.TASK_STATE_COMPLETED] * 4
    if mode == "bare-bearer":
        assert a_reads == TASK_NOT_FOUND
    else:
        assert b'"TASK_STATE_COMPLETED"' in a_reads and a_answer.id.encode() in a_reads



# A refusal says what is true at the moment it is given, with the bound in force then. The
# store-wide refusal names nothing any caller holds or runs; the caller's own names only its own.

@pytest.mark.parametrize("b_state", ["nothing", "two-running", "three-running", "two-answers"])
async def test_a_store_full_refusal_is_the_same_whatever_another_caller_holds(env, monkeypatch, b_state):
    from a2a.utils.errors import A2AError

    from proximo.core.doors.a2a import store
    from proximo.core.doors.a2a.app import build_app
    pins, (badge_a, badge_b) = _badges(env, ("agent-a", "agent-b"))
    monkeypatch.setenv("PROXIMO_CALLER_KEYS_DIR", str(pins))
    monkeypatch.setattr(store, "MAX_TASKS", 4, raising=False)
    monkeypatch.setattr(store, "MAX_TASKS_PER_CALLER", 4, raising=False)
    _door_clock(monkeypatch)
    core = _HoldsWhatItIsTold()
    app = build_app(None, token="t0k", dispatch=core, record=lambda *a, **k: None, words=None)
    b_running = {"nothing": 0, "two-running": 2, "three-running": 3, "two-answers": 0}[b_state]
    async with _as(app, badge_b) as hx:
        b = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        for _ in range(b_running):
            [r async for r in b.send_message(_hold())]
        if b_state == "two-answers":
            for _ in range(2):
                await _finished(b, _tiny(return_immediately=True))
    a_fills = 4 - b_running - (2 if b_state == "two-answers" else 0)
    refused = None
    async with _as(app, badge_a) as hx:
        a = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        for _ in range(a_fills):
            [r async for r in a.send_message(_hold())]
        for _ in range(200):
            if core.held == 4 - (2 if b_state == "two-answers" else 0):
                break
            await asyncio.sleep(0.01)
        try:
            [r async for r in a.send_message(_hold())]
        except A2AError as e:
            refused = e
    core.go.set()
    assert refused is not None
    assert refused.message == "this door holds its most tasks, 4; send again later"


@pytest.mark.parametrize("b_running", [0, 1, 2])
async def test_a_caller_full_refusal_names_only_the_askers_own_calls(env, monkeypatch, b_running):
    from a2a.utils.errors import A2AError

    from proximo.core.doors.a2a import store
    from proximo.core.doors.a2a.app import build_app
    pins, (badge_a, badge_b) = _badges(env, ("agent-a", "agent-b"))
    monkeypatch.setenv("PROXIMO_CALLER_KEYS_DIR", str(pins))
    monkeypatch.setattr(store, "MAX_TASKS", 10, raising=False)
    monkeypatch.setattr(store, "MAX_TASKS_PER_CALLER", 2, raising=False)
    _door_clock(monkeypatch)
    core = _HoldsWhatItIsTold()
    app = build_app(None, token="t0k", dispatch=core, record=lambda *a, **k: None, words=None)
    async with _as(app, badge_b) as hx:
        b = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        for _ in range(b_running):
            [r async for r in b.send_message(_hold())]
    refused = None
    async with _as(app, badge_a) as hx:
        a = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        for _ in range(2):
            [r async for r in a.send_message(_hold())]
        try:
            [r async for r in a.send_message(_hold())]
        except A2AError as e:
            refused = e
    core.go.set()
    assert refused is not None
    assert refused.message == ("this caller is running 2 calls on this door, and its most is 2; "
                               "send again when one has ended")


async def test_a_caller_full_refusal_says_the_bound_in_force(env, monkeypatch):
    from a2a.utils.errors import A2AError

    from proximo.core.doors.a2a import store
    from proximo.core.doors.a2a.app import build_app
    pins, (badge_a, _) = _badges(env, ("agent-a", "agent-b"))
    monkeypatch.setenv("PROXIMO_CALLER_KEYS_DIR", str(pins))
    monkeypatch.setattr(store, "MAX_TASKS", 4, raising=False)
    monkeypatch.setattr(store, "MAX_TASKS_PER_CALLER", 2, raising=False)
    _door_clock(monkeypatch)
    core = _HoldsWhatItIsTold()
    app = build_app(None, token="t0k", dispatch=core, record=lambda *a, **k: None, words=None)
    refused = None
    async with _as(app, badge_a) as hx:
        a = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        for _ in range(2):
            [r async for r in a.send_message(_hold())]
        try:
            [r async for r in a.send_message(_hold())]
        except A2AError as e:
            refused = e
    core.go.set()
    assert refused is not None
    assert refused.message == ("this caller is running 2 calls on this door, and its most is 2; "
                               "send again when one has ended")

# Room is never made from a caller who holds no more places than the asker.

async def test_no_answer_is_let_go_from_a_caller_holding_as_many_places_as_the_asker(env, monkeypatch):
    from a2a.utils.errors import A2AError

    from proximo.core.doors.a2a import store
    from proximo.core.doors.a2a.app import build_app
    pins, (badge_a, badge_b) = _badges(env, ("agent-a", "agent-b"))
    monkeypatch.setenv("PROXIMO_CALLER_KEYS_DIR", str(pins))
    monkeypatch.setattr(store, "MAX_TASKS", 2, raising=False)
    monkeypatch.setattr(store, "MAX_TASKS_PER_CALLER", 2, raising=False)
    _door_clock(monkeypatch)
    core = _HoldsWhatItIsTold()
    app = build_app(None, token="t0k", dispatch=core, record=lambda *a, **k: None, words=None)
    async with _as(app, badge_a) as hx:
        a_answer = await _finished(_client(hx, await A2ACardResolver(hx, BASE).get_agent_card()),
                                   _tiny(return_immediately=True))
    refused = None
    async with _as(app, badge_b) as hx:
        b = _client(hx, await A2ACardResolver(hx, BASE).get_agent_card())
        [r async for r in b.send_message(_hold())]                 # one running call: one place each
        try:
            [r async for r in b.send_message(_hold())]
        except A2AError as e:
            refused = e
    async with _as(app, badge_a) as hx:
        a_reads = await _raw_get(hx, a_answer.id)
    core.go.set()
    assert core.held == 1
    assert b'"TASK_STATE_COMPLETED"' in a_reads and a_answer.id.encode() in a_reads
    assert refused is not None
    assert refused.message == "this door holds its most tasks, 2; send again later"


# Plants the last review saw stay green, each with a test on the real store or the real door.

async def test_running_calls_and_answers_in_their_grace_never_exceed_the_bound(env, monkeypatch):
    from proximo.core.doors.a2a import store
    monkeypatch.setattr(store, "MAX_TASKS", 3, raising=False)
    _door_clock(monkeypatch)
    app = face.build_app(token="t0k")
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
    from proximo.core.doors.a2a.app import build_app
    from proximo.core.doors.dispatch import Core
    from proximo.core.engine.runbooks import Runbook
    from proximo.core.engine.words import Words
    rows = []
    words = Words(None, (Runbook("restart", "Restart", "pve", "the operator's text"),), ())
    app = build_app(None, token="t0k", dispatch=Core(), words=words,
                    record=lambda action, **k: rows.append((action, k["target"])))
    task, _ = await _send_whole(app, {"tool": "runbook.restart", "params": {"x": 1}})
    assert task.status.state == TaskState.TASK_STATE_FAILED
    assert rows == [("a2a_rejected", "runbook.restart")]


async def test_a_call_that_returned_before_its_first_save_keeps_its_answer_for_the_grace(monkeypatch):
    """The store's own rule for a call whose return it heard before the SDK saved its task: the
    grace starts at the return, whatever state the task is saved in after."""
    from a2a.helpers.proto_helpers import new_task
    from a2a.server.context import ServerCallContext

    from proximo.core.doors.a2a.store import DoorTaskStore
    clock = _door_clock(monkeypatch)
    store, context = DoorTaskStore(), ServerCallContext()
    store.ended("t1")
    await store.save(new_task("t1", "c1", TaskState.TASK_STATE_WORKING), context)
    clock.now += _grace() - 1
    kept = await store.get("t1", context)
    clock.now += 2
    gone = await store.get("t1", context)
    assert kept is not None and gone is None
