"""Proximo as an A2A agent: its card, its task store, the run of one message, and the application.

This file needs the [a2a] extra. `doors/a2a.py` starts the door.

A message carries one call, as the JSON object `{"tool": "<name>", "params": {...}}`. The object is an
`application/json` text part or a data part. A data part holds each number as a double, so only a text part
carries an integer of 2**53 or more. When a message has both, the door runs the call of the text part.

The answer is the artifact `result`. Its last part is the exact answer: `application/json` text, with the same
bytes that the REST door sends. A data part comes before it when a data part can hold the same values.
A refused call fails its task with the sentence of the refusal.
"""
from __future__ import annotations

import json
import time
import uuid
from typing import Any
from urllib.parse import urlparse

from a2a.helpers.proto_helpers import get_data_parts, new_data_part, new_task, new_text_part
from a2a.server.agent_execution import AgentExecutor, RequestContext, SimpleRequestContextBuilder
from a2a.server.context import ServerCallContext
from a2a.server.events import EventQueue
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes.agent_card_routes import create_agent_card_routes
from a2a.server.routes.jsonrpc_routes import create_jsonrpc_routes
from a2a.server.tasks import TaskUpdater
from a2a.server.tasks.task_store import TaskStore
from a2a.types import AgentCapabilities, AgentCard, AgentInterface, AgentSkill, SecurityRequirement
from a2a.types.a2a_pb2 import (
    Artifact,
    ListTasksRequest,
    ListTasksResponse,
    Part,
    StreamResponse,
    Task,
    TaskState,
)
from a2a.utils.constants import PROTOCOL_VERSION_CURRENT, TransportProtocol
from a2a.utils.errors import TaskNotCancelableError, UnsupportedOperationError
from google.protobuf import json_format
from starlette.applications import Starlette

from proximo import __version__, echo
from proximo.core import tools, unwritable
from proximo.doors import dispatch
from proximo.doors.perimeter import escaped_routes, everything_but, guard_middleware
from proximo.doors.start import Recorder, record_rejection
from proximo.operator import sites
from proximo.operator.instructions import LABEL

DOOR = "a2a"            # the name of this door in a row of the ledger, as in `doors/a2a.py`
JSON = "application/json"
RUNBOOK_DESCRIPTION = "Operator runbook (not Proximo's)."
# No name of a tool or of a runbook has a dot, so a tool skill and a runbook skill never have the same id.
RUNBOOK_PREFIX = "runbook."
RUNBOOK_TAKES_NONE = "an operator runbook takes no arguments"
NO_CALL = ('Expected a DataPart with shape {"tool": "<name>", "params": {...}}.'
           " No such part found in the inbound message.")
NOT_JSON = "the application/json text part is not a JSON object Proximo can read"
TWO_TEXTS = ("a message carries one call, in one application/json text part; this one has more than one, so "
             "nothing was run: send each call in its own message")
ONE_MESSAGE_PER_TASK = "this door takes one message per task; send a new message without a task id"
CANCEL_REFUSED = "this door does not cancel a call; it runs to its end"
LIST_REFUSED = "this door does not list tasks; read a task by its id with GetTask"
# A double below this, with no fraction, is one integer exactly.
EXACT_INTEGERS = 2**53
# How long the store keeps the answer of a `returnImmediately` call, for its caller to read.
TASK_GRACE_SECONDS = 60.0
# The most tasks that the store holds: calls that run, and answers that wait for their caller.
MAX_TASKS = 1000

_now = time.monotonic


# --- the card -------------------------------------------------------------------------------------

def build_agent_card(rpc_url: str) -> AgentCard:
    """Build the open card: one skill for each tool, and the bearer that the door asks for.

    A client reads it before it has a token."""
    card = AgentCard(
        name="Proximo",
        description=(
            "The governed client for Proxmox (PVE, PBS, PMG, PDM): plans, keeps the receipts, puts things back. "
            "Read the last part of a result for the exact answer: application/json text, as REST writes it. "
            "The data part before it is present only when it holds the same values."
        ),
        version=__version__,
        # Always name the extended card, so that the open card does not tell if the operator has words.
        capabilities=AgentCapabilities(streaming=False, push_notifications=False, extended_agent_card=True),
        supported_interfaces=[AgentInterface(url=rpc_url, protocol_binding=TransportProtocol.JSONRPC,
                                             protocol_version=PROTOCOL_VERSION_CURRENT)],
        default_input_modes=[JSON, "text/plain"],
        default_output_modes=[JSON, "text/plain"],
        skills=[AgentSkill(id=t.name, name=t.name, description=t.description or "",
                           tags=["ledger" if t.name.startswith("proximo_ledger_") else "proximo"])
                for t in tools.TOOLS],
    )
    card.security_schemes["bearerAuth"].http_auth_security_scheme.scheme = "bearer"
    bearer = SecurityRequirement()
    _ = bearer.schemes["bearerAuth"]   # to read the key is to add it
    card.security_requirements.append(bearer)
    return card


def extended_card(card: AgentCard, *, instructions: str | None = None, runbooks: tuple = ()) -> AgentCard:
    """Build the card for a caller with the bearer.

    It is the open card, plus the instructions of the operator below their label, plus one skill for each runbook.
    A call to such a skill gives the text of the runbook."""
    extended = AgentCard()
    extended.CopyFrom(card)
    if instructions is not None:
        extended.description = f"{card.description}\n\n{LABEL}\n{instructions}"
    for book in runbooks:
        extended.skills.append(AgentSkill(id=RUNBOOK_PREFIX + book.name, name=book.title,
                                          description=RUNBOOK_DESCRIPTION, tags=["runbook", book.product]))
    return extended


# --- the task store -------------------------------------------------------------------------------

class DoorTaskStore(TaskStore):
    """The tasks of the door, in memory. No task keeps its history, so no argument of a caller stays here.

    A task stays while its call runs, and then for `TASK_GRACE_SECONDS`. The store holds at most `MAX_TASKS`. A
    new call removes the oldest answers. The store refuses a call only when running calls fill it."""

    def __init__(self) -> None:
        self._tasks: dict[str, tuple[float, Task]] = {}   # the time of the last change; the oldest is first
        self._waiting: set[str] = set()                   # a request waits for its answer
        self._running: set[str] = set()                   # its call runs, also when no request waits

    def admit(self) -> str:
        """Return the id of a new task, or refuse. It has no `await`, so a burst of calls cannot pass the limit."""
        self._purge()
        busy = self._waiting | self._running
        if len(busy) >= MAX_TASKS:
            raise UnsupportedOperationError(f"this door holds its most tasks, {MAX_TASKS}; send again later")
        ended = [task_id for task_id in self._tasks if task_id not in busy]
        for task_id in ended[:max(0, len(busy) + len(ended) + 1 - MAX_TASKS)]:
            del self._tasks[task_id]
        task_id = str(uuid.uuid4())
        self._waiting.add(task_id)
        return task_id

    def mark_answered(self, task_id: str) -> None:
        """The request of this task has its answer, or it failed."""
        self._waiting.discard(task_id)

    def mark_began(self, task_id: str) -> None:
        self._running.add(task_id)

    def mark_ended(self, task_id: str) -> None:
        """The call returned. The grace time of the task starts now, in each state of the task."""
        self._running.discard(task_id)
        if task_id in self._tasks:
            self._keep(self._tasks[task_id][1])

    def _keep(self, task: Task) -> None:
        self._tasks.pop(task.id, None)
        self._tasks[task.id] = (_now(), task)

    def _purge(self) -> None:
        limit = _now() - TASK_GRACE_SECONDS
        busy = self._waiting | self._running
        for task_id in [i for i, (at, _) in self._tasks.items() if at <= limit and i not in busy]:
            del self._tasks[task_id]

    async def save(self, task: Task, context: ServerCallContext) -> None:
        self._purge()
        kept = Task()
        kept.CopyFrom(task)
        kept.ClearField("history")
        self._keep(kept)

    async def get(self, task_id: str, context: ServerCallContext) -> Task | None:
        self._purge()
        if task_id not in self._tasks:
            return None
        task = Task()
        task.CopyFrom(self._tasks[task_id][1])
        return task

    async def list(self, params: ListTasksRequest, context: ServerCallContext) -> ListTasksResponse:
        # All holders of the token are one caller to the door, so a list would give one holder the task ids of another.
        raise UnsupportedOperationError(LIST_REFUSED)

    async def delete(self, task_id: str, context: ServerCallContext) -> None:
        self._tasks.pop(task_id, None)


# --- a message and its answer ---------------------------------------------------------------------

def _is_json_text(part: Part) -> bool:
    return part.HasField("text") and part.media_type.split(";")[0].strip().lower() == JSON


def _value(value: Any) -> Any:
    """The Python value of a protobuf `Value`.

    A number that is exactly one integer becomes that integer, so the call and its consent id are the same as on
    each other door. NaN and infinity pass, and the core refuses them."""
    kind = value.WhichOneof("kind")
    if kind == "struct_value":
        return {k: _value(v) for k, v in value.struct_value.fields.items()}
    if kind == "list_value":
        return [_value(v) for v in value.list_value.values]
    if kind == "number_value":
        number = value.number_value
        return int(number) if number.is_integer() and abs(number) < EXACT_INTEGERS else number
    return getattr(value, kind) if kind in ("string_value", "bool_value") else None


def _call_in(parts: list[Part]) -> tuple[Any, Any]:
    """The name and the arguments of the call that a message carries, or ValueError with the sentence."""
    texts = [part.text for part in parts if _is_json_text(part)]
    if len(texts) > 1:
        raise ValueError(TWO_TEXTS)
    try:
        said = [json.loads(text) for text in texts] + [_value(p.data) for p in parts if p.HasField("data")]
    except (ValueError, RecursionError):
        raise ValueError(NOT_JSON) from None
    for call in said:
        if isinstance(call, dict) and ("tool" in call or "skill" in call):
            name = call.get("tool", call.get("skill"))
            if name is None:
                break
            return name, call.get("params")
    raise ValueError(NO_CALL)


def _json_part(value: Any) -> Part:
    return new_text_part(echo.dumps(value, allow_nan=False, indent=None, separators=(",", ":")), media_type=JSON)


def _data_part(value: Any) -> Part | None:
    """`value` as a data part, or None when a client reads other values from it.

    To check this, write and read the part as the wire carries it, inside the deepest message that can hold it."""
    try:
        part = new_data_part(value)
        sent = StreamResponse(task=Task(id="wire", context_id="wire",
                                        artifacts=[Artifact(artifact_id="wire", parts=[part])]))
        for read in (StreamResponse.FromString(sent.SerializeToString()),
                     json_format.Parse(json_format.MessageToJson(sent), StreamResponse())):
            if get_data_parts(list(read.task.artifacts[0].parts)) != [value]:
                return None
    except Exception:   # a value that a data part cannot hold: a lone surrogate, or one that is too deep
        return None
    return part


class ProximoAgentExecutor(AgentExecutor):
    """Runs the call of one message with `dispatch.call`, and writes the answer to its task."""

    def __init__(self, *, estate: sites.Estate, record: Recorder, store: DoorTaskStore,
                 runbooks: dict[str, str] | None = None) -> None:
        self._estate = estate
        self._record = record
        self._store = store
        self._runbooks = runbooks or {}   # the id of the skill, and the text of the runbook

    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        task_id = context.task_id or ""
        self._store.mark_began(task_id)
        try:
            await self._run(context, event_queue)
        finally:
            self._store.mark_ended(task_id)

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        raise UnsupportedOperationError(CANCEL_REFUSED)

    async def _run(self, context: RequestContext, event_queue: EventQueue) -> None:
        # Send the task first: the A2A library refuses the status of a task that it did not see. The task has no
        # history, so it holds no copy of the message of the caller.
        await event_queue.enqueue_event(new_task(context.task_id or "", context.context_id or "",
                                                 TaskState.TASK_STATE_SUBMITTED))
        updater = TaskUpdater(event_queue, context.task_id or "", context.context_id or "")
        try:
            name, params = _call_in(list(context.message.parts) if context.message else [])
        except ValueError as e:
            await self._reject(updater, None, str(e))
            return
        if isinstance(name, str) and name in self._runbooks:
            # A runbook is text. It runs nothing, so it passes no gate and writes no row.
            if params not in (None, {}):
                await self._reject(updater, name, RUNBOOK_TAKES_NONE)
                return
            await updater.add_artifact(parts=[new_text_part(self._runbooks[name])], name="runbook")
            await updater.complete()
            return
        try:
            answer = await dispatch.call(name, {} if params is None else params, estate=self._estate)
        except dispatch.DispatchError as e:
            if e.status == 404:   # its sentence quotes the name, so the row does not hold the sentence
                self._record_rejection(name, "unknown tool")
            elif e.status == 400:
                self._record_rejection(name, e.message)
            await self._fail(updater, e.message, e.shape)
            return
        except Exception as e:  # noqa: BLE001 -- a caller gets the type of a fault, not its text
            await self._fail(updater, f"tool {repr(echo.plain(str(name)))} failed: {type(e).__name__}")
            return
        try:
            exact, data = _json_part(answer), _data_part(answer)
            await updater.add_artifact(parts=[data, exact] if data else [exact], name="result")
        except Exception as e:   # the call ran: for each fault, the caller must learn that
            said = unwritable.failed(answer, e)
            await self._fail(updater, str(said), said.shape)
            return
        await updater.complete()

    async def _reject(self, updater: TaskUpdater, name: Any, reason: str) -> None:
        self._record_rejection(name, reason)
        await self._fail(updater, reason)

    def _record_rejection(self, name: Any, reason: str) -> None:
        """Write the row of a rejected call.

        A name that the door does not know is text of the caller, and the ledger keeps each row. For such a name,
        the row holds only the length and the fingerprint, or only the type."""
        if name is None or name == "":
            shown = "<none>"
        elif not isinstance(name, str):
            shown = f"<{type(name).__name__}>"
        elif name in self._runbooks or any(name == tool.name for tool in tools.TOOLS):
            shown = name
        else:
            shown = f"<unknown tool: {len(name)} chars sha256:{echo.fingerprint(name)}>"
        record_rejection(self._record, DOOR, shown, reason)

    async def _fail(self, updater: TaskUpdater, sentence: str, shape: dict[str, Any] | None = None) -> None:
        """Fail the task with a sentence. `shape` holds the facts of a call (`unwritable.shape`); they follow it."""
        parts = [new_text_part(echo.plain(sentence))]
        if shape:
            facts = {"code": unwritable.code_of(shape), **shape}
            parts.append(_data_part(facts) or new_text_part(echo.dumps(facts, separators=(",", ":")),
                                                            media_type=JSON))
        await updater.failed(updater.new_agent_message(parts))


# --- the application ------------------------------------------------------------------------------

_TASK_ID = "proximo_task_id"


class _TaskIdFromStore(SimpleRequestContextBuilder):
    """Gives a new task the id that the store gave its message."""

    async def build(self, context, params=None, task_id=None, context_id=None, task=None) -> RequestContext:
        return await super().build(context, params, task_id or context.state[_TASK_ID], context_id, task)


class OneMessagePerTask(DefaultRequestHandler):
    """The request handler of the A2A library, limited to one message for each task and with no cancel."""

    def __init__(self, *, task_store: DoorTaskStore, **rest) -> None:
        super().__init__(task_store=task_store, **rest)
        self._tasks = task_store

    async def on_message_send(self, params, context):
        if params.message.task_id:
            raise UnsupportedOperationError(ONE_MESSAGE_PER_TASK)
        task_id = context.state[_TASK_ID] = self._tasks.admit()
        params.message.context_id = ""            # do not keep the text of the caller
        params.configuration.history_length = 0   # the answer does not repeat the message
        try:
            answer = await super().on_message_send(params, context)
            if not params.configuration.return_immediately:
                await self._tasks.delete(task_id, context)   # the caller has the whole answer
            return answer
        finally:
            self._tasks.mark_answered(task_id)

    async def on_cancel_task(self, params, context):
        raise TaskNotCancelableError(CANCEL_REFUSED)


def perimeter(rpc_url: str, *, token: str, token_env: str, record: Recorder,
              allowed_hosts: list[str] | None = None, estate: sites.Estate | None = None,
              instructions: str | None = None, runbooks: tuple = ()) -> Starlette:
    """Build the ASGI application, for a caller that gives its own `record`. It reads no environment variable
    when the caller gives `estate`; with none, it reads the sites file that `PROXIMO_SITES` names.

    - `token` is the bearer that each path but the open card asks for. With no token, this function refuses, and
      the refusal names the variable `token_env`.
    - `allowed_hosts` is the list of Host names. With none, it is the host of `rpc_url` and localhost.
    - `estate` is what the sites file says. With none, this function reads the file one time.
    - `instructions` and `runbooks` are the words of the operator, only for a caller with the bearer."""
    rpc_path = urlparse(rpc_url).path or "/"
    card = build_agent_card(rpc_url)
    store = DoorTaskStore()
    handler = OneMessagePerTask(
        agent_executor=ProximoAgentExecutor(
            estate=sites.at_start() if estate is None else estate, record=record, store=store,
            runbooks={RUNBOOK_PREFIX + book.name: book.text for book in runbooks}),
        task_store=store,
        agent_card=card,
        extended_agent_card=extended_card(card, instructions=instructions, runbooks=runbooks),
        request_context_builder=_TaskIdFromStore(),
    )
    card_routes = create_agent_card_routes(agent_card=card)
    middleware = guard_middleware(
        rpc_url, door="A2A", token=token, token_env=token_env,
        # the card is open, but not when the calls use the same path
        protect=everything_but(*(r.path for r in card_routes if r.path.rstrip("/") != rpc_path.rstrip("/"))),
        unauthorized_body={"jsonrpc": "2.0", "id": None, "error": {"code": -32001, "message": "unauthorized"}},
        allowed_hosts=allowed_hosts,
    )
    routes = create_jsonrpc_routes(request_handler=handler, rpc_url=rpc_path) + card_routes
    return Starlette(routes=escaped_routes(routes), middleware=middleware)
