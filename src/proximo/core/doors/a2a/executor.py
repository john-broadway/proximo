"""ProximoAgentExecutor: the A2A transport over the governed core.

Every inbound A2A call routes through the caller's ``dispatch`` (0.44: ``governed.Dispatch``; the
core door: its own), the same spine path (PLAN, PROVE, UNDO, the gates, the token scope) an MCP
client takes. The A2A face exposes the FULL tool
surface, not a curated slice: a transport carries the surface, it does not curate it, so it never
decides the surface or re-invents safety. No second mutate path.

Message convention
------------------
The inbound ``Message`` must contain a JSON object shaped::

    {"tool": "<tool-name>", "params": {<arg-dict>}}

as a text part with media type ``application/json``, in any case (parsed as JSON: an integer is the caller's
integer, at any size) or as a ``DataPart`` (a protobuf ``Struct``, where every number is a double: a number with no
fraction below 2**53 is sent on as an integer, ``8192.0`` as ``8192``, so the call and its consent id are the same
as on every other door; at or past 2**53 one double stands for more than one integer, so it is sent on as the
double it is, and only JSON text carries such an integer). When a message carries a call both ways, the text
part's call is the one run and recorded. ``"skill"`` is
accepted as an alias for ``"tool"`` (backward-compatible with the earlier slice wire format). ``params`` may be
absent/null (an empty object). Any other shape produces a clean failed-task response.

The answer is the ``result`` artifact. Its last part, on every answer the door writes, is the answer as text with
media type ``application/json``, the bytes REST writes for the same call (``rawdoor.dumps``): a client that parses
it gets the values REST gives. The ``Struct`` data part before it, as before, is sent only when it reaches a client
as the same values, judged by writing and reading it back as the wire carries it; when it would not (an integer
past 2**53, a lone surrogate, nesting deeper than the protobuf library reads) it is left out. An answer no door
can write (``unwritable``) is a failed task with that sentence, which says first when a confirmed call ran.

One kind of name is answered here and never dispatched: an operator runbook's skill
(``runbook.<name>``, listed only in the authenticated extended card). It is the operator's own
words, fixed text: the answer is one text artifact named ``runbook``, it takes no arguments
(anything but absent or ``{}`` is refused and recorded), and it runs nothing.
"""

from __future__ import annotations

import json
import warnings
from typing import Any

from a2a.helpers.proto_helpers import get_data_parts, new_data_part, new_task, new_text_part
from a2a.server.agent_execution import AgentExecutor, RequestContext
from a2a.server.events import EventQueue
from a2a.server.tasks import TaskUpdater
from a2a.types.a2a_pb2 import Artifact, Part, StreamResponse, Task, TaskState
from a2a.utils.errors import UnsupportedOperationError
from google.protobuf import json_format

from proximo.core.engine import rawdoor, unwritable

from ...doors.dispatch import DispatchError

RUNBOOK_TAKES_NONE = "an operator runbook takes no arguments"
JSON = "application/json"
NOT_JSON = "the application/json text part is not a JSON object Proximo can read"
#: One message carries one call: two JSON text parts are two calls, and which one runs would be a guess.
TWO_TEXTS = ("a message carries one call, in one application/json text part; this one has more than one, so "
             "nothing was run: send each call in its own message")


class ProximoAgentExecutor(AgentExecutor):
    """Stateless A2A executor — parses, routes through the governed core, replies.

    ``dispatch`` is what a call runs on: the core's A2A door passes a ``dispatch.Core`` (the six
    core tools). ``record`` is how a rejection row is written: the core door's own
    (``network.recorder``), or an embedder's. Both are required: this module
    reaches nothing of the 0.44 server itself.
    """

    def __init__(self, *, dispatch, record, runbooks=None) -> None:
        super().__init__()
        self._dispatch = dispatch
        self._record = record
        # skill id -> the served text of an operator runbook (`card.RUNBOOK_PREFIX` + its name).
        # Words, not tools: a hit is answered here and never reaches the dispatch.
        self._runbooks: dict[str, str] = dict(runbooks or {})

    async def _fail(self, updater: TaskUpdater, message: str, shape: dict[str, Any] | None = None) -> None:
        """Wrap `message` in a TaskUpdater failed-message: the shared 'fail the task' tail. For a call that ran and
        whose answer cannot be written, a data part follows the sentence: `code` and the facts (`unwritable.shape`)."""
        parts = [new_text_part(rawdoor.plain(message))]
        if shape:
            # the data part when it reaches a client as the same values; else (a vendor's text holding a lone
            # surrogate, which a Struct cannot carry) the facts as JSON text, as an answer's exact part is written
            facts = {"code": unwritable.code_of(shape), **shape}
            parts.append(_struct_copy(facts) or new_text_part(rawdoor.dumps(facts, separators=(",", ":")),
                                                              media_type=JSON))
        await updater.failed(updater.new_agent_message(parts))

    def _audit_rejection(self, tool_name: object, reason: str) -> None:
        """Best-effort PROVE trace for a REJECTED A2A call (unknown tool / bad params / no tool).

        The failed-task returned to the caller is the primary guarantee; this records the rejection
        to the same tamper-evident ledger the tools use, so hostile enumeration isn't invisible.
        Written through ``record``. Only the reason + tool name are recorded, never raw params or
        secrets. One of the door's own names (a tool or a runbook) is recorded as it is. Any other
        string is recorded by its length and fingerprint, and a name that is not a string by its
        type alone: either is the caller's own text, and the ledger is append-only.
        """
        if tool_name is None or tool_name == "":
            target = "<none>"
        elif isinstance(tool_name, str) and tool_name in self._known_names():
            target = tool_name
        elif isinstance(tool_name, str):
            target = f"<unknown tool: {len(tool_name)} chars sha256:{rawdoor.fingerprint(tool_name)}>"
        else:
            target = f"<{type(tool_name).__name__}>"
        try:
            self._record("a2a_rejected", target=target, outcome="rejected", detail={"reason": reason})
        except Exception as exc:  # noqa: BLE001 — supplementary audit; never break the rejection path
            warnings.warn(f"A2A rejection audit failed to record: {type(exc).__name__}", stacklevel=2)

    def _known_names(self) -> set[str]:
        """The door's own names: its tools (a dispatch without a list has none) and its runbooks."""
        tools: set[str] = set()
        if hasattr(self._dispatch, "list_sync"):
            tools = {t.name for t in self._dispatch.list_sync()}
        return tools | set(self._runbooks)

    async def _call(self, tool_name: str, params: dict) -> dict:
        return await self._dispatch.call(tool_name, params)

    async def execute(self, context: RequestContext, event_queue: EventQueue) -> None:
        """Parse the inbound message, route to the governed core, publish result or failure."""
        updater = TaskUpdater(event_queue, context.task_id or "", context.context_id or "")
        if context.current_task is None:
            # THE TASK FIRST. The SDK refuses a status event on a task it has not seen
            # (`InvalidAgentResponseError: Agent should enqueue Task before ...`), and every failure
            # below is a status event (so is `updater.submit()`). An artifact creates the task on
            # its own, which is why the success path worked while every refusal, unknown tool and
            # malformed message crashed the request instead of failing the task. Found driving the
            # core's door with the real client, 2026-10-04; the old tests used a queue that ran no
            # ordering check. The task is built with no history: the caller's message, every
            # argument in the clear, is not copied into the task the store keeps and hands back.
            await event_queue.enqueue_event(new_task(
                context.task_id or "", context.context_id or "", TaskState.TASK_STATE_SUBMITTED))

        tool_name: str | None = None
        params: dict | None = None
        raw: object = None
        message = context.message
        payloads: list[Any] = []
        if message is not None:
            if sum(1 for part in message.parts if _json_text(part)) > 1:
                self._audit_rejection(None, TWO_TEXTS)
                await self._fail(updater, TWO_TEXTS)
                return
            try:
                payloads = _payloads(message.parts)
            except ValueError:
                self._audit_rejection(None, NOT_JSON)
                await self._fail(updater, NOT_JSON)
                return
            for payload in payloads:
                if isinstance(payload, dict) and ("tool" in payload or "skill" in payload):
                    tool_name = payload.get("tool", payload.get("skill"))
                    raw = payload.get("params")
                    params = raw if isinstance(raw, dict) else {}
                    break

        if tool_name is None:
            self._audit_rejection(None, "no tool in inbound message")
            await self._fail(
                updater,
                'Expected a DataPart with shape {"tool": "<name>", "params": {...}}.'
                " No such part found in the inbound message.",
            )
            return

        if isinstance(tool_name, str) and tool_name in self._runbooks:
            # The operator's own procedure, as fixed text. It takes no arguments, runs nothing,
            # passes no gate (there is nothing to govern) and writes no row, like the shell's
            # `runbook show` and the REST door's route.
            if raw not in (None, {}):
                self._audit_rejection(tool_name, RUNBOOK_TAKES_NONE)
                await self._fail(updater, RUNBOOK_TAKES_NONE)
                return
            await updater.add_artifact(parts=[new_text_part(self._runbooks[tool_name])], name="runbook")
            await updater.complete()
            return

        try:
            result = await self._call(tool_name, params or {})
        except DispatchError as exc:
            if exc.status in (400, 404):
                # A 404 is an unknown tool, and its sentence quotes the name: not recorded.
                self._audit_rejection(tool_name, "unknown tool" if exc.status == 404 else exc.message)
            await self._fail(updater, exc.message, exc.shape)
            return
        except Exception as exc:  # noqa: BLE001 -- last-resort sanitize; never leak a traceback
            await self._fail(updater, f"tool {repr(rawdoor.plain(str(tool_name)))} failed: {type(exc).__name__}")
            return

        try:
            await updater.add_artifact(parts=_answer_parts(result), name="result")
        except Exception as exc:   # whatever the library cannot write: never a bare protocol error, and a call
            said = unwritable.failed(result, exc)                      # that ran says it ran
            await self._fail(updater, str(said), said.shape)
            return
        await updater.complete()

    async def cancel(self, context: RequestContext, event_queue: EventQueue) -> None:
        raise UnsupportedOperationError()


def _json_text(part: Any) -> bool:
    """An `application/json` text part (the media type in any case, its parameters aside)."""
    return part.HasField("text") and part.media_type.split(";")[0].strip().lower() == JSON


def _payloads(parts: Any) -> list[Any]:
    """The objects a message carries, in the order a call is looked for: every application/json text part (the
    media type in any case) parsed as JSON, exact, then every data part, its whole-number doubles below 2**53 as
    integers. So when a message carries a call both ways, the text part's call is the one run and the one the
    ledger records. A text part that does not parse raises ValueError."""
    out: list[Any] = []
    for part in parts:
        if _json_text(part):
            try:
                out.append(json.loads(part.text))
            except RecursionError:
                raise ValueError("too deep") from None
    for part in parts:
        if part.HasField("data"):
            try:
                out.append(_integers(_value(part.data)))
            except RecursionError:
                raise ValueError("too deep") from None
    return out


def _value(value: Any) -> Any:
    """A protobuf `Value` as the Python value it holds. Unlike the SDK's reader it does not refuse NaN or an
    infinity, so such a number reaches the engine and is refused there with the sentence every door gives."""
    kind = value.WhichOneof("kind")
    if kind == "struct_value":
        return {k: _value(v) for k, v in value.struct_value.fields.items()}
    if kind == "list_value":
        return [_value(v) for v in value.list_value.values]
    if kind in ("number_value", "string_value", "bool_value"):
        return getattr(value, kind)
    return None


#: A Struct holds only doubles; one below this, with no fraction, is an integer exactly. At or past it a double
#: stands for more than one integer (2**53 + 1 arrives as 2**53), so it is sent on as the double it is.
EXACT_INTEGERS = 2**53


def _integers(value: Any) -> Any:
    """A Struct's value with every number that has no fraction, below 2**53, as an integer: a Struct holds only
    doubles. One at or past it stays the double it is; turning it into an integer would claim digits the
    Struct never carried."""
    if isinstance(value, float) and value.is_integer() and abs(value) < EXACT_INTEGERS:
        return int(value)
    if isinstance(value, dict):
        return {k: _integers(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_integers(v) for v in value]
    return value


def _answer_parts(result: Any) -> list[Part]:
    """The Struct copy, first, only when it reads back as the same values (a part that carries a changed value is
    never sent), then the answer as REST writes it (application/json text), always."""
    text = rawdoor.dumps(result, allow_nan=False, indent=None, separators=(",", ":"))
    parts = [new_text_part(text, media_type=JSON)]
    copy = _struct_copy(result)
    return parts if copy is None else [copy, *parts]


def _same(a: Any, b: Any) -> bool:
    """`a == b` as Python compares two JSON values (87.0 equals 87), walked iteratively: no depth limit."""
    pairs = [(a, b)]
    while pairs:
        x, y = pairs.pop()
        if isinstance(x, dict) and isinstance(y, dict):
            if x.keys() != y.keys():
                return False
            pairs.extend((x[k], y[k]) for k in x)
        elif isinstance(x, list) and isinstance(y, list):
            if len(x) != len(y):
                return False
            pairs.extend(zip(x, y, strict=True))
        elif isinstance(x, (dict, list)) or isinstance(y, (dict, list)) or x != y:
            return False
    return True


def _struct_copy(result: Any) -> Part | None:
    """The Struct data part for `result`, or None when it would not reach a client as the same values.

    Judged on the wire, not in memory: the part is put in the deepest message that carries it to a client (a
    `StreamResponse` holding the task and its artifact), written and read back both ways the SDK writes it (protobuf
    bytes and JSON), and only a part that reads back as `result` is kept. A Struct nested past what the protobuf
    library will read fails here and is left out, whatever the depth;
    the text part carries the answer then."""
    try:
        copy = new_data_part(result)
        sent = StreamResponse(task=Task(id="wire", context_id="wire",
                                        artifacts=[Artifact(artifact_id="wire", parts=[copy])]))
        for read in (StreamResponse.FromString(sent.SerializeToString()),
                     json_format.Parse(json_format.MessageToJson(sent), StreamResponse())):
            # 87.0 == 87; a rounded 2**60 + 1 is not
            if not _same(get_data_parts(list(read.task.artifacts[0].parts)), [result]):
                return None
    except Exception:  # what a Struct cannot hold or the wire cannot carry (a lone surrogate, too deep)
        return None
    return copy
