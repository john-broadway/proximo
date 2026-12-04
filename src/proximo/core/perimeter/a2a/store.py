"""The A2A door's task store: the SDK's in-memory store, saved through one seam.

Every task this door keeps passes ``save`` here. A copy is saved with its history cleared, so no
message (the caller's, with every argument in the clear) is kept in any task, whichever SDK path
built the task. The wrapping follows the SDK's own ``CopyingTaskStoreAdapter``.

Each call this door takes is one message and one task. A task is kept while its call runs. A
blocking send's response carries the whole answer, so its task is deleted once that response is
sent (``release``). A ``returnImmediately`` send's task is kept for ``TASK_GRACE_SECONDS`` after
its call ends, so its caller can poll GetTask for the answer, then deleted. A task has ended when
it is saved in a state other than submitted or working, or when its call has returned
(``ended``), whatever state it was last saved in. A task whose call is still running is never
deleted.

A task is kept under the caller that sent it, and ``get``, ``list`` and ``delete`` see only the
asking caller's own tasks: another caller's task is answered as a task that is not there. The
caller is the one the door names (the perimeter's verified caller, or "" for a bare bearer, where
every holder is that one caller).

Each message takes a place (``reserve``) before anything runs. The store holds at most
``MAX_TASKS`` tasks. A finished answer in its grace never keeps a new call out: at the bound, one
is let go to make room (its caller loses only the chance to poll an answer that has ended), the
oldest of the caller holding the most places, the caller asking first on a tie, and never one
of another caller that holds no more places than the caller asking. With badges
configured (each holder its own verified caller), when the door is full a finished answer still in
its 60 seconds is let go to make room, taken first from the caller holding the most places. With
a bare bearer every holder is one caller, so one holder's flood lets go of another holder's unread
answer, and one holder's running calls can take every place. A new call is refused only when
every place is held by a call still running, or when no answer can be let go without taking it
from a caller holding no more places than the caller asking; a verified caller is refused at ``MAX_TASKS_PER_CALLER`` of
its own calls still running (its answers in their grace count only against ``MAX_TASKS``, where
room is made).
"""

from __future__ import annotations

import contextvars
import itertools
import time
from collections.abc import Callable
from dataclasses import dataclass

from a2a.server.context import ServerCallContext
from a2a.server.tasks import InMemoryTaskStore
from a2a.server.tasks.task_store import TaskStore
from a2a.types.a2a_pb2 import ListTasksRequest, ListTasksResponse, Task, TaskState

#: Seconds a returnImmediately send's finished task stays readable: long enough for its caller to
#: poll GetTask for the answer, short enough that answers do not pile up.
TASK_GRACE_SECONDS = 60.0
#: The most tasks the store holds: running calls, plus returnImmediately answers in their grace
#: while there is room for them.
MAX_TASKS = 1000
#: The most calls one verified caller has running, so one caller cannot take every place. A bare
#: bearer is one caller, held by MAX_TASKS alone: there one holder can take every place.
MAX_TASKS_PER_CALLER = MAX_TASKS // 2

_RUNNING = frozenset({TaskState.TASK_STATE_SUBMITTED, TaskState.TASK_STATE_WORKING})
_monotonic = time.monotonic


def _now() -> float:
    return _monotonic()


@dataclass(eq=False)
class Place:
    """One admitted message: who sent it, whether it waits for its answer, and its task once saved."""

    caller: str
    blocking: bool
    task_id: str | None = None


# The place of the message being served. The SDK saves a new task from tasks it starts while
# serving that message, which carry this context, so the task's first save names its place.
_place: contextvars.ContextVar[Place | None] = contextvars.ContextVar("proximo_a2a_place", default=None)


def enter(place: Place) -> None:
    _place.set(place)


def leave() -> None:
    """Unbind the place. Set, not reset by token: a stream can be closed from another task's
    context, where a token reset raises."""
    _place.set(None)


def _store_full() -> str:
    """The refusal at the store's bound: the bound as it is now, and nothing of what any caller
    holds or runs. The store is shared; one caller's refusal says nothing of another's tasks."""
    return f"this door holds its most tasks, {MAX_TASKS}; send again later"


@dataclass
class _Held:
    context: ServerCallContext
    caller: str
    until: float | None = None        # when it is deleted; None while its call runs
    ended: int = -1                   # the order in which it ended, for letting the oldest go


def _bare_bearer() -> str:
    return ""


class DoorTaskStore(TaskStore):
    """An ``InMemoryTaskStore`` per caller, whose saves never keep a task's history, that deletes
    each task as the module says, and that admits no more than its bounds. ``caller`` names who
    is asking now; the door passes the one the perimeter verified."""

    def __init__(self, caller: Callable[[], str] = _bare_bearer) -> None:
        self._caller = caller
        self._stores: dict[str, InMemoryTaskStore] = {}
        self._held: dict[str, _Held] = {}
        # task id -> when its call returned, for a task the SDK has not saved yet (it saves the
        # call's last events after the call returns); dropped at that save, or after the grace
        self._returned: dict[str, float] = {}
        # the places taken whose task is not saved yet
        self._waiting: set[Place] = set()
        self._ends = itertools.count()

    def _count(self, caller: str | None = None, running_only: bool = False) -> int:
        now = _now()
        held = sum(1 for h in self._held.values()
                   if (h.until is None or (not running_only and h.until > now))
                   and (caller is None or h.caller == caller))
        waiting = sum(1 for p in self._waiting if p.task_id is None and (caller is None or p.caller == caller))
        return held + waiting

    def _end(self, held: _Held, until: float) -> None:
        held.until, held.ended = until, next(self._ends)

    def _make_room(self, caller: str) -> bool:
        """At the bound, let go of one finished answer in its grace: the oldest of the caller that
        holds the most places (the caller asking first on a tie). It is marked past its grace now,
        so it counts no more and the next purge deletes it. Never one of a caller holding fewer
        places than the most, nor of another caller holding no more places than the caller asking;
        False when there is none to let go."""
        now = _now()
        answers: dict[str, list[tuple[int, str]]] = {}
        for task_id, h in self._held.items():
            if h.until is not None and h.until > now:
                answers.setdefault(h.caller, []).append((h.ended, task_id))
        places = {who: self._count(who) for who in {*answers, caller}}
        most = max(places.values())
        for who in sorted((w for w, n in places.items() if n == most), key=lambda w: w != caller):
            if answers.get(who) and (who == caller or places[who] > places[caller]):
                self._held[min(answers[who])[1]].until = now
                return True
        return False

    def _caller_full(self, caller: str) -> str:
        """The refusal at a verified caller's own bound: its own count and the bound as they are
        now. Only a verified caller gets it, so the count is never another caller's."""
        return (f"this caller is running {self._count(caller, running_only=True)} calls on this door, "
                f"and its most is {MAX_TASKS_PER_CALLER}; send again when one has ended")

    def reserve(self, caller: str, blocking: bool) -> Place | str:
        """Take a place for one new message, or give the sentence that says there is none. No
        await: the check and the taking are one step, so a burst cannot all pass the check."""
        if self._count(running_only=True) >= MAX_TASKS:
            return _store_full()
        if caller and self._count(caller, running_only=True) >= MAX_TASKS_PER_CALLER:
            return self._caller_full(caller)
        if self._count() >= MAX_TASKS and not self._make_room(caller):
            return _store_full()
        place = Place(caller, blocking)
        self._waiting.add(place)
        return place

    async def release(self, place: Place) -> None:
        """The message's request has ended. A blocking send's answer has gone out in its response,
        so its task, if its call has ended, is deleted now."""
        self._waiting.discard(place)
        held = self._held.get(place.task_id) if place.task_id else None
        if place.blocking and held is not None and held.until is not None:
            await self._drop(place.task_id or "")

    def _of(self, caller: str) -> InMemoryTaskStore:
        return self._stores.setdefault(caller, InMemoryTaskStore())

    async def _drop(self, task_id: str) -> None:
        """Delete a task from the store of the caller that sent it, whoever is asking now."""
        held = self._held.pop(task_id)
        await self._of(held.caller).delete(task_id, held.context)

    async def _purge(self) -> None:
        now = _now()
        for task_id, at in list(self._returned.items()):
            if at + TASK_GRACE_SECONDS <= now:
                del self._returned[task_id]
        for task_id, held in list(self._held.items()):
            if held.until is not None and held.until <= now:
                await self._drop(task_id)

    async def save(self, task: Task, context: ServerCallContext) -> None:
        await self._purge()
        kept = Task()
        kept.CopyFrom(task)
        kept.ClearField("history")
        held = self._held.get(task.id)
        if held is None:
            place = _place.get()
            if place is not None and place.task_id is None:
                place.task_id = task.id
            held = self._held[task.id] = _Held(context, place.caller if place is not None else "")
        await self._of(held.caller).save(kept, context)
        returned = self._returned.pop(task.id, None)
        if held.until is None and returned is not None:
            self._end(held, returned + TASK_GRACE_SECONDS)
        if held.until is None and task.status.state not in _RUNNING:
            self._end(held, _now() + TASK_GRACE_SECONDS)

    def ended(self, task_id: str) -> None:
        """The call for this task has returned: its grace starts now, whatever state it was last
        saved in, or will be saved in after this."""
        held = self._held.get(task_id)
        if held is None:
            self._returned[task_id] = _now()
        elif held.until is None:
            self._end(held, _now() + TASK_GRACE_SECONDS)

    async def get(self, task_id: str, context: ServerCallContext) -> Task | None:
        await self._purge()
        return await self._of(self._caller()).get(task_id, context)

    async def list(self, params: ListTasksRequest, context: ServerCallContext) -> ListTasksResponse:
        await self._purge()
        return await self._of(self._caller()).list(params, context)

    async def delete(self, task_id: str, context: ServerCallContext) -> None:
        held = self._held.get(task_id)
        if held is not None and held.caller == self._caller():
            await self._drop(task_id)
