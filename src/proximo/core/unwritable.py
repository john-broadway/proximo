"""What a door says when it cannot write an answer whole, in one place for each door.

An answer leaves a door as JSON text. Two things that a vendor can send cannot always leave that way:

- A number that JSON cannot write: NaN or an infinity (a number past the range of a double, such as ``1e400``,
  reads as one). No door writes such an answer, because a JSON reader cannot read it. ``null`` or another number
  would be a value that the vendor did not send. Each door refuses it with ``NONFINITE``, which names the key path
  of the number, never the value. If the vendor wrote ``inf``, ``-inf`` or ``nan``, as PVE and PMG do, the answer
  holds the body text of the vendor (``TEXT``). Each door gives it as the fact ``text``.
- A lone surrogate (a character from U+D800 to U+DFFF with no partner). The text that Proximo writes holds it as
  its escape (the shell, REST and the ``application/json`` part of A2A). The library of the MCP protocol cannot
  write one in a frame, so the MCP doors refuse the answer with ``LONE_SURROGATE``.

Other failures can occur after a call ran, when Proximo makes what a door writes: an answer that is too deep for
a library, a serialization error or lack of memory. The engine marks an answer that it cannot build (`UNBUILT`),
and each door catches all that its own writing raises (`failed`). None of these says "not configured".

If a confirmed call ran, the answer names its ``intent``, the id of its ledger rows. The door then says first that
the call ran and what the ledger holds: the outcome, or the ``receipt`` words of the answer if the outcome row
could not be written. Then a caller who cannot read the answer does not send the change again.

A program reads the same facts from `shape` (``ran``, ``intent``, ``undo``, ``recorded``), which
`AnswerUnwritable` gives to each door. Each door writes them under the word `CODE` (docs/outcomes.md).
"""
from __future__ import annotations

import json
import math
from typing import Any

from proximo import echo
from proximo.errors import ProximoError

NONFINITE = ("the vendor's answer holds a number JSON cannot write (NaN, or an infinity: a vendor's number past "
             "the range of a double is read as one) at {where}; no door writes such an answer, since writing null "
             "or any other number in its place would not be the vendor's value")
LONE_SURROGATE = ("the vendor's answer holds text the MCP protocol's library cannot write (a lone surrogate: a "
                  "character from U+D800 to U+DFFF with no partner, as the vendor sent it); the shell, REST and "
                  "A2A doors return it, with that character written as its escape")


#: The word for "the call ran, but Proximo cannot write its answer", the same on each door.
CODE = "ran_answer_unwritable"

#: The word for "the request went out and no status came back", the same on each door. It is not known if the
#: vendor took the call, so `ran` is null.
UNKNOWN_CODE = "ran_unknown"

#: The word for "the vendor answered with an error status, so the call did not run" (`ran` is false), the same on
#: each door. Its facts hold the reason of the vendor (`wire.vendor_said`).
VENDOR_CODE = "vendor_error"


class AnswerUnwritable(ProximoError):
    """A door cannot write an answer: the sentence and `shape` (None if no call ran, as for a read). `wire_sent`
    is True if the request went out (`unknown`), as the engine marks a failed request."""

    def __init__(self, sentence: str, shape: dict[str, Any] | None, *, wire_sent: bool = False) -> None:
        super().__init__(sentence)
        self.shape = shape
        self.wire_sent = wire_sent
        #: The answer that could not be written, if there is one. The shell reads its exit code from it, and no door
        #: writes it.
        self.answer: Any = None


class VendorError(ProximoError):
    """A refusal from an error status of the vendor: the sentence and `shape`, the reason of the vendor as facts
    (`wire.vendor_said`, `ran` false), which each door writes under `VENDOR_CODE`. `wire_sent` is True if the
    status answered the request of the call, not a read before it. The shell then exits as for any vendor error."""

    def __init__(self, sentence: str, shape: dict[str, Any], *, wire_sent: bool = False) -> None:
        super().__init__(sentence)
        self.shape = shape
        self.wire_sent = wire_sent


#: The key of an answer that the engine could not build after the call ran: the reason, in place of the data.
UNBUILT = "unbuilt"

#: The key of an answer whose call the vendor took (status 2xx) and whose body could not be read: the reason.
UNREAD = "unread"

#: The key of an answer whose data holds a number that JSON cannot write as the vendor wrote it
#: (`wire.ANSWER_TEXT`). Each door gives it as the fact `text` (null if not shown). The value is one of these:
#: - the body text of the vendor, with a registered secret and the password of a URL withheld
#: - None if the answer holds a withheld value
#: - False if the answer repeats a key (its text could hold a value that the parsed answer does not)
TEXT = "vendor_text"
SHOWN = "; the vendor's answer, as the text it sent, is in `text`"
NOT_SHOWN = "; the answer holds a withheld value, so its text is not shown"
REPEATS = "; the answer repeats a key, so its text is not shown"


def nonfinite_at(value: Any) -> str | None:
    """The key path of the first number in `value` that is NaN or an infinity (`data.rows[1].v`), never a value,
    or None. It walks the data in a loop."""
    for where, _, node in echo.nodes(value):
        if isinstance(node, float) and not math.isfinite(node):
            return echo.path_of(where)
    return None


def shape(answer: Any) -> dict[str, Any] | None:
    """The facts that a program reads if a confirmed call ran and Proximo cannot write its answer:
    - ``ran``: true.
    - ``intent``: the id of its ledger rows.
    - ``undo``: its undo capture, an object with its ``id``, or null.
    - ``recorded``: whether each outcome row of the answer is in the ledger. The rows are that of the call and,
      for a waited guest exec, the status row under ``exec``.

    None if `answer` is not a call that ran."""
    intent = answer.get("intent") if isinstance(answer, dict) else None
    if not isinstance(intent, str) or not intent:
        return None
    undo = answer.get("undo")
    capture_id = undo.get("id") if isinstance(undo, dict) else None
    return {"ran": True, "intent": intent,
            "undo": {"id": capture_id} if isinstance(capture_id, str) and capture_id else None,
            "recorded": not any(_unrecorded(answer))}


def _unrecorded(answer: dict[str, Any]) -> tuple[str, str]:
    """The words of the engine for an outcome row that could not be written: of the call (`receipt`) and of the
    status row of a waited guest exec (`exec.receipt`). An empty string means the row was written."""
    def words(where: Any) -> str:
        said = where.get("receipt") if isinstance(where, dict) else None
        return said if isinstance(said, str) else ""
    return words(answer), words(answer.get("exec"))


def code_of(facts: dict[str, Any]) -> str:
    """The word for `facts`: `CODE` if the call ran, `VENDOR_CODE` if an error status of the vendor says it did
    not, `UNKNOWN_CODE` if it is not known."""
    ran = facts.get("ran")
    return CODE if ran is True else VENDOR_CODE if ran is False else UNKNOWN_CODE


def first_line(facts: dict[str, Any]) -> str:
    """The word (`code_of`) and the facts as one line of JSON text. It is the fixed first line where a protocol has
    only text."""
    return f"{code_of(facts)} {json.dumps(facts, sort_keys=True, separators=(',', ':'))}"


def unknown(intent: str, undo: Any, recorded: bool, cause: str, look: str,
            snapshot: str | None = None) -> AnswerUnwritable:
    """What each door says if the request of a confirmed call went out and no status came back (a reset, a closed
    connection, a timeout). It is not known if the vendor took it, so never say "failed" or "unreachable" (only if
    nothing was sent). `cause` is the failure in words that are safe to show, and `look` is the read that shows the
    state of the object. The facts have `ran` null. `snapshot` is the safety snapshot taken before the call, which
    stays on the guest; the sentence and the fact `snapshot` name it."""
    capture = undo.get("id") if isinstance(undo, dict) else None
    named = f"intent {intent}" + (f", its undo capture {capture}" if capture else "")
    said = (f"not known whether the vendor took the call ({named}): the request was sent and no status came back "
            f"({cause}). Do not send it again before you {look} to see the target's state; "
            + ("`proximo-shell doctor` lists it as not known" if recorded else "its error row could not be written, so "
               "`proximo-shell doctor` shows it in flight: the plan row written before the call is on the chain"))
    if snapshot:
        said += (f"; the safety snapshot {snapshot} taken before the call is still on the guest, delete it when you no "
                 "longer need it")
    return AnswerUnwritable(said, {"ran": None, "intent": intent,
                                   "undo": {"id": capture} if isinstance(capture, str) and capture else None,
                                   "recorded": recorded, **({"snapshot": snapshot} if snapshot else {})},
                            wire_sent=True)


def ran(answer: Any) -> str | None:
    """The sentence that a confirmed call ran, true about the ledger, or None if `answer` is not a call that
    ran."""
    facts = shape(answer)
    if facts is None:
        return None
    named = f"intent {facts['intent']}" + (f", its undo capture {facts['undo']['id']}" if facts["undo"] else "")
    if not facts["recorded"]:
        # the words of the engine for each outcome row that could not be written, as REST returns them
        own, exec_lost = _unrecorded(answer)
        if not own:
            return (f"the call ran ({named}): its own row is in the ledger, and its {exec_lost}: do not send it "
                    "again")
        return f"the call ran ({named}), and its {own}" + (f"; and its {exec_lost}" if exec_lost else "") + (
            ": do not send it again")
    return (f"the call ran and its outcome is in the ledger ({named}): do not send it again; read its receipt "
            "with proximo_ledger_entries")


def _said(answer: Any, reason: str, *, done: str = "written") -> AnswerUnwritable:
    said = ran(answer)
    error = AnswerUnwritable(f"{said}. Only its answer could not be {done}: {reason}" if said else reason,
                             shape(answer))
    error.answer = answer
    return error


def why(answer: Any, *, frames: bool) -> AnswerUnwritable | None:
    """Why this door cannot write `answer`, as the error that it raises, or None if it can. `frames` is True for a
    door whose frames the library of the MCP protocol writes (MCP over stdio and over HTTP)."""
    unread = answer.get(UNREAD) if isinstance(answer, dict) else None
    if isinstance(unread, str):
        return _said(answer, unread, done="read")
    unbuilt = answer.get(UNBUILT) if isinstance(answer, dict) else None
    if isinstance(unbuilt, str):
        reason = unbuilt
    elif (where := nonfinite_at(answer)) is not None:
        reason = NONFINITE.format(where=where)
        if isinstance(answer, dict) and TEXT in answer:
            return _with_text(answer, reason, answer[TEXT])
    elif frames and echo.holds_lone_surrogate(answer):
        reason = LONE_SURROGATE
    else:
        return None
    return _said(answer, reason)


def _with_text(answer: dict[str, Any], reason: str, text: Any) -> AnswerUnwritable:
    """The error for a number that JSON cannot write, as `_said` says it. Its fact `text` is the body text of the
    vendor (null if not shown). A read has no `shape`, so it gets `ran` (true, because the vendor answered)
    and `text`."""
    said = _said(answer, reason + (SHOWN if isinstance(text, str) else REPEATS if text is False else NOT_SHOWN))
    said.shape = {**(said.shape or {"ran": True}), "text": text if isinstance(text, str) else None}
    return said


def failed(answer: Any, exc: BaseException) -> AnswerUnwritable:
    """What a door says if it cannot turn `answer` into what it writes, for a reason that `why` does not cover. A
    door catches each exception there. It never gives a bare protocol error or "not configured", and for a call
    that ran it says so. It names only the type of the error, because a message of a library can quote the
    value."""
    if isinstance(exc, AnswerUnwritable):
        return exc
    return _said(answer, f"the answer could not be written ({type(exc).__name__})")
