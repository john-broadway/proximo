"""What a door says when it cannot write an answer whole: one place every door shares.

An answer leaves a door as JSON text. Two things a vendor may send cannot always leave that way:

- a number JSON cannot write: NaN, or an infinity (a vendor's number past the range of a double, such as
  ``1e400``, is read as one). No door writes such an answer: a JSON reader could not take it back, and writing
  ``null`` or another number in its place would hand the caller a value the vendor did not send. Every door
  refuses the answer with ``NONFINITE``, which names the key path where the number is (never the value). When the
  vendor spelled it ``inf``, ``-inf`` or ``nan``, as PVE and PMG do, the answer carries the vendor's body text
  (``TEXT``), and every door hands it beside the sentence as the fact ``text``.
- a lone surrogate (a character from U+D800 to U+DFFF with no partner). The text Proximo writes itself carries it
  as its escape (the shell, REST, A2A's ``application/json`` part); the MCP protocol's library cannot write one in a
  frame, so the MCP doors refuse the answer with ``LONE_SURROGATE``.

And anything else that fails while an answer is turned into what a door writes, after a call ran (an answer nested
deeper than a library reads, a library's serialisation error of any kind, memory), is said here too: the engine
marks an answer it could not build (`UNBUILT`), and each door catches whatever its own writing raises (`failed`).
A catch-all, not a list of known causes; and never "not configured", which is said for configuration alone.

The rule over all of it: when the answer is a confirmed call's that ran (it names its ``intent``, the id its ledger rows
carry), the door says first that the call ran, truthfully about the ledger: that its outcome is recorded, or, when
the outcome row could not be written, the answer's own ``receipt`` words, the ones REST hands back. A caller who
cannot read the answer must never be left to send a change again that has happened.

A program reads the same facts without parsing a sentence: `shape` (``ran``, ``intent``, ``undo``, ``recorded``),
which `AnswerUnwritable` carries to every door, and each door writes where its protocol has room, under the one
word `CODE` (docs/SETUP.md).
"""
from __future__ import annotations

import json
import math
from typing import Any

from proximo.core.engine import rawdoor
from proximo.core.engine.errors import ProximoError

NONFINITE = ("the vendor's answer holds a number JSON cannot write (NaN, or an infinity: a vendor's number past "
             "the range of a double is read as one) at {where}; no door writes such an answer, since writing null "
             "or any other number in its place would not be the vendor's value")
LONE_SURROGATE = ("the vendor's answer holds text the MCP protocol's library cannot write (a lone surrogate: a "
                  "character from U+D800 to U+DFFF with no partner, as the vendor sent it); the shell, REST and "
                  "A2A doors return it, with that character written as its escape")


#: The word a program reads for "the call ran; only its answer could not be written", the same on every door.
CODE = "ran_answer_unwritable"

#: The word a program reads for "the request was sent and no status came back: not known whether the vendor took
#: the call" (`ran` is null), the same on every door.
UNKNOWN_CODE = "ran_unknown"

#: The word a program reads for "the vendor answered with an error status: the call did not run" (`ran` is false),
#: with the vendor's reason as its facts (`wire.vendor_said`), the same on every door.
VENDOR_CODE = "vendor_error"


class AnswerUnwritable(ProximoError):
    """A door cannot write an answer: the sentence, and `shape` (None when no call ran: a read). `wire_sent` is True
    when the request was sent (`unknown`), as the engine tags a wire failure."""

    def __init__(self, sentence: str, shape: dict[str, Any] | None, *, wire_sent: bool = False) -> None:
        super().__init__(sentence)
        self.shape = shape
        self.wire_sent = wire_sent


class VendorError(ProximoError):
    """A refusal whose cause is the vendor's error status: the sentence, and `shape`, the vendor's reason as its facts
    (`wire.vendor_said`, `ran` false), which every door writes under `VENDOR_CODE`. `wire_sent` is True when the
    status answered the call's own request (the shell then exits as for any vendor error), not a read before it."""

    def __init__(self, sentence: str, shape: dict[str, Any], *, wire_sent: bool = False) -> None:
        super().__init__(sentence)
        self.shape = shape
        self.wire_sent = wire_sent


#: The key of an answer the engine could not build after the call ran: why, in place of the vendor's data.
UNBUILT = "unbuilt"

#: The key of an answer whose call the vendor took (it answered 2xx) and whose body could not be read: why.
UNREAD = "unread"

#: The key of an answer whose data holds a number JSON cannot write as the vendor spelled it (`wire.ANSWER_TEXT`):
#: the vendor's body text as it sent it (a registered secret and a URL's password withheld in it), or None when
#: the answer holds a value Proximo withholds, or False when
#: the answer repeats a key (its text could hold a value the read answer does not). Every door hands it beside the
#: sentence, as the fact `text` (null when not shown).
TEXT = "vendor_text"
SHOWN = "; the vendor's answer, as the text it sent, is in `text`"
NOT_SHOWN = "; the answer holds a withheld value, so its text is not shown"
REPEATS = "; the answer repeats a key, so its text is not shown"


def nonfinite_at(value: Any) -> str | None:
    """The key path of the first number in `value` that is NaN or an infinity (`data.rows[1].v`: the path only,
    never a value), or None. Walked iteratively."""
    for where, _, node in rawdoor.nodes(value):
        if isinstance(node, float) and not math.isfinite(node):
            return rawdoor.path_of(where)
    return None


def holds_nonfinite(value: Any) -> bool:
    """True when a number anywhere in `value` (at any depth, walked iteratively) is NaN or an infinity."""
    return not rawdoor.finite(value)


def shape(answer: Any) -> dict[str, Any] | None:
    """The facts a program reads when a confirmed call ran and its answer cannot be written: ``ran`` (true),
    ``intent`` (the id its ledger rows carry), ``undo`` (its undo capture as an answer carries it, an object with its
    ``id``, or null), ``recorded`` (whether every outcome row the answer stands for is in the ledger: the call's
    own and, for a guest exec waited on, the exec's status row under ``exec``). None when `answer` is not a call
    that ran."""
    intent = answer.get("intent") if isinstance(answer, dict) else None
    if not isinstance(intent, str) or not intent:
        return None
    undo = answer.get("undo")
    capture_id = undo.get("id") if isinstance(undo, dict) else None
    return {"ran": True, "intent": intent,
            "undo": {"id": capture_id} if isinstance(capture_id, str) and capture_id else None,
            "recorded": not any(_unrecorded(answer))}


def _unrecorded(answer: dict[str, Any]) -> tuple[str, str]:
    """The engine's words for an outcome row that could not be written: the call's own (`receipt`), and a waited
    guest exec's status row (`exec.receipt`); an empty string where the row was written."""
    def words(where: Any) -> str:
        said = where.get("receipt") if isinstance(where, dict) else None
        return said if isinstance(said, str) else ""
    return words(answer), words(answer.get("exec"))


def code_of(facts: dict[str, Any]) -> str:
    """The word for `facts`: `CODE` when the call ran, `VENDOR_CODE` when the vendor's error status says it did not,
    `UNKNOWN_CODE` when it is not known whether it did."""
    ran = facts.get("ran")
    return CODE if ran is True else VENDOR_CODE if ran is False else UNKNOWN_CODE


def first_line(facts: dict[str, Any]) -> str:
    """The word (`code_of`) and the facts as one line of JSON text: the fixed first line where a protocol has only
    text."""
    return f"{code_of(facts)} {json.dumps(facts, sort_keys=True, separators=(',', ':'))}"


def unknown(intent: str, undo: Any, recorded: bool, cause: str, look: str,
            snapshot: str | None = None) -> AnswerUnwritable:
    """What every door says when a confirmed call's request was sent and no status came back (a reset, a connection
    closed, a timeout): not known whether the vendor took it. Never "failed", never "unreachable" (said only when
    nothing was sent). `cause` is the failure in words safe to show; `look` is the read that shows the target's
    state; the facts carry `ran` null. `snapshot`: the safety snapshot taken before the call, on the guest either
    way, named in the sentence and as the fact `snapshot`."""
    capture = undo.get("id") if isinstance(undo, dict) else None
    named = f"intent {intent}" + (f", its undo capture {capture}" if capture else "")
    said = (f"not known whether the vendor took the call ({named}): the request was sent and no status came back "
            f"({cause}). Do not send it again before you {look} to see the target's state; "
            + ("`proximo doctor` lists it as not known" if recorded else "its error row could not be written, so "
               "`proximo doctor` shows it in flight: the plan row written before the call is on the chain"))
    if snapshot:
        said += (f"; the safety snapshot {snapshot} taken before the call is still on the guest, delete it when you no "
                 "longer need it")
    return AnswerUnwritable(said, {"ran": None, "intent": intent,
                                   "undo": {"id": capture} if isinstance(capture, str) and capture else None,
                                   "recorded": recorded, **({"snapshot": snapshot} if snapshot else {})},
                            wire_sent=True)


def ran(answer: Any) -> str | None:
    """The sentence that a confirmed call ran, true about the ledger; None when `answer` is not a call that ran."""
    facts = shape(answer)
    if facts is None:
        return None
    named = f"intent {facts['intent']}" + (f", its undo capture {facts['undo']['id']}" if facts["undo"] else "")
    if not facts["recorded"]:
        # the engine's own words for each outcome row that could not be written, as REST hands them back
        own, exec_lost = _unrecorded(answer)
        if not own:
            return (f"the call ran ({named}): its own row is in the ledger, and its {exec_lost}: do not send it "
                    "again")
        return f"the call ran ({named}), and its {own}" + (f"; and its {exec_lost}" if exec_lost else "") + (
            ": do not send it again")
    return (f"the call ran and its outcome is in the ledger ({named}): do not send it again; read its receipt "
            "with audit_entries")


def _said(answer: Any, reason: str, *, done: str = "written") -> AnswerUnwritable:
    said = ran(answer)
    return AnswerUnwritable(f"{said}. Only its answer could not be {done}: {reason}" if said else reason,
                            shape(answer))


def why(answer: Any, *, frames: bool) -> AnswerUnwritable | None:
    """Why this door cannot write `answer`, as the error it raises instead; None when it can. `frames` is True for
    a door whose frames the MCP protocol's library writes (MCP over stdio and over HTTP)."""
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
    elif frames and rawdoor.holds_lone_surrogate(answer):
        reason = LONE_SURROGATE
    else:
        return None
    return _said(answer, reason)


def _with_text(answer: dict[str, Any], reason: str, text: Any) -> AnswerUnwritable:
    """The number JSON cannot write, said as `_said` says it, with the vendor's body text as one more fact (`text`,
    null when it is not shown). A read, which has no `shape`, carries `ran` (true: the vendor answered it) and
    `text`."""
    said = _said(answer, reason + (SHOWN if isinstance(text, str) else REPEATS if text is False else NOT_SHOWN))
    said.shape = {**(said.shape or {"ran": True}), "text": text if isinstance(text, str) else None}
    return said


def failed(answer: Any, exc: BaseException) -> AnswerUnwritable:
    """What a door says when turning `answer` into what it writes failed in ANY way `why` did not foresee (a door
    catches every exception there): never a bare protocol error, never "not configured", and, for a call that ran,
    that it ran. Only the error's type is said: a library's message may quote the value."""
    if isinstance(exc, AnswerUnwritable):
        return exc
    return _said(answer, f"the answer could not be written ({type(exc).__name__})")
