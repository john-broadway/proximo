"""One change after its verdict: look again, spend the approval, keep a way back, send it and say how it ended.

The order gives the safety. Each gate that can refuse runs before Proximo spends the approval. The safety
snapshot comes after the spend, and if it fails, the approval stays spent. Proximo writes
the way back and the `executing` row before the request goes out, so a process that dies leaves them.
"""
from __future__ import annotations

import contextlib
import os
from collections.abc import Callable, Mapping
from typing import Any

from proximo.core import (
    arguments,
    envelope,
    gates,
    governance,
    ledger_row,
    published_rule,
    safety_net,
    target_state,
    task_wait,
    unwritable,
)
from proximo.core.call import Call
from proximo.core.ledger import EXECUTING, LedgerConfig
from proximo.core.row import Row, Verdict
from proximo.errors import NOT_SENT, ProximoError, Refusal
from proximo.secret_file import redact, safe_exception_text
from proximo.vendor import wire
from proximo.vendor.wire_error import wire_error

Execute = Callable[..., dict[str, Any]]


def run(call: Call, client: Any, verdict: Verdict, submitted: dict[str, Any], *, path: str | None,
        said: dict[str, Any], wait: int | None, restores: str | None, net_of: tuple[Row, str, str | None] | None,
        rate_prepaid: bool, execute: Execute) -> dict[str, Any]:
    """Send one change. The engine builds `client` before anything is spent, so a wrong configuration costs no
    approval.

    `submitted` holds the arguments as the caller gave them, and the consent id is made from them. `said` goes on
    the `executing` row. `execute` is that of the engine: the safety snapshot reads through it."""
    row, args, ledger_config, ran_on = call.row, call.args, call.ledger_config, call.ran_on
    nested = net_of is not None
    verdict, view = safety_net._gate_net(row, call.path, submitted, args, call.config, ledger_config, ran_on, verdict,
                                         execute)
    governance._taint_before_the_wire(row, ledger_config, call.path, ran_on, mutation=True)
    _taint_the_exec_wait(call, wait)
    before = target_state._read_back(row, client, call.path, ledger_config, ran_on, view, nested, args)
    held_beside = before.pop(target_state.LOCK_BESIDE, None) if before is not None else None
    if before is not None and (
            lock := target_state._vendor_lock(row, args, held_beside or before.get("before"))) is not None:
        args["digest"] = lock           # Proxmox refuses the write if the record is not this version
    # Now the approval and the rate slots are spent, in one step.
    give_back = _spend_gates(call, verdict, view, nested, rate_prepaid)
    intent = ledger_row.intent_id(call.path)
    try:
        undo = _take_undo_before(call, intent, verdict.consent_id, view, nested, before, execute)
    except Exception as exc:
        # The approval stays spent, because the request for a snapshot can be sent already. The slot of the change
        # goes back, because Proximo did not send the change. The slot of the snapshot goes back only if the error
        # says that its request was not sent.
        give_back(safety_net._slots(view) if getattr(exc, "snapshot_sent", None) is False else 1)
        raise
    held = governance.notes_held(row, args)
    preview = {"args": ledger_row.ledgered(args, rule=ledger_row.arg_rule(row)), "consent_id": verdict.consent_id,
               "undo": undo, "intent": intent, **({"restores": restores} if restores else {}),
               **({"notes": [n["says"] for n in held]} if held else {}),
               **said,
               **({"consent_of": {"command": net_of[1], "consent_id": net_of[2]}} if net_of else {})}
    call.write("execute", EXECUTING, preview, required=True)
    # What each row after the request says of this change.
    facts = {"intent": intent, **ledger_row._capture_of(undo),
             **({"restores": restores} if restores else {})}
    try:
        wire.ANSWER_TEXT.set(None)
        data = client.call(row.method, call.path, args)
        text = wire.ANSWER_TEXT.get()
    except wire.AnswerUnread as exc:
        return _accepted_unread(call, facts, undo, exc)
    except Exception as exc:
        _record_failure(call, facts, undo, exc)
        raise
    return _answer(call, client, facts, undo, data, text, said.get("default_node"), wait)


def _taint_the_exec_wait(call: Call, wait: Any) -> None:
    """The wait for a command in a guest reads the text of the guest. Mark the session for that read before the
    command goes out, so that a mark that cannot be written refuses the command. With `wait=0`, nothing is read or
    marked."""
    row = call.row
    if (row.product, row.method, row.path) == task_wait.AGENT_EXEC and (task_wait._exec_wait_seconds(wait) or 0) > 0:
        governance._taint_before_the_wire(governance.table()[task_wait.AGENT_EXEC_STATUS], call.ledger_config,
                                          call.path + "-status", call.ran_on, mutation=True)


def _spend_gates(call: Call, verdict: Verdict, view: Mapping[str, Any] | None, nested: bool,
                 rate_prepaid: bool) -> Callable[[int], None]:
    """Spend the approval, then take the rate slots, then write the row of the spend. This order costs the least
    if a step refuses: a caller that loses the approval to another caller holds no slot.

    A refusal of the rate gives the approval back. A row that cannot be written gives the approval and the slots
    back. Proximo removes the file of the approval only after it writes the row. A safety snapshot (`nested`)
    spends no approval, and its slot was taken with that of its change (`rate_prepaid`).

    It returns a function that gives `n` slots back, for a change that is refused before it is sent."""
    base_url = call.config.base_url
    ledger_dir = os.path.dirname((call.ledger_config or LedgerConfig.from_environment()).ledger_log_path) or "."
    stamp: list[float] = []
    count = safety_net._slots(view)
    spent = None if nested else gates.spend_consent(verdict.consent_id or "", ledger_dir)
    refusal = spent if isinstance(spent, Refusal) else None
    if refusal is None and not rate_prepaid:
        cap = call.config.rate_max, call.config.rate_window
        refusal = gates.reserve_rate(base_url, ledger_dir, cap=cap, count=count, stamp=stamp)

    def give_back() -> None:
        if isinstance(spent, gates.Spend):
            gates.unspend(spent)
        if stamp:
            gates.release_rate(base_url, ledger_dir, stamp[0], count)

    if refusal is not None:
        give_back()
        call.refuse(refusal.reason, refusal.needs, refusal.detail)
    if isinstance(spent, gates.Spend):
        # If an agent deletes the marker to spend one approval again, each time leaves one more of these rows.
        try:
            call.write("consent_spent", "ok",
                       {"consent_id": verdict.consent_id,
                        "grant": {"inode": spent.inode, "mtime_ns": spent.mtime_ns},
                        **({"advisory": True} if spent.advisory else {})}, required=True)
        except BaseException:
            give_back()
            raise
        gates.retire_grant(verdict.consent_id or "", spent)

    def release(n: int) -> None:
        if stamp:
            gates.release_rate(base_url, ledger_dir, stamp[0], min(n, count))
    return release


def _take_undo_before(call: Call, intent: str, consent_id: str | None, view: Mapping[str, Any] | None, nested: bool,
                 before: dict[str, Any] | None, execute: Execute) -> dict[str, Any]:
    """The way back, taken before the change: a safety snapshot or the record as it was. If there is none, the
    reason. `before` is the record that `target_state._read_back` read before the approval was spent."""
    row = call.row
    twin = governance.table()[(row.product, "GET", row.twin)] if row.twin else None
    if nested:
        return _no_undo("a safety snapshot is its own undo: deleting it puts the guest as it was")
    over_ssh = row.wire == "ssh"
    if row.net and view is not None and (over_ssh or gates.undo_enabled()):
        if over_ssh or view["take"]:
            return safety_net._take_snapshot_first(row, call.path, call.config, call.ledger_config, intent, call.ran_on,
                                              consent_id, view, execute)
        return {**_no_undo(view["why"]), "skipped": "storage", "blocked": view["blocked"], "cannot": view["cannot"]}
    if over_ssh:
        return _no_undo("a container command has no read-back" + ("; snapshot=true takes one first" if row.net else ""))
    if not gates.undo_enabled():
        return _no_undo(f"{gates.UNDO_ENV}=off")
    if twin is None:
        return _no_undo(f"{row.product} publishes no GET {row.path}")
    if twin.held:
        return _no_undo(f"the read of {row.path} is held: {twin.held}")
    if twin.excluded or twin.gate:
        return _no_undo(f"the read of {row.path} is gated: {twin.gate or 'tunnel'}")
    if missing := target_state.read_query(twin, row, call.args)[1]:
        return _no_undo(f"the read {twin.method_and_path} needs {', '.join(missing)}, and the change does not name "
                        "it with the same words")
    before = before if before is not None else {"before": None}
    # The id of the capture is the hash of its row, so an undo names only this record. `intent` is the same for
    # each change at a path.
    point = call.write("undo_point", "undo_point",
                       {"read": twin.method_and_path, **before, "intent": intent,
                        "product": row.product},
                       required=True)
    ref = str((point or {}).get("entry_hash", ""))[:12]
    out = {"captured": True, "read": twin.method_and_path, **({"absent": True} if "absent" in before else {}),
           "id": ref}
    if "absent" not in before:
        # Say now what `undo` says later: the capture is on the receipt, and no write of Proxmox restores it.
        was = target_state.in_a_record(row.product, row.path, before.get("before"))
        when = (point or {}).get("ts")
        if why := target_state.no_write_back(ref, when, was, row.product, row.method, row.path, call.path):
            out["cannot_restore"] = why
        elif added := target_state.cannot_remove(row.product, row.path, was, call.args):
            # `undo` puts back each value that the record had. It cannot take away a name that the record did not
            # have: say so now, with the names.
            out["cannot_remove"] = (f"if this change adds a name to the record (of: {', '.join(added)}), undo cannot "
                                    "take it away: the write of Proxmox publishes no delete list")
    return out


def _no_undo(why: str) -> dict[str, Any]:
    return {"captured": False, "why": why}


def _answer(call: Call, client: Any, facts: dict[str, Any], undo: dict[str, Any], data: Any, text: Any,
            node: str | None, wait: int | None) -> dict[str, Any]:
    """The answer of a change that Proxmox took. An id of a task, or the pid of a command in a guest, is work that
    started, not work that is done: the row says `submitted`, and the wait says how it ended."""
    row, intent = call.row, facts["intent"]
    is_task = task_wait.looks_like_upid(data)
    pid = task_wait._agent_pid(row, data)       # decided by the row, never by a pid in the answer
    # A text that says UPID and does not have its shape can hold anything, so redact its secrets.
    odd = is_task and not task_wait.upid_node(data)
    upid = (redact(str(data)) if odd else str(data)) if is_task else ""
    landed = call.write("execute", "submitted" if (is_task or pid) else "ok",
                        {**facts, "params": sorted(call.args), **ledger_row._untrusted_detail(row),
                         **({"upid": ledger_row._theirs(upid) if odd else upid} if is_task else {}),
                         **({"pid": pid} if pid else {})})
    # The change ran. A row that Proximo cannot write does not make it a failure, and the answer says so.
    out = {**envelope._built(row, call.path, data, text), "undo": undo, "intent": intent, **envelope._lost(landed),
           **({"default_node": {"node": node, "from": arguments.NODE_FROM}} if node else {})}
    seconds = task_wait.TASK_WAIT_DEFAULT if wait is None else wait
    if is_task:
        out["task"] = task_wait._wait_for_task(client, row, call.path, upid, seconds, call.ledger_config, intent,
                                               call.ran_on)
    if pid:
        out["exec"] = task_wait._wait_for_exec(client, row, call.path, pid, seconds, call.ledger_config, intent,
                                               call.ran_on)
        if out["exec"].get("output", {}).get("untrusted"):
            out["untrusted"] = True
    return out


def _accepted_unread(call: Call, facts: dict[str, Any], undo: dict[str, Any],
                     exc: wire.AnswerUnread) -> dict[str, Any]:
    """Proxmox took the change (a status 2xx), and Proximo cannot read the body of its answer. It is not a
    failure: the row and the answer say that the change ran and why the answer holds no data."""
    row = call.row
    landed = call.write("execute", "accepted",
                        {**facts, "params": sorted(call.args), **ledger_row._untrusted_detail(row),
                         "status": exc.status, "answer": f"unread: {exc.why}"})
    return {"method": row.method, "published_path": row.path, "product": row.product, "access": row.access,
            unwritable.UNREAD: str(exc), "undo": undo, "intent": facts["intent"], **envelope._lost(landed)}


_NEVER_SENT = frozenset({"ConnectError", "ConnectTimeout", "PoolTimeout", "UnsupportedProtocol", "InvalidURL",
                         "LocalProtocolError"})


def delivery_of(exc: BaseException) -> str:
    """How far a failed request got. `answered`: Proxmox answered with an error status. `never-sent`: no byte went
    out. `unknown`: it can have gone out (a timeout, a reset), and Proxmox can have acted on it."""
    if getattr(exc, NOT_SENT, False):
        return "never-sent"
    names = {c.__name__ for c in type(exc).__mro__}
    if "HTTPStatusError" in names:
        return "answered"
    return "never-sent" if names & _NEVER_SENT else "unknown"


def _record_failure(call: Call, facts: dict[str, Any], undo: Mapping[str, Any], exc: Exception) -> None:
    """Write the row of a failed change. Then raise if there is more to say than the failure: it is not known if
    Proxmox took the change, or a safety snapshot stays on the guest. The caller of this function raises the
    failure as it came. `wire_sent` on the failure says if the request went out."""
    row = call.row
    published_rule._add_the_published_rule(row, call.path, call.args, exc)
    delivery = delivery_of(exc)
    with contextlib.suppress(AttributeError):
        exc.wire_sent = delivery != "never-sent"        # type: ignore[attr-defined]
    landed = call.write("error", "error", {**facts, "path": call.path, "delivery": delivery, **wire_error(exc)})
    # Over ssh, a ProximoError with no mark can mean that the command ran.
    if delivery == "unknown" and (row.wire == "ssh" or not isinstance(exc, ProximoError)):
        look = f"read {undo['read']}" if isinstance(undo.get("read"), str) else "read the target"
        snapshot = undo.get("snapshot") if row.wire != "ssh" else None
        raise unwritable.unknown(facts["intent"], undo, landed is not None, safe_exception_text(exc, paths=True), look,
                                 snapshot=snapshot if isinstance(snapshot, str) else None) from exc
    if orphan := _naming_the_orphan(row, undo, exc):
        raise orphan from exc


def _naming_the_orphan(row: Row, undo: Mapping[str, Any], exc: Exception) -> ProximoError | None:
    """The error that names a safety snapshot that stays on the guest after its rollback failed, or None if there
    is no such snapshot. An answer of Proxmox with an error status keeps its class and reason."""
    if not undo.get("snapshot") or row.wire == "ssh":
        return None
    sentence = (f"{row.method_and_path} failed after its safety snapshot {undo['snapshot']} was taken "
                f"({wire.vendor_words(exc) or safe_exception_text(exc, paths=True)}); the snapshot is still "
                "on the guest, delete it when you no longer need it")
    said = wire.vendor_said(exc)
    if said is not None:
        return unwritable.VendorError(sentence, {**said, "snapshot": undo["snapshot"]}, wire_sent=True)
    return ProximoError(sentence)
