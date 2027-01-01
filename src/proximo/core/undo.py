"""The restore of UNDO: write the state that a receipt captured back through the write of the vendor.

Each change with a GET twin captures the record before it runs (`engine.execute`, the `undo_point` row) and
returns the id of that row as `undo.id`. This module restores it. The restore is the PUT that the vendor
publishes at the same path, with the captured record. It is a governed change through `execute` (armed,
consented, rated, recorded and captured), so an undo can be undone. The plan of a restore is the plan of that
PUT, so `change` says what goes back and `noop` says that nothing drifted.

Where the vendor publishes no such write, the restore refuses with a sentence and invents no reverse call:
- a deleted record
- a collection
- a path with no PUT
- a PUT that publishes no parameters

A capture of a POST restores through the PUT only if the schema of the vendor says that the two are one
write: the POST publishes each parameter that the PUT publishes (the async config of QEMU). Else the PUT at
that path is a different operation, and the restore refuses. For apt repositories, for example, POST changes a
repo and PUT adds a standard one.

A create at an item path has no record to read before it runs: its GET twin fails (404, and PVE answers 500
for "no such user"). `target_state._read_back` refuses a change whose read fails. So `undo.toml` names the five
paths that the vendor calls a create of the record that the path names. It lists them by path, not by shape. A
POST at an item path with both twins can also be a restore, a copy, or a rule added to a group. For those,
"absent" would delete what was there. For a listed path, a failed read is captured as `before: absent` with
the status of the vendor. The restore is then the DELETE at the same path, through `execute`.

The failed read does not prove that the record was absent. The create that landed does, because each listed
vendor refuses a duplicate. So the restore sends the DELETE only if the final row that names the capture says
`ok` or `accepted`. An error, a create that did not visibly finish or no final row deletes nothing and says so.
A capture of a create is put back once.

The restore never writes these:
- a value that the receipt hid or masked (a credential, a fingerprint on the row)
- a key that the write does not publish (`meta` of a QEMU config, `server` of a storage): the schema of the
  vendor is the allowlist
- a write control that the capture holds (`delete`)
- a null, unless the write requires the key
- the `digest` of the capture: the restore sends the `digest` of the current record, so the vendor refuses a
  write that races this one

It removes a key that was added after the capture only if both of these are true:
- the captured change added it (its `executing` row names its arguments)
- the write publishes a delete list (a comma string on PVE and PMG, an array on PBS and PDM)

A boolean `delete` is a flag, not a list. The restore names a key that someone else added (`unused0` after a
detach, `lock` during a backup) and never removes it. A required parameter goes with its captured value.

PROVE protects UNDO: the module verifies the live chain with the key of the ledger before it trusts the
capture. This finds a keyed ledger rewritten as unkeyed. A broken chain is not evidence, and a write from it
could write the bytes of an attacker. A capture is restored only on the remote where it was made. A
record that the fence wrapped is not compared. If the task of the write fails, the module does not say that it
restored anything.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import re
import stat
import time
from collections.abc import Mapping
from collections.abc import Set as AbstractSet
from typing import Any

from proximo import echo
from proximo.core import arguments, engine, gates, governance, ledger_row, planner, target_state
from proximo.core.ledger import (
    EXECUTING,
    LedgerConfig,
    action_of,
    executing_for,
    find_entry,
    ledger_key,
    parse_lines,
    read_log,
    subject,
    verify_lines,
)
from proximo.core.ledger import published as published_form
from proximo.core.row import Row
from proximo.errors import ProximoError
from proximo.vendor import wire

WITHHELD = "withheld or masked by the receipt (a credential); set it by hand"
UNPUBLISHED = "the write does not publish it"
NOT_BY_THE_MUTATION = "added since the capture by something other than the captured mutation; not removed"
_REDACTED = re.compile(r"\[redacted( sha256:[0-9a-f]{12} len:[0-9]+)?\]")
_CONTROLS = target_state.CONTROLS


def restore(ref: str, *, config: wire.Remote, ledger_config: Any = None,
            confirm: bool = False, wait: int | None = None) -> dict[str, Any]:
    """Plan (default) or run the write that puts back the record captured on receipt `ref`.

    `config` is the remote that the caller named. It must be the one that the capture names (`_capture`).
    The answer is one of these:
    - `status: plan`: the plan of the PUT.
    - The execution: `restored`, `deleted`, `skipped` and the envelope. The `status` of the task with `attempted` if
      the task of the vendor did not visibly land (`failed`, `submitted`, `timed_out`, `unknown`).
    - `status: noop` if no published key differs from the capture. Nothing is written or spent.
    """
    echo.check_input("id", ref)        # a receipt id is 8 to 64 hex characters, so refuse other text
    used_ledger_config = ledger_config or LedgerConfig.from_environment()
    # Read the file once, then verify, find and pair in those bytes. With three reads of a writable file, a swap
    # between them could send a forged capture to Proxmox.
    lines, entries, entry, detail, product, ran_on = _capture(ref, config, used_ledger_config)
    if "snapshot" in detail:
        return _rollback(ref, entry, detail, lines, used_ledger_config, config, ledger_config, ran_on, confirm, wait,
                         product,
                         entries)
    method, published = (part or "" for part in published_form(entry))
    captured_path = subject(entry)[0] or ""
    if detail.get("absent") is True:
        return _delete_back(ref, entry, entries, lines, used_ledger_config, config, ledger_config, product, published,
                            captured_path,
                            ran_on, confirm, wait)
    query = _query(ref, detail.get("query"), product, published)
    one = target_state.one_value(product, published, detail.get("before"))
    before, put, twin = _write_back(ref, entry, {one: detail["before"]} if one else detail.get("before"), product,
                                    method, published, captured_path)
    env, current = _read_record_now(ref, put, twin, captured_path, lines, used_ledger_config, config, ledger_config,
                                    ran_on, query, one)
    added_by = executing_for(entries, entry)
    withheld_now = set(env.get("withheld") or [])    # credentials that the record holds now, removed from data
    d = _args(put, before, current, set((added_by or {}).get("args") or {}), withheld_now)
    # The query that named the record for the read names it for the write too, where the write publishes the name.
    # It wins over a field of the record with the same name, or the write could go to a different record.
    d["args"].update({key: value for key, value in query.items() if arguments.published_name(put, key)})
    answer: dict[str, Any] = {"restores": ref, "captured": entry.get("ts"),
                              "skipped": d["skipped"],
                              **({"untrusted": True, "channel": twin.channel} if env.get("untrusted") else {})}
    if not d["restored"] and not d["deleted"]:
        return {"status": "noop", **answer, "why": "no published key differs from the capture; nothing to write",
                "differs_unwritten": d["differs_unwritten"]}
    cannot = _unsendable(ref, d["args"])
    if not confirm:                           # put the labels of the restore last: from the twin, not the PUT row
        planned = planner.plan(put, d["args"], captured_path, config=config, ledger_config=ledger_config, env=env,
                               captured=True)
        return {**planned, **({"allowed": False, "reason": cannot} if cannot else {}), "status": "plan", **answer}
    if cannot:
        raise ProximoError(cannot)
    out = engine.execute(put, d["args"], config=config, path=captured_path, ledger_config=ledger_config, wait=wait,
                         restores=str(entry.get("entry_hash") or ref))
    # The answer follows the task. A task that finished and failed landed nothing. A task that was only
    # submitted, timed out or could not be polled can still land. "failed" for it would cause a second write.
    state = _task_state(out)
    if state is not None:
        return {**out, **answer, "status": state, "restored": [], "deleted": [],
                "attempted": {k: d[k] for k in ("restored", "deleted")}}
    return {**out, **answer, **{k: d[k] for k in ("restored", "deleted")}}


def _query(ref: str, kept: Any, product: str, published: str) -> dict[str, Any]:
    """The query of the read of a capture, from its row. A row of an older release has none.

    Refuse a name that the read does not publish (a row cannot make the read ask more than Proxmox publishes) and
    a value that the row holds hidden: the receipt keeps a credential in an address as a mark, and the mark is
    not the name of the record."""
    if kept is None:
        return {}
    twin = governance.table().get((product, "GET", published))
    if not isinstance(kept, dict) or twin is None or any(name not in twin.params for name in kept):
        raise ProximoError(f"capture {ref} names its record with a query that GET {published} does not publish; "
                           f"nothing restores it")
    if hidden := sorted(name for name, value in kept.items() if _withheld(value)):
        raise ProximoError(f"capture {ref} holds {', '.join(hidden)} hidden, and it names the record; the record "
                           f"cannot be read or written by that name, so nothing restores it (the before-state is "
                           f"on the row)")
    return dict(kept)


def _write_back(ref: str, entry: dict, before: Any, product: str, method: str, published: str,
                captured_path: str) -> tuple[dict, Row, Row]:
    """The captured record, the PUT that writes it back and the GET that reads the record now.

    Refuse when the vendor publishes no such write, or when the capture holds no record to write."""
    if why := target_state.no_write_back(ref, entry.get("ts"), before, product, method, published, captured_path):
        raise ProximoError(why)
    table = governance.table()
    return before, table[(product, "PUT", published)], table[(product, "GET", published)]


def _read_record_now(ref: str, put: Row, twin: Row, captured_path: str, lines: list[str], used_ledger_config: Any,
                     config: wire.Remote, ledger_config: Any, ran_on: Any,
                     query: Mapping[str, Any], one: str | None) -> tuple[dict[str, Any], dict]:
    """Verify the ledger, then read the record as it is now, with the query of the capture. Return the envelope of
    the read and the record."""
    try:
        _verify(used_ledger_config, lines)
    except ProximoError as exc:
        ledger_row.write(ledger_config, "refuse", put, outcome="refused",
                       detail={"reason": str(exc), "needs": "prove", "restores": ref}, called=captured_path,
                       ran_on=ran_on)
        raise
    # Read the record now through execute: recorded, secrets hidden, tainted as each read is, and whole.
    env = engine.execute(twin, dict(query), config=config, path=captured_path, ledger_config=ledger_config,
                         fields="all", evaluating=True)         # read the record to compare it, not to show it
    current = gates.whole_data(env)
    if one and isinstance(current, str | bool | int | float):
        # a read that answers one value, as the capture was; with the digest that Proxmox gave beside it
        current = {one: current, **(wire.beside(current) or {})}
    if not isinstance(current, dict):
        raise ProximoError(f"the record at {captured_path} is not a record now; nothing to diff the capture against")
    # A fenced record arrives as the wrapper of the fence. A comparison of the wrapper with the capture would
    # show each key as changed and send the whole config. Find the wrapper by its shape, not by the switch.
    if "proximo_untrusted" in current:
        raise ProximoError(f"the record at {captured_path} is attacker-authored and fenced; nothing is diffed against "
                           f"a fence, so nothing restores capture {ref} while {gates.TAINT_FENCE_ENV} is on")
    return env, current


def _unsendable(ref: str, args: dict[str, Any]) -> str | None:
    """The refusal sentence for a captured value that a form body cannot hold, or None.

    A vendor can send a lone surrogate, and the capture keeps it. A form body is UTF-8, which cannot encode it.
    The plan says so, and Proximo refuses the call with this sentence before it sends or records the write."""
    unsendable = sorted(str(k) for k, v in args.items() if echo.holds_lone_surrogate({k: v}))
    if not unsendable:
        return None
    return (f"capture {ref} cannot be written back: the value the vendor sent for "
            f"{', '.join(echo.said(k, 'name') for k in unsendable)} holds a lone surrogate (a character from "
            f"U+D800 to U+DFFF with no partner), and a form body is UTF-8, which has no bytes for it; nothing is "
            f"sent")


def _capture(ref: str, config: wire.Remote, ledger_config: Any) -> tuple:
    """The capture that `ref` names, read once, and the remote on which to restore it."""
    lines = read_log(ledger_config.ledger_log_path)
    entries = parse_lines(lines)
    entry = find_entry(entries, ref, ledger_config.ledger_log_path)
    if action_of(entry) != "undo_point":
        raise ProximoError(f"{ref} is not a capture: it is a {action_of(entry)} row ({entry.get('outcome')})")
    detail = entry.get("detail") or {}
    product = config.product
    captured_of = detail.get("product") or detail.get("plane")     # some captures use the key `plane`
    if captured_of and captured_of != product:
        raise ProximoError(f"capture {ref} is of {captured_of}, and the remote given is {product}")
    # A capture of a guest at one remote must never be written to the same path at another. The row and
    # the caller must name the same remote.
    captured_on, ran_on = (entry.get("site"), entry.get("remote")), (config.site, config.name)
    if captured_on[0] is None and ran_on != (None, None):
        # The row names no site (a row from before sites has `remote` alone, or neither), so no remote can claim it.
        raise ProximoError(f"capture {ref} was made before this Proximo had sites. It names no remote, "
                           "so it cannot be restored here. Its before-state is on the row.")
    if captured_on != ran_on:
        raise ProximoError(f"capture {ref} was made on a different remote; restore it through the "
                           "site and the remote that its row names")
    return lines, entries, entry, detail, product, ran_on


def _task_state(out: dict[str, Any]) -> str | None:
    """None if the task of the write landed or there is no task, else its state. A task that finished and failed
    landed nothing. A task that was only submitted, timed out or could not be polled can still land, so it is
    not "failed"."""
    task = out.get("task")
    if task is None or task.get("succeeded"):
        return None
    return ("failed" if task.get("finished")
            else "submitted" if not task.get("polls") and not task.get("poll_error")
            else "timed_out" if task.get("timed_out") else "unknown")


#: The shell door uses the same function for its exit code (`doors/shell.exit_of`), so a task end has one meaning.
task_state = _task_state


def _rollback(ref: str, entry: dict, detail: dict, lines: list[str], used_ledger_config: Any, config: wire.Remote,
              ledger_config: Any, ran_on: ledger_row.RanOn, confirm: bool, wait: int | None,
              product: str = "pve", entries: list[dict] | None = None) -> dict[str, Any]:
    """Restore a snapshot capture with the rollback of the vendor to that snapshot. A container command with
    snapshot=true makes such a capture, and so does the safety snapshot of a rollback (undo.toml [net]). It
    goes through `execute` as each write does: plan by default, armed to run, recorded, with the
    outcome of its task. Proximo builds the rollback path from the path of the row, and never takes it as
    written."""
    captured_path, name = subject(entry)[0] or "", str(detail.get("snapshot") or "")
    # The path comes from the row. The bound values must have the types of the vendor (an integer vmid), and the
    # filled template must equal that path exactly. So a trailing slash or an encoded node is refused, as the
    # consent exemption refuses them.
    try:
        cmd = engine.resolve(product, "POST", captured_path) if captured_path else None
        bound = arguments.coerce_args(cmd, arguments.bind(cmd, captured_path)) if cmd is not None else {}
    except ProximoError:
        cmd, bound = None, {}
    if (cmd is None or arguments.fill(cmd.path, bound) != captured_path or not cmd.net
            or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,39}", name)):
        raise ProximoError(f"capture {ref} names no container snapshot this door can roll back")
    method, _, template = cmd.net["rollback"].partition(" ")   # take it from the net of the command, not a literal
    path = arguments.fill(template, {**bound, "snapname": name})
    if detail.get("rollback") != f"{method} {path}":
        raise ProximoError(f"capture {ref}'s rollback path does not match its own target; refused")
    row = governance.table().get((product, method, template))
    if row is None or row.gate or row.excluded:
        raise ProximoError("the vendor's guest rollback is not served; nothing rolls back this capture")
    canonical = str(entry.get("entry_hash") or ref)
    shape = re.search(r"/(qemu|lxc)/(\d+)/snapshot/", path)
    guest = (shape.group(1), shape.group(2), name) if shape else None
    harm = "rolling the guest back to it again would discard the work done on it since"
    with _receipted(row, ledger_config, path, ran_on, canonical):
        _refuse_a_second(entries or [], canonical, ref, "rolled back to", harm, path, guest)
    try:
        _verify(used_ledger_config, lines)
    except ProximoError as exc:
        ledger_row.write(ledger_config, "refuse", row, outcome="refused",
                       detail={"reason": str(exc), "needs": "prove", "restores": ref}, called=path, ran_on=ran_on)
        raise
    product_config = config
    answer = {"restores": ref, "captured": entry.get("ts"), "snapshot": name, "path": path}
    # The rollback of the vendor leaves the guest stopped. So start it again only if the capture says that it
    # ran when Proximo took the net. A stopped guest stays stopped. An unknown state starts nothing, and the
    # plan says so.
    running = detail.get("running")
    args: dict[str, Any] = {"start": True} if "start" in row.params and running is True else {}
    node = detail.get("node")
    if isinstance(node, str) and "node" in row.params and "node" not in arguments.placeholders(row.path):
        args["node"] = node                                  # send the node hint of the caller again
    if not confirm:
        planned = planner.plan(row, args, path, config=product_config, ledger_config=ledger_config)
        answer["undo_notes"] = _rollback_notes(row, running, (planned.get("safety_net") or {}).get("taken"))
        return {**planned, "status": "plan", **answer}
    with contextlib.ExitStack() as held:
        with _receipted(row, ledger_config, path, ran_on, canonical):
            held.enter_context(_once_lock(used_ledger_config, canonical))
            # Check again on the log as it is now, and roll back inside the same lock. Then two undos that race
            # cannot both roll the guest back.
            _refuse_a_second(parse_lines(read_log(used_ledger_config.ledger_log_path)), canonical, ref,
                             "rolled back to",
                             harm, path, guest)
        out = engine.execute(row, args, config=product_config, path=path, ledger_config=ledger_config, wait=wait,
                             restores=canonical)
    answer["undo_notes"] = _rollback_notes(row, running, (out.get("undo") or {}).get("captured"))
    state = _task_state(out)
    return {**out, **answer, **({"status": state} if state else {})}


def _rollback_notes(row: Row, running: Any, net_taken: Any) -> list[str]:
    """The notes that the plan of a restore adds to the plan of an ordinary write. The sentence about the net
    comes from the same value as the plan (`safety_net.taken`), not from the row alone."""
    notes = []
    if "start" in row.params and running is not True:
        notes.append("the guest was stopped when the capture was taken: it stays stopped after this rollback"
                     if running is False else
                     "the guest's run state was not known when the capture was taken: nothing is started, and the "
                     "guest stays stopped if the rollback leaves it so")
    if row.net and net_taken is True:
        notes.append("this rollback takes its own safety snapshot first, like any rollback here (see `also` and "
                     "`safety_net`), so undoing a container command takes a further net")
    elif row.net:
        notes.append("this rollback takes no safety snapshot of its own; `safety_net` says why")
    return notes


def _delete_back(ref: str, entry: dict, entries: list[dict], lines: list[str], used_ledger_config: Any,
                 config: wire.Remote,
                 ledger_config: Any, product: str, published: str, captured_path: str, ran_on: ledger_row.RanOn,
                 confirm: bool, wait: int | None) -> dict[str, Any]:
    """Restore an absent capture (a create whose read failed, undo.toml) with the DELETE that the vendor
    publishes at the same path. It goes through `execute` as each write does: plan by default, armed to
    run, recorded with `restores`, with a capture of the record as it is now.

    It deletes only if the create landed. A failed read does not prove that the record was absent, but the
    create that landed does, because the vendor refuses a duplicate. The final row of the create must say `ok`
    or `accepted` (a 2xx whose body could not be read, so it ran). Else it deletes nothing."""
    table = governance.table()
    row = table.get((product, "DELETE", published))
    if row is None or row.excluded or row.gate:
        raise ProximoError(f"{product} publishes no DELETE {published} this door serves; nothing puts back the absence "
                           f"captured on receipt {ref}")
    landed = _landed(entries, entry)
    # `accepted`: the vendor answered 2xx and its body could not be read. The create ran, and its path is on the
    # capture, so build its DELETE as for `ok`.
    if landed not in ("ok", "accepted"):
        raise ProximoError(f"the create captured on {ref} did not land ({landed}); a record the vendor did not make "
                           f"is not deleted")
    # Run once. The capture stays on the chain after the DELETE. A second `undo` would delete a record that was
    # made at that path later.
    canonical = str(entry.get("entry_hash") or ref)
    harm = f"a second delete would remove a record made at {captured_path} since"
    with _receipted(row, ledger_config, captured_path, ran_on, canonical):
        _refuse_a_second(entries, canonical, ref, "put back", harm)
    try:
        _verify(used_ledger_config, lines)
    except ProximoError as exc:
        ledger_row.write(ledger_config, "refuse", row, outcome="refused",
                       detail={"reason": str(exc), "needs": "prove", "restores": ref}, called=captured_path,
                       ran_on=ran_on)
        raise
    product_config = config
    answer = {"restores": ref, "captured": entry.get("ts"), "removes": captured_path}
    planned = planner.plan(row, {}, captured_path, config=product_config, ledger_config=ledger_config)
    if not confirm:
        return {**planned, "status": "plan", **answer}
    # A token record has the digest of the vendor (PBS, PDM) and its DELETE accepts one, so the approved plan
    # has it in its arguments. A delete without it would have another consent id. So plan again and act on that
    # plan.
    shown = planned.get("arguments")
    args = {"digest": shown["digest"]} if isinstance(shown, dict) and isinstance(shown.get("digest"), str) else {}
    with contextlib.ExitStack() as held:
        with _receipted(row, ledger_config, captured_path, ran_on, canonical):
            held.enter_context(_once_lock(used_ledger_config, canonical))
            _refuse_a_second(parse_lines(read_log(used_ledger_config.ledger_log_path)), canonical, ref, "put back",
                             harm)
        out = engine.execute(row, args, config=product_config, path=captured_path, ledger_config=ledger_config,
                             wait=wait,
                             restores=canonical)
    state = _task_state(out)
    return {**out, **answer, **({"status": state} if state else {})}


def _same_capture(recorded: Any, canonical: str) -> bool:
    """True if a `restores` value in the ledger names this capture. The id is the hash of the row, and each
    prefix of 8 or more characters names it (the doors print 12). It compares the resolved hash, not the text
    that the caller typed."""
    return isinstance(recorded, str) and len(recorded) >= 8 and canonical.startswith(recorded)


@contextlib.contextmanager
def _receipted(row: Row, ledger_config: Any, called: str, ran_on: ledger_row.RanOn, canonical: str):
    """If the once-check or the undo lock refuses, write a `refuse` row that names the capture, as each refusal
    does. `execute` records the refusals of the rollback."""
    try:
        yield
    except ProximoError as exc:
        ledger_row.write(ledger_config, "refuse", row, outcome="refused",
                       detail={"reason": str(exc), "needs": "undo", "restores": canonical}, called=called,
                       ran_on=ran_on)
        raise


UNDO_LOCK_WAIT = 30          # seconds that a restore waits for another restore of the same capture


def _attempts(entries: list[dict], canonical: str, guest: tuple[str, str, str] | None = None) -> list[dict[str, Any]]:
    """Each attempt in the ledger to roll back to this capture, with its state:
    - `done`: it landed (the call answered ok, or its task finished OK).
    - `failed`: it did not land, for sure (the request never reached the vendor, the vendor refused it, or its
      task finished with an error).
    - `unknown`: it may have landed. Examples are these:
      - an EXECUTING row with no final row after a crash
      - an error after the request went out with no answer
      - a task that timed out or whose end nobody saw

    `done` and `unknown` close the capture, because a second rollback could discard work again.

    An attempt is an `undo` of the capture (its rows have `restores`) or a direct rollback to its safety
    snapshot. `guest` is kind, vmid and snapshot name: the name is unique, and the guest is the same on each
    product and node path. A final row closes only an attempt of its own kind: the same `restores` (none for a
    direct one) and the same intent. An error row gives `failed` only if `delivery` is `answered` or
    `never-sent`. A row without `delivery` gives `unknown`."""
    tasks = {(e.get("detail") or {}).get("upid"): e.get("outcome") for e in entries if action_of(e) == "task"}
    attempts: list[dict[str, Any]] = []
    direct_path = re.compile(rf"/{guest[0]}/{guest[1]}/snapshot/{re.escape(guest[2])}/rollback$") if guest else None

    def kind(e: dict[str, Any], d: dict[str, Any]) -> tuple[bool, Any]:
        restores = d.get("restores")
        mine = _same_capture(restores, canonical)
        direct = not restores and direct_path is not None and bool(direct_path.search(subject(e)[0] or ""))
        return mine or direct, (restores if mine else None)

    for e in entries:
        d = e.get("detail") or {}
        if action_of(e) not in ("execute", "error"):
            continue
        counts, restores = kind(e, d)
        if not counts:
            continue
        key = (d.get("intent"), restores)
        if action_of(e) == "execute" and e.get("outcome") == EXECUTING:
            attempts.append({"ts": e.get("ts"), "key": key, "state": "unknown", "upid": None, "closed": False})
            continue
        open_ = next((a for a in reversed(attempts) if a["key"] == key and not a["closed"]), None)
        if open_ is None:
            continue
        if action_of(e) == "error":
            provably = d.get("delivery") in ("answered", "never-sent")
            open_.update(state="failed" if provably else "unknown", closed=True)
        elif e.get("outcome") == "ok":
            open_.update(state="done", closed=True)
        elif e.get("outcome") == "submitted":
            open_.update(upid=d.get("upid"), closed=True)
    for a in attempts:
        if a["upid"] is not None:
            outcome = tasks.get(a["upid"])
            a["state"] = "done" if outcome == "finished" else "failed" if outcome == "failed" else "unknown"
    return attempts


def _refuse_a_second(entries: list[dict], canonical: str, ref: str, verb: str, harm: str,
                     captured_path: str | None = None, guest: tuple[str, str, str] | None = None) -> None:
    """Refuse if this capture was restored or may have been. `unknown` counts as done, which is the safe side.
    The ledger cannot open the capture again, so the refusal tells the operator to roll back to the safety
    snapshot directly. That rollback counts too."""
    attempts = _attempts(entries, canonical, guest)
    done = next((a for a in attempts if a["state"] == "done"), None)
    if done is not None:
        raise ProximoError(f"capture {ref} was already {verb} on {done['ts']}; {harm}")
    unknown = next((a for a in attempts if a["state"] == "unknown"), None)
    if unknown is not None:
        raise ProximoError(
            f"a restore of capture {ref} was started on {unknown['ts']} and the ledger does not show how it "
            f"ended (the process may have died, or its task was not seen to finish), so it may have landed: "
            f"{harm}. `undo` stays closed for this capture. Read the guest and the vendor's task log"
            + (f" (task {unknown['upid']})" if unknown["upid"] else "")
            + (f"; if the rollback did not land, roll back yourself with proximo_call POST {captured_path} (it takes "
               "its own safety snapshot first, and a rollback to this capture's snapshot closes the capture too)"
               if captured_path else ""))


@contextlib.contextmanager
def _once_lock(ledger_config: Any, canonical: str):
    """An exclusive lock for one capture, held across the once-check and the rollback. Without it, two undos
    that race (with no consent or advisory consent) could both pass the check and roll the guest back. Undos of
    other captures continue. The lock files are in a directory beside the ledger, refused if it is a symlink.
    The wait has a limit, and then Proximo refuses with a sentence."""
    if not re.fullmatch(r"[0-9a-f]{8,64}", canonical):
        raise ProximoError("the capture's id is not a ledger hash; nothing is restored")
    directory = os.path.join(os.path.dirname(ledger_config.ledger_log_path) or ".", ".proximo-undo")
    try:
        if os.path.islink(directory):
            raise OSError("refusing to use a symlinked undo lock directory")
        os.makedirs(directory, mode=0o700, exist_ok=True)
        st = os.lstat(directory)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or st.st_mode & 0o022:
            raise OSError("refusing to use an undo lock directory that is not ours alone")
        fd = os.open(os.path.join(directory, f"{canonical}.lock"), os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    except OSError as exc:
        raise ProximoError(f"the undo lock beside the ledger could not be opened ({type(exc).__name__}); "
                           "nothing is restored") from exc
    try:
        deadline = time.monotonic() + UNDO_LOCK_WAIT
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise ProximoError("another restore of this capture is still running; nothing was done. "
                                       "Try again when it has finished") from None
                time.sleep(0.05)
        yield
    finally:
        os.close(fd)


def _landed(entries: list[dict], capture: dict) -> str:
    """How the captured change ended: the outcome of the final row (`execute` or `error`) that names this
    capture in `capture`, or why there is none. It does not pair by intent, because an intent is the path alone:
    a later write at the same path would read as the landing of this create. A row without the name is not a
    landing."""
    ref = str(capture.get("entry_hash", ""))[:12]
    for e in entries:
        if (action_of(e) in ("execute", "error") and e.get("outcome") != EXECUTING
                and (e.get("detail") or {}).get("capture") == ref):
            return str(e.get("outcome"))
    return "no terminal row names this capture: not seen to finish"


def _verify(ledger_config: Any, lines: list[str]) -> None:
    """Verify the live chain with the key of the ledger, on the lines already read. It does not use
    `verify_chain`, which trusts the algorithm that each row declares, so an attacker could rewrite a keyed
    ledger as unkeyed. A missing key is a refusal, because the same forgery would read as a clean unkeyed
    chain."""
    try:
        key = ledger_key(ledger_config)
    except (OSError, ValueError) as exc:
        raise ProximoError(f"the ledger key could not be read ({type(exc).__name__}); the chain cannot be judged "
                           f"and nothing is restored") from exc
    if key is None and any(line.strip() for line in lines):
        raise ProximoError("the ledger is configured keyed and no key is readable (gone, or not yet minted); a chain "
                           "that cannot be judged under its key is not evidence and nothing is restored")
    v = verify_lines(lines, key)
    if not v.ok:
        raise ProximoError(f"the ledger's chain is broken at {v.broken_at} ({v.reason}); a before-state on a "
                           f"broken chain is not evidence and nothing is restored")


_delete_shape = target_state.delete_shape


def _withheld(value: Any) -> bool:
    return bool(_REDACTED.search(json.dumps(value, default=str)))


def _args(put: Row, before: dict, current: dict, added_by_mutation: set[str],
          withheld_now: AbstractSet[str] = frozenset()) -> dict[str, Any]:
    """The arguments of the write:
    - each captured key that the write publishes, that the receipt did not hide, and that differs from the
      record now
    - the keys that the captured change added, on the delete list
    - the lock from the record now
    - each required parameter with its captured value

    It compares the values as strings, as PLAN does. `skipped` says why a key is not written. `differs_unwritten`
    lists those that differ from the record now, so a noop never reads as "nothing changed"."""
    args: dict[str, Any] = {}
    skipped: dict[str, str] = {}
    for key, value in before.items():
        if key in _CONTROLS:
            if key != "digest":
                skipped[key] = "a write control in the capture, not state"
        elif value is None:
            skipped[key] = "the capture holds no value for it"
        elif _withheld(value):
            skipped[key] = WITHHELD
        elif not arguments.published_name(put, key):
            skipped[key] = UNPUBLISHED
        elif key not in current or str(current[key]) != str(value):
            args[key] = value
    restored = sorted(args)
    for key, spec in put.params.items():
        if (not spec.get("optional") and key not in args and key not in arguments.placeholders(put.path)
                and key in before and not _withheld(before[key])):
            args[key] = before[key]
    shape = _delete_shape(put)
    deleted: list[str] = []
    for key in current:
        if key in _CONTROLS or key in before:
            continue
        if not arguments.published_name(put, key):
            skipped[key] = f"added since the capture; {UNPUBLISHED}"
        elif key not in added_by_mutation:
            skipped[key] = NOT_BY_THE_MUTATION
        elif shape is None:
            skipped[key] = "added since the capture; the write publishes no delete list"
        else:
            deleted.append(key)
    # The read removes a credential that the record holds now and names it in `withheld`. The comparison cannot
    # see it, so name it here. This door never removes a credential, because it would have to guess the write.
    for key in sorted(withheld_now):
        if key not in before and key not in skipped:
            skipped[key] = "withheld by the read now (a credential the mutation set); not removed"
    deleted.sort()
    if deleted:
        args["delete"] = deleted if shape == "array" else ",".join(deleted)
    if "digest" in put.params and "digest" in current:
        args["digest"] = current["digest"]
    # A hidden name is never in `current`, so it is listed: Proximo cannot tell if it changed.
    differs = sorted(k for k in skipped if k not in _CONTROLS
                     and (k not in before or k not in current or str(before[k]) != str(current[k])))
    return {"args": args, "restored": restored, "deleted": deleted, "skipped": skipped, "differs_unwritten": differs}
