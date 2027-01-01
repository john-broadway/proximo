"""The reach grant, made observable.

The reach grant is what each opt-in lane of `gates._LANES` allows:
- the guest-agent lane, the container shell lane, the node shell lane and the download lane have a switch
- the two lanes that name guests also have an allowlist (`PROXIMO_CT_ALLOWLIST`, `PROXIMO_AGENT_ALLOWLIST`)

A Proxmox ACL cannot scope `pct exec` over ssh, because no PVE privilege covers it. The shell lane is the
only perimeter there. To widen the grant is the most consequential change that the system allows. The
grant is in the environment, so only a ledger row keeps a durable record of a change to it.

At the start of each door, `greet` parses the grant with the parser of the spine. It compares the grant
with the last `reach_grant` row for that door. Each door has its own rows, so that two deployments with
different environments do not hide behind each other. `greet` writes a row when the grant changes:
- `first`
- `first_with_history`
- `widened`: an id or `*` appears, or a lane is switched on
- `narrowed`
An unchanged start writes nothing, so that each row means a change. A row holds the ids, the lane
switches and the store of each allowlist (`settings.source`, in words). It holds no path, no host and no
value of another key. The `proximo-shell` door has no start. It greets before each call that changes
something: a non-GET or an undo with `--confirm` and without `--plan`. A plan greets nobody.

Two kinds of "cannot prove" get different treatment:
- `greet` cannot read the ledger or cannot write the row. The grant cannot be on the chain. With a lane
  open, the door refuses to start (rc 3). With each lane closed, it starts and says so on stderr.
- The chain does not verify (a torn line, a forged row, a pin that the chain does not hold). The engine
  still writes rows for changes on such a chain, because it does not verify before a write. A refusal of
  the door only stops the box, with no verb to repair it. So the door starts and compares with the last
  parseable row for its door. It writes the row with the outcome `unproven` and the reason, and says so on
  stderr. `doctor` reports incomplete.
To repair the chain, use `proximo_ledger_verify` to find the broken row. Then move the log aside by hand.
That keeps the log as evidence and starts a new chain. The next start then records `first_with_history`.

A wiped or rolled back ledger must not give a clean `first`:
- `greet` reads the baseline with the pin of the operator (`PROXIMO_LEDGER_EXPECTED_HEAD`, a row that the
  chain must hold, as `proximo_ledger_verify` takes it).
- It follows a sealed rotation archive when the live log holds no row for the door.
- Without a reach row, a box with history gets `first_with_history`. History is an archive, a ledger key
  or a log with rows. With a lane open, that row is `unproven`. It then is the baseline.
- A `not_compared` row is never a baseline.

Limits:
- `greet` runs at the start of a door, so a change of the environment shows at the next restart.
- The ssh target also changes the reach (the same ids on a different host). A row holds ids only, so it
  does not record a new ssh target.
- A door that starts for the first time records `first`. It does not compare with the grant of another door.
- `greet` follows only the newest rotation archive.
- Concurrent starts wait on a lock file beside the ledger and read the baseline again under it. So one
  change gives one row.
"""
from __future__ import annotations

import fcntl
import os
import sys
from dataclasses import dataclass, field
from typing import Any

from proximo.core import gates
from proximo.core.ledger import (
    LedgerConfig,
    action_of,
    door_name,
    find_rotation_archive,
    ledger_key,
    looks_like_head,
    parse_lines,
    read_log,
    verify_chain,
    verify_lines,
)
from proximo.core.ledger_open import open_ledger
from proximo.core.principal import ledger_principal
from proximo.errors import ProximoError
from proximo.operator import settings

ACTION = "reach_grant"
PART = "reach"
PIN_ENV = "PROXIMO_LEDGER_EXPECTED_HEAD"

#: The advisory doctor flags of this module (`doctor._ADVISORY`): they do not change the exit code.
#: A flag that starts with "reach:" (a baseline that is not proven) is not advisory: the report is incomplete.
ADVISORY = ("the reach grant",)

Moved = dict[str, list[str]]


def _lane_of(entries: frozenset[str], allow_all: bool, garbled: bool, enabled: bool,
             *, allowlisted: bool = True) -> dict[str, Any]:
    ids = ["*"] if allow_all else sorted(entries, key=_id_key)
    grants = enabled and (not allowlisted or (bool(ids) and not garbled))   # an open lane can grant nothing
    return {"enabled": enabled, "ids": ids, "garbled": garbled, "grants": grants}


def _id_key(c: str) -> tuple[int, int, str]:
    return (0, int(c), c) if c.isdigit() else (1, 0, c)


def current() -> dict[str, dict[str, Any]]:
    """The grant of this process, for each opt-in lane: its switch, and its ids when it has an allowlist. A
    lane with no allowlist has only its switch. It uses the lane table and the parser of the spine, so that no
    second list can differ."""
    out = {}
    for lane, (enable, allow, *_rest) in gates._LANES.items():
        enabled = settings.is_true(enable)
        if allow is None:
            out[lane] = _lane_of(frozenset(), False, False, enabled, allowlisted=False)
        else:
            entries, allow_all, garbled = settings.parse_allowlist(os.environ.get(allow))
            out[lane] = _lane_of(entries, allow_all, garbled, enabled)
    return out


def _open_lanes(grant: dict[str, dict[str, Any]]) -> list[str]:
    return [lane for lane, g in grant.items() if g["enabled"]]


def diff(prev: dict[str, Any], cur: dict[str, dict[str, Any]]) -> tuple[str, Moved, Moved]:
    """(change, added, removed) from a recorded grant to the current grant. `*` includes each id. When `*`
    appears, only `*` is added. When `*` leaves, only `*` is removed, and the ids that replace it are not
    added. A lane that is switched on adds "enabled". Any addition makes the change `widened`."""
    added: Moved = {}
    removed: Moved = {}
    for lane, now in cur.items():
        was = prev.get(lane) or {"enabled": False, "ids": []}
        a: list[str] = []
        r: list[str] = []
        was_ids, now_ids = set(was.get("ids") or ()), set(now["ids"])
        if "*" in now_ids:
            a += [] if "*" in was_ids else ["*"]
        elif "*" in was_ids:
            r += ["*"]
        else:
            a += sorted(now_ids - was_ids, key=_id_key)
            r += sorted(was_ids - now_ids, key=_id_key)
        if now["enabled"] and not was.get("enabled"):
            a.append("enabled")
        if was.get("enabled") and not now["enabled"]:
            r.append("enabled")
        if a:
            added[lane] = a
        if r:
            removed[lane] = r
    return ("widened" if added else "narrowed" if removed else "unchanged"), added, removed


def _sources() -> dict[str, str]:
    return {lane: settings.source(allow) for lane, (_e, allow, *_r) in gates._LANES.items() if allow}


@dataclass
class Baseline:
    """What the ledger says about the grant.
    - `status`: `ok` (read and verified), `unverified` (the chain does not verify) or `unreadable`. `why`
      gives the reason.
    - `doors`: the last grant row for each door. The live log comes before the newest rotation archive.
    - `last`: the newest grant row, or None.
    - `any_reach`: whether a reach row exists.
    - `history`: whether the box held anything before this read."""
    status: str = "ok"
    why: str = ""
    doors: dict[str, dict] = field(default_factory=dict)
    last: dict | None = None
    any_reach: bool = False
    history: bool = False


def _pin() -> tuple[str | None, str]:
    raw = os.environ.get(PIN_ENV, "").strip().lower()
    if not raw:
        return None, ""
    return (raw, "") if looks_like_head(raw) else (None, f"{PIN_ENV} is not a 64-char hex head")


def _grant_rows(lines: list[str]) -> list[dict]:
    out = []
    for entry in parse_lines(lines):
        d = entry.get("detail") or {}
        if action_of(entry) == ACTION and isinstance(d.get("lanes"), dict):
            out.append(entry)
    return out


def baseline(ledger_config: Any, *, history: bool = False) -> Baseline:
    """Read the history of the grant from the ledger and verify what it reads. It never writes."""
    b = Baseline(history=history)
    try:
        lines = read_log(ledger_config.ledger_log_path)
    except ProximoError:
        lines = []                                  # no ledger yet
    except OSError as exc:
        return Baseline("unreadable", f"the ledger cannot be read ({type(exc).__name__})", history=history)
    try:
        key = ledger_key(ledger_config)
    except (OSError, ValueError) as exc:
        return Baseline("unreadable", f"the ledger key cannot be read ({type(exc).__name__})", history=history)
    pin, bad_pin = _pin()
    if bad_pin:
        b.status, b.why = "unverified", bad_pin
    elif key is None and any(x.strip() for x in lines):
        b.status, b.why = "unverified", "the ledger key is missing"
    else:
        v = verify_lines(lines, key, pinned_row=pin)
        if not v.ok:
            b.status, b.why = "unverified", f"the ledger's chain does not verify ({v.reason})"
    groups = [_grant_rows(lines)]
    archive = find_rotation_archive(ledger_config.ledger_log_path)
    if archive:
        b.history = True
        try:
            arows = read_log(archive)
            if b.status == "ok" and not verify_chain(archive, key).ok:
                b.status, b.why = "unverified", "the newest sealed archive's chain does not verify"
            groups.append(_grant_rows(arows))
        except (ProximoError, OSError):
            b.status, b.why = "unverified", "the newest sealed archive cannot be read"
    b.history = b.history or any(x.strip() for x in lines if ACTION not in x)
    for rows in reversed(groups):                   # archive first, so the live log's rows win
        for entry in rows:
            if entry["detail"].get("change") != "not_compared":
                # A row can name the door under the key `face`, or by a different name of the same door.
                # `door_name` gives the current name.
                b.doors[door_name(str(entry["detail"].get("door", entry["detail"].get("face"))))] = entry
    b.any_reach = any(groups)
    b.last = next((e for rows in groups for e in reversed(rows)), None)
    return b


def _lock(path: str):
    """Open and lock the reach lock file beside the ledger. `record` holds the flock of the log, so a second
    flock on the log from here would deadlock. `O_NOFOLLOW` applies, as for the other locks of the ledger."""
    f = open(path + ".reach.lock", "a+", encoding="utf-8",   # noqa: SIM115 -- closed by the caller's with
             opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW, 0o600))
    fcntl.flock(f.fileno(), fcntl.LOCK_EX)
    return f


def _history_before(ledger_config: Any) -> bool:
    """Whether the box holds a ledger or its key. Call it before `open_ledger`, which can create them."""
    key_path = os.path.expanduser(
        ledger_config.ledger_key_path or os.path.join(os.path.dirname(ledger_config.ledger_log_path) or ".",
                                                           "audit.key"))
    try:
        return os.path.exists(key_path) or os.path.getsize(ledger_config.ledger_log_path) > 0
    except OSError:
        return False


def greet(prog: str, door: str) -> bool:
    """Compare the grant with the last row for this door. Write a row if the grant changed. True: the door
    can start. False: the door must refuse (rc 3), because the grant cannot go on the chain and a lane is
    open."""
    cur = current()
    ledger_config = LedgerConfig.from_environment()
    history = _history_before(ledger_config)
    try:
        led = open_ledger(ledger_config)
    except (OSError, RuntimeError, ValueError) as exc:
        return _say_cannot_compare(prog, cur, f"the ledger cannot be opened ({type(exc).__name__})")
    try:
        lock = _lock(ledger_config.ledger_log_path)
    except OSError as exc:
        return _say_cannot_compare(prog, cur, f"the reach lock cannot be taken ({type(exc).__name__})")
    with lock:
        b = baseline(ledger_config, history=history)            # read under the lock: one change gives one row
        if b.status == "unreadable":
            return _say_cannot_compare(prog, cur, b.why)
        detail: dict[str, Any] = {"door": door, "lanes": cur, "source": _sources()}
        prev = b.doors.get(door)
        unproven = b.status == "unverified"
        if prev is not None:
            change, added, removed = diff(prev["detail"]["lanes"], cur)
            if change == "unchanged":
                if unproven:
                    _say_unproven(prog, b.why, cur)
                return True
            detail |= {"change": change, "added": added, "removed": removed,
                       "previous": str(prev["entry_hash"])[:12]}
        elif unproven and not b.any_reach:
            detail |= {"change": "not_compared", "reason": b.why}
        elif not b.any_reach and b.history:
            detail |= {"change": "first_with_history", "added": {}, "removed": {},
                       "reason": "no reach row, but the box already held a ledger, its key or an archive"}
            unproven = unproven or bool(_open_lanes(cur))
        else:
            detail |= {"change": "first", "added": {}, "removed": {}}
        if unproven:
            detail["reason"] = b.why or detail.get("reason", "")
        try:
            led.record(ACTION, part=PART, outcome="unproven" if unproven else "ok", detail=detail,
                       principal=ledger_principal())
        except (OSError, RuntimeError, ValueError) as exc:
            return _say_cannot_compare(prog, cur, f"the row could not be written ({type(exc).__name__})")
        if unproven:
            _say_unproven(prog, detail.get("reason", ""), cur)
    return True


def _say_unproven(prog: str, why: str, cur: dict[str, dict[str, Any]]) -> None:
    opened = _open_lanes(cur)
    print(f"{prog}: the reach grant is not proven ({why}); the door starts"
          + (f" with the {', '.join(opened)} lane(s) open" if opened else "")
          + ". Run `proximo-shell doctor`; `proximo_ledger_verify` names a broken row, and moving the ledger aside by "
            "hand archives it as evidence and starts a fresh chain.", file=sys.stderr)


def _say_cannot_compare(prog: str, cur: dict[str, dict[str, Any]], why: str) -> bool:
    """The grant cannot go on the chain. Refuse when a lane is open."""
    opened = _open_lanes(cur)
    nothing = [lane for lane in opened if not cur[lane]["grants"]]
    print(f"{prog}: the reach grant could not be compared with the ledger ({why})"
          + (f"; the {', '.join(opened)} lane(s) are open"
             + (f" ({', '.join(nothing)} grant(s) nothing)" if nothing else "")
             + ", so this door refuses to start. Repair the ledger (`proximo-shell doctor` says what is wrong) "
               "or close the lane" if opened else "; every lane is closed, so the door starts"), file=sys.stderr)
    return not opened


# ---- doctor's reach section ---------------------------------------------------------------------

def _summary(entry: dict[str, Any]) -> dict[str, Any]:
    d = entry["detail"]
    return {"ts": entry.get("ts"), "id": str(entry.get("entry_hash", ""))[:12], "change": d.get("change"),
            "door": door_name(str(d.get("door", d.get("face")))), "outcome": entry.get("outcome"),
            "added": d.get("added", {}),
            "removed": d.get("removed", {})}


def report(ledger_config: Any, flags: list[str]) -> dict[str, Any]:
    """Doctor's reach section:
    - the grant for each lane, with the store of its allowlist
    - the last change in the ledger, for all doors and for each door
    - whether a door has recorded the current grant
    It verifies the baseline and never opens the ledger to write. A baseline that it cannot prove or read
    gives a "reach:" flag, and the report is incomplete. The other flags are advisory."""
    cur = current()
    src = _sources()
    b = baseline(ledger_config)
    section: dict[str, Any] = {
        "lanes": {lane: {**g, **({"source": src[lane]} if lane in src else {})} for lane, g in cur.items()},
        "last_change": _summary(b.last) if b.last else None,
        "doors": {f: _summary(e) for f, e in sorted(b.doors.items())}}
    matches = any(diff(e["detail"]["lanes"], cur)[0] == "unchanged" for e in b.doors.values())
    section["recorded_matches_current"] = matches
    opened = _open_lanes(cur)
    if b.status != "ok":
        flags.append(f"reach: the grant's record cannot be proven ({b.why}); "
                     + ("a widening cannot be told from the chain" if b.status == "unreadable" else
                        "rows read are unverified evidence, and `proximo_ledger_verify` names the break"))
    if b.last and b.last["detail"].get("change") == "first_with_history":
        flags.append("the reach grant was first recorded on a box that already held a ledger or its key: a wiped "
                     "or replaced ledger looks like this too; verify the chain and any archive beside it")
    if opened and not matches:
        if b.last is None:
            flags.append("the reach grant has not been recorded by any door start yet; the next start records it")
        else:
            _c, added, removed = diff(b.last["detail"]["lanes"], cur)
            flags.append(f"the reach grant differs from the last one a door recorded (added {added or 'nothing'}, "
                         f"removed {removed or 'nothing'}); the next door start records it")
    for lane in opened:
        if not cur[lane]["grants"]:
            flags.append(f"the reach grant: the {lane} lane is switched on and grants nothing (empty or garbled "
                         "allowlist)")
    return section
