"""The wait for a Proxmox task (a UPID) to end and for a command in a guest to exit.

`execute` gives this module a call that started a task or a guest exec. It polls the status read of the vendor
and says how the wait ended: the exit status of the task, a timeout or not known. It reads its own clock and
sleep (`_CLOCK`, `_SLEEP`) at run time. It writes its rows with `ledger_row.write`. It reads the table
and the taint mark from `governance` at run time, so a test that replaces one there still reaches it.
"""
from __future__ import annotations

import re
import time
from collections.abc import Callable
from typing import Any

from proximo import echo
from proximo.core import arguments, envelope, governance, ledger_row
from proximo.core.row import Row
from proximo.errors import ProximoError
from proximo.secret_file import redact
from proximo.vendor.wire_error import wire_error

# ---- The wait for a task -------------------------------------------------------------------------
#
# A failed or timed-out task is a result, never an exception. A real API error from the poll still comes up.
# `succeeded` fails closed: a stopped task is a success only if its exitstatus is "OK" or the exact `WARNINGS: <n>`
# of the vendor. The sleep and the clock are module attributes, so a test can run a long wait without waiting.
_SLEEP = time.sleep
_CLOCK = time.monotonic
TASK_INTERVAL = 2
TASK_WAIT_MAX = 600
# The UPID shape that each product gives (PDM puts `pve:<remote>!` before it for a remote). A change whose answer
# matches has a task. The UPID goes back into a URL path, so a slash or a percent sign in it means no task to poll.
# PBS writes `:` and `/` in a worker id as `\x3a` and `\x2f`, and the pattern accepts those.
UPID_RE = re.compile(r"^(?:[a-z]{2,10}:[A-Za-z0-9._-]{1,60}!)?UPID:(?:[A-Za-z0-9@!:._-]|\\x[0-9a-f]{2}){1,220}\Z")


def looks_like_upid(data: Any) -> bool:
    """True if an answer says that it is a task id, whatever its shape: the work is submitted, not done."""
    return isinstance(data, str) and (data.startswith("UPID:") or "!UPID:" in data[:80])


def upid_node(upid: Any) -> str | None:
    """The node a UPID names (its second field), or None for anything that is not a UPID."""
    if not isinstance(upid, str) or not UPID_RE.match(upid):
        return None
    # Start at `UPID:`. The `pve:<remote>!` prefix of PDM comes before it, and the `!` of a token
    # (`root@pam!proximo`) comes after it, so a split on `!` is wrong.
    fields = upid[upid.index("UPID:"):].split(":")
    return fields[1] if len(fields) > 2 and fields[1] else None


_WARNINGS = re.compile(r"WARNINGS: ([0-9]{1,9})", re.ASCII)


def poll_task(fetch_status: Callable[[], Any], *, timeout: int, interval: int = TASK_INTERVAL) -> dict[str, Any]:
    """Poll `fetch_status()` until the task ends (`status == "stopped"`) or `timeout` seconds pass. One poll after
    the deadline is the last. It returns `{finished, succeeded, status, exitstatus, timed_out, polls}`."""
    deadline = _CLOCK() + timeout
    polls = 0
    while True:
        st = fetch_status() or {}
        polls += 1
        if st.get("status") == "stopped":
            exit_ = st.get("exitstatus")
            # A task that ends in warnings completed: a Debian 13 container ends each start with "WARNINGS: 1"
            # and runs. Only the exact words of the vendor with a number count, and the count goes with the exit
            # text.
            warned = _WARNINGS.fullmatch(exit_) if isinstance(exit_, str) else None
            return {"finished": True, "succeeded": exit_ == "OK" or warned is not None, "status": "stopped",
                    "exitstatus": exit_, "timed_out": False, "polls": polls,
                    **({"warnings": int(warned.group(1))} if warned else {})}
        if _CLOCK() >= deadline:
            return {"finished": False, "succeeded": False, "status": st.get("status"),
                    "exitstatus": st.get("exitstatus"), "timed_out": True, "polls": polls}
        _SLEEP(interval)


def _wait_for_task(client: Any, row: Row, called: str, upid: str, wait: int, ledger_config: Any, intent: str,
             ran_on: ledger_row.RanOn) -> dict[str, Any]:
    """The wait on an answer with a task, and its one receipt. The poll is the read-back of the change, as for
    UNDO: through the client that is built, not governed, scoped or rated again, because the operator allowed the
    change. It does not poll an id that says UPID but has another shape. A failed poll gets a row with the status
    of the vendor and the id. The answer keeps the id, because a caller that loses it can send the work twice."""
    unwaited = {"upid": upid, "finished": False, "succeeded": False, "status": None, "exitstatus": None,
                "timed_out": False, "polls": 0, "seconds": 0}
    if not upid_node(upid):
        return {**unwaited, "why": "the id is not a UPID shape; not polled"}
    # Take the node from the UPID, never from the path, because the task of a cluster call runs where the vendor
    # says. Take the PDM remote from the path that the operator allowed.
    status_path = arguments.fill(row.task_status or "",
                              {**arguments.bind(row, called), "node": upid_node(upid), "upid": upid})
    polls = [0]
    last: dict[str, Any] = {}
    t0 = _CLOCK()

    def fetch():
        polls[0] += 1
        st = client.call("GET", status_path, {})
        if isinstance(st, dict):
            last.update(st)
        return st

    try:
        task = _wait_on_status(status_path, fetch, upid, wait)
    except Exception as exc:
        seconds = int(round(_CLOCK() - t0))
        seen = {"polls": polls[0], "seconds": seconds, "status": last.get("status"), "poll_error": wire_error(exc)}
        ledger_row.write(ledger_config, "task", row, outcome="error",
                detail={"intent": intent, "upid": upid, **seen}, called=called, ran_on=ran_on)
        return {**unwaited, **seen}
    if task["polls"]:
        outcome = "finished" if task["succeeded"] else ("timed_out" if task["timed_out"] else "failed")
        ledger_row.write(ledger_config, "task", row, outcome=outcome,
                detail={"intent": intent, "upid": upid, "polls": task["polls"],
                        "seconds": task["seconds"], "status": task["status"],
                        "exitstatus": ledger_row._theirs(task["exitstatus"])
                        if isinstance(task["exitstatus"], str) else task["exitstatus"]},
                called=called, ran_on=ran_on)
    return task


AGENT_EXEC = ("pve", "POST", "/nodes/{node}/qemu/{vmid}/agent/exec")


AGENT_EXEC_STATUS = ("pve", "GET", "/nodes/{node}/qemu/{vmid}/agent/exec-status")


_EXEC_META = ("exitcode", "signal")


_EXEC_CUT = (("out-truncated", "out-data"), ("err-truncated", "err-data"))


def _agent_pid(row: Row, data: Any) -> int | None:
    """The pid in the answer of a guest exec, only for the agent exec row and only a positive integer (a bool is
    not one). Proximo polls nothing else."""
    if (row.product, row.method, row.path) != AGENT_EXEC or not isinstance(data, dict):
        return None
    pid = data.get("pid")
    return pid if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0 else None


def _exited(st: Any) -> bool:
    """True if the agent says that the process exited: `true` or the integer 1. A false or missing value never
    counts, because it fakes an exit for a command that still runs."""
    v = st.get("exited") if isinstance(st, dict) else None
    return v is True or (type(v) is int and v == 1)


def _exec_wait_seconds(wait: Any) -> int | None:
    """The seconds that a guest exec waits: `wait` within the limits of the task wait, or the default for None.
    It returns None if `wait` is not a number of seconds (then Proximo polls nothing)."""
    try:
        return max(0, min(int(TASK_WAIT_DEFAULT if wait is None else wait), TASK_WAIT_MAX))
    except Exception:  # noqa: BLE001 -- any wait that cannot be read polls nothing; the pid is kept
        return None


def _unconfirmed(spath: str, pid: int, cause: str) -> str:
    """What an unconfirmed guest exec did not do and how to ask again. The end of a wait does not cancel or run
    the command again, and the answer has no exit code that Proximo did not see."""
    return (f"exit not confirmed: {cause}. The process was not stopped and will not be run again; "
            f"ask the agent with GET {echo.plain(spath)} pid={pid}")


def _wait_for_exec(client: Any, row: Row, called: str, pid: int, wait: int, ledger_config: Any, intent: str,
             ran_on: ledger_row.RanOn) -> dict[str, Any]:
    """The wait on a guest exec, and its one receipt. The poll is the read-back of the change, through the
    client that is built. It is not governed again, because the operator allowed the exec on this guest and the
    lane judged its vmid. It reads `exec-status` for the pid each TASK_INTERVAL until `exited` is true or `wait`
    runs out. The output comes back in the envelope of the status read (with a limit, untrusted, fenced if the
    fence is on). The session is marked as tainted before the first read. The truncation flags of the
    vendor say that a stream is a prefix. The receipt holds the exit code and the signal, never the output. A
    failed poll keeps the pid in the answer."""
    srow = governance.table()[AGENT_EXEC_STATUS]
    spath = called + "-status"
    unwaited = {"pid": pid, "exited": False, "timed_out": False, "polls": 0, "seconds": 0}
    w = _exec_wait_seconds(wait)
    if w is None:
        return {**unwaited, "why": _unconfirmed(spath, pid, "the wait is not a whole number of seconds, "
                                                          "so nothing was polled")}
    if w == 0:
        return {**unwaited, "why": "wait=0 submits only; read exec-status with this pid"}
    try:
        governance._taint_before_the_wire(srow, ledger_config, spath, ran_on)
    except ProximoError:      # the session was marked before the exec ran; a second failure keeps the pid
        return {**unwaited, "why": _unconfirmed(spath, pid, "the taint marker for the status read could "
                                                          "not be written, so the status was not read")}
    t0, polls, st = _CLOCK(), 0, None
    try:
        while True:
            polls += 1
            st = client.call("GET", spath, {"pid": pid})
            if _exited(st):
                break
            if _CLOCK() - t0 >= w:
                break
            _SLEEP(TASK_INTERVAL)
    except Exception as exc:
        seen = {"polls": polls, "seconds": int(round(_CLOCK() - t0)), "poll_error": wire_error(exc)}
        landed = ledger_row.write(ledger_config, "exec", row, outcome="error",
                         detail={"intent": intent, "pid": pid, **seen}, called=called,
                         ran_on=ran_on)
        res = {**unwaited, **seen, "why": _unconfirmed(spath, pid, "the status read failed")}
        if landed is None:
            res["receipt"] = "exec outcome not recorded: the ledger could not be written after the status read"
        return res
    exited = _exited(st)
    seconds = int(round(_CLOCK() - t0))
    meta = {k: st[k] for k in _EXEC_META if exited and isinstance(st.get(k), int) and not isinstance(st[k], bool)}
    cut = [stream for flag, stream in _EXEC_CUT if exited and st.get(flag) is True]
    landed = ledger_row.write(ledger_config, "exec", row, outcome="exited" if exited else "running",
                     detail={"intent": intent, "pid": pid, "polls": polls, "seconds": seconds,
                             **meta, **({"truncated": cut} if cut else {})}, called=called, ran_on=ran_on)
    res = {**unwaited, "exited": exited, "timed_out": not exited, "polls": polls, "seconds": seconds, **meta}
    if landed is None:
        res["receipt"] = "exec outcome not recorded: the ledger could not be written after the status read"
    if not exited:
        res["why"] = _unconfirmed(spath, pid, f"the wait ran out after {seconds}s")
    if exited:
        res["output"] = envelope._envelope(srow, spath, st)
        if cut:
            res["truncated"] = cut                 # the agent cut these streams: each is a prefix
    return res


TASK_WAIT_DEFAULT = 60


def not_a_status_path(status_path: str, upid: str | None) -> str | None:
    """Why a read of this path cannot wait, or None. The engine asks before the wire: a refused read sends nothing."""
    if upid is None or not status_path.endswith("/status") or "/tasks/" not in status_path:
        return f"wait= is for a task-status path (/nodes/{{node}}/tasks/{{upid}}/status); {status_path} is not one"
    return None


def _wait_on_status(status_path: str, fetch: Any, upid: str | None, wait: int) -> dict[str, Any]:
    """The wait, from 0 to TASK_WAIT_MAX seconds. A wait of 0 polls nothing and says so (polls 0). `upid` is the
    id that the task dict names, and on a status read it is the placeholder of the path. The exit text of a task is
    the words of the vendor, whole in the answer and the receipt. A registered secret and the password of a URL
    are redacted. The copy in the receipt is as `_theirs` keeps it."""
    if (reason := not_a_status_path(status_path, upid)) is not None:
        raise ProximoError(reason)
    w = max(0, min(int(wait), TASK_WAIT_MAX))
    if w == 0:
        return {"upid": upid, "finished": False, "succeeded": False, "status": None, "exitstatus": None,
                "timed_out": False, "polls": 0, "seconds": 0}
    t0 = _CLOCK()
    res = poll_task(fetch, timeout=w)
    if isinstance(res["exitstatus"], str):
        res["exitstatus"] = redact(res["exitstatus"])
    return {"upid": upid, **res, "seconds": int(round(_CLOCK() - t0))}
