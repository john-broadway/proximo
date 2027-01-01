"""The shell door's exit code says how the WORK ended, not only whether the call went through.

A cron job reads only the exit code. A snapshot whose task failed, a backup still running when `--wait`
ran out, and `false` run inside a guest must not read as success:

    0  it ran and ended in success (a task that ends `WARNINGS: n` is a success, with the count)
    5  it ran and failed: a task that ended any other way, a guest command that exited non-zero
       or was killed
    6  not known to have finished: the wait ran out, the status could not be read after the
       call, or the exit carries no result
    4  the vendor refused the call or could not be reached for it (only that:
       a status read that fails AFTER the call is 6, because the work was accepted and a script
       that sends again on 4 would run it twice)

A READ exits 0 whatever it found: a lane probe's `returncode` is data. The one read with an outcome
of its own is a task-status read with `--wait`.

The rule is a table (`shell.exit_of`). Every cell is written here by hand. The engine itself then
produces the same answers. So the tests hold the table to what `execute` really returns."""
from __future__ import annotations

import json

import httpx
import pytest

from proximo.core import engine, task_wait, undo
from proximo.core.row import Row
from proximo.doors import shell as shell
from proximo.vendor import arm, pct

UPID = "UPID:pve1:000A1B2C:0D3E4F50:68DA0000:qmstart:100:root@pam:"
START = "/nodes/pve1/qemu/100/status/start"
EXEC = "/nodes/pve1/qemu/101/agent/exec"
CT_EXEC = "/nodes/pve1/lxc/101/exec"

TASK_OK = {"finished": True, "succeeded": True, "status": "stopped", "exitstatus": "OK", "timed_out": False, "polls": 2}
TASK_WARNED = {**TASK_OK, "exitstatus": "WARNINGS: 1", "warnings": 1}
TASK_FAILED = {**TASK_OK, "succeeded": False, "exitstatus": "snapshot name 'before' already used"}
TASK_RUNNING = {"finished": False, "succeeded": False, "status": "running", "exitstatus": None, "timed_out": True,
                "polls": 3}
TASK_SUBMITTED = {"upid": UPID, "finished": False, "succeeded": False, "status": None, "exitstatus": None,
                  "timed_out": False, "polls": 0, "seconds": 0}
TASK_UNASKED = {**TASK_SUBMITTED, "polls": 2, "poll_error": {"error": "ReadTimeout"}}
EXEC_OK = {"pid": 7, "exited": True, "timed_out": False, "polls": 1, "seconds": 0, "exitcode": 0}
EXEC_UNPOLLED = {"pid": 7, "exited": False, "timed_out": False, "polls": 0, "seconds": 0}

TASK_UNSHAPED = {**TASK_SUBMITTED, "why": "the id is not a UPID shape; not polled"}
LANE_FAILED = {"data": {"returncode": 1, "stdout": "", "stderr": ""}}
#: ssh's own 255 after the command started: it exited 255, or the connection dropped while it ran
LANE_DROPPED = {"data": {"returncode": 255, "stdout": "", "stderr": "", "exit_ambiguous": "255 is also ssh's own exit"}}

#: every cell of the table for a MUTATION: (the answer, the caller's --wait, the exit code)
CELLS = [
    ({"data": {"a": 1}}, None, 0),                                             # a write with no task
    ({"data": UPID, "task": TASK_OK}, None, 0),
    ({"data": UPID, "task": TASK_WARNED}, None, 0),
    ({"data": UPID, "task": TASK_FAILED}, None, 5),
    ({"data": UPID, "task": TASK_RUNNING}, 1, 6),
    ({"data": UPID, "task": TASK_SUBMITTED}, 0, 0),                            # --wait 0 submits only
    ({"data": UPID, "task": TASK_SUBMITTED}, -1, 0),                           # a negative wait is clamped to 0
    ({"data": UPID, "task": TASK_UNASKED}, None, 6),                           # the status read failed: unknown
    ({"data": UPID, "task": TASK_UNSHAPED}, None, 6),                          # a wait was wanted; nothing polled
    ({"data": UPID, "task": TASK_UNSHAPED}, 30, 6),
    ({"data": UPID, "task": TASK_UNSHAPED}, 0, 0),
    ({"data": {"pid": 7}, "exec": EXEC_OK}, None, 0),
    ({"data": {"pid": 7}, "exec": {**EXEC_OK, "exitcode": 1}}, None, 5),
    ({"data": {"pid": 7}, "exec": {**EXEC_OK, "exitcode": 0, "signal": 9}}, None, 5),
    ({"data": {"pid": 7}, "exec": {k: v for k, v in EXEC_OK.items() if k != "exitcode"} | {"signal": 9}}, None, 5),
    ({"data": {"pid": 7}, "exec": {k: v for k, v in EXEC_OK.items() if k != "exitcode"}}, None, 6),   # no result
    ({"data": {"pid": 7}, "exec": {**EXEC_UNPOLLED, "timed_out": True, "polls": 2}}, 3, 6),
    ({"data": {"pid": 7}, "exec": {**EXEC_UNPOLLED, "polls": 1, "poll_error": {"error": "ReadTimeout"}}}, None, 6),
    ({"data": {"pid": 7}, "exec": EXEC_UNPOLLED}, 0, 0),                       # --wait 0 submits only
    ({"data": {"pid": 7}, "exec": EXEC_UNPOLLED}, -1, 0),                      # and so does a negative one
    ({"data": {"pid": 7}, "exec": EXEC_UNPOLLED}, None, 6),                    # a wait was wanted; nothing polled
    ({"data": {"returncode": 0, "stdout": "", "stderr": ""}}, None, 0),
    ({"data": {"returncode": 1, "stdout": "", "stderr": ""}}, None, 5),
    ({"data": {"returncode": 255, "exit_ambiguous": "ssh"}}, None, 6),     # ssh's own exit too: not known to have ended
    ({"data": {"returncode": 254, "stdout": "", "stderr": ""}}, None, 5),
    ({"data": {"proximo_untrusted": True, "data": json.dumps({"returncode": 3, "stdout": "x"})}}, None, 5),
    ({"data": {"proximo_untrusted": True, "data": json.dumps({"returncode": 0})}}, None, 0),
    ({"data": {"proximo_untrusted": True, "data": "not json"}}, None, 0),
    ({"data": {"returncode": True}}, None, 0),                                 # a bool is not an exit code
    ({"data": {"returncode": "1"}}, None, 0),                                  # nor is a vendor's string field
    ({"data": {"proximo_untrusted": True, "data": "[" * 100_000 + "]" * 100_000}}, None, 0),   # never raises
    # a result outranks a doubt (no answer the engine builds carries both; the rule is total anyway)
    ({"data": UPID, "task": TASK_UNASKED, "exec": {**EXEC_OK, "exitcode": 1}}, None, 5),
    ({"data": UPID, "task": TASK_FAILED, "exec": {**EXEC_UNPOLLED, "timed_out": True}}, None, 5),
    ("not a dict", None, 0), (None, None, 0), ([], None, 0),
    ({"task": [1, 2], "exec": "x", "data": 7}, None, 0), ({"task": "UPID", "data": UPID}, None, 0),   # wrong types
]


@pytest.mark.parametrize(("answer", "wait", "code"), CELLS)
def test_the_exit_table(answer, wait, code):
    assert shell.exit_of(answer, wait, command=True) == code
    assert shell.exit_of(answer, wait, command=True) in (0, 5, 6)               # never 2, 3 or 4: those are the door's


#: a READ's cells: what it found is data. Only a task it WAITED on has an end of its own.
READ_CELLS = [
    (LANE_FAILED, None, 0),                                                    # a probe of a standalone node: pvecm's 2
    ({"data": {"returncode": 127, "stdout": "", "stderr": "not found"}}, None, 0),
    ({"data": {"proximo_untrusted": True, "data": json.dumps({"returncode": 3})}}, None, 0),
    ({"data": {"exited": True, "exitcode": 1}}, None, 0),                      # exec-status read: the vendor's record
    ({"data": {"status": "stopped", "exitstatus": "boom"}}, None, 0),          # task status, not waited on
    ({"data": {"status": "stopped"}, "task": TASK_FAILED}, 5, 5),              # ... waited on: the task's own end
    ({"data": {"status": "running"}, "task": TASK_RUNNING}, 3, 6),
    ({"data": {"status": "stopped"}, "task": TASK_OK}, 5, 0),
]


@pytest.mark.parametrize(("answer", "wait", "code"), READ_CELLS)
def test_a_read_exits_zero_whatever_it_found_but_for_a_task_it_waited_on(answer, wait, code):
    assert shell.exit_of(answer, wait) == code


def test_the_codes_are_the_published_numbers():
    assert (shell.EXIT_OK, shell.EXIT_REFUSED, shell.EXIT_USAGE, shell.EXIT_VENDOR, shell.EXIT_FAILED,
            shell.EXIT_UNFINISHED) \
        == (0, 2, 3, 4, 5, 6)


def test_the_shell_and_undo_read_a_tasks_end_by_one_rule():
    for task, state in ((TASK_OK, None), (TASK_WARNED, None), (TASK_FAILED, "failed"), (TASK_RUNNING, "timed_out"),
                        (TASK_SUBMITTED, "submitted"), (TASK_UNASKED, "unknown")):
        assert undo.task_state({"task": task}) == state


# --- a task that ends in warnings completed ----------------------------------------------------------

@pytest.fixture
def clock(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(task_wait, "_CLOCK", lambda: now[0])
    monkeypatch.setattr(task_wait, "_SLEEP", lambda s: now.__setitem__(0, now[0] + s))
    return now


@pytest.mark.parametrize(("text", "succeeded", "warnings"), [
    ("OK", True, None), ("WARNINGS: 1", True, 1), ("WARNINGS: 12", True, 12), ("WARNINGS: 0", True, 0),
    ("WARNINGS: ", False, None), ("WARNINGS: x", False, None), ("WARNINGS: 1 ", False, None),
    (" WARNINGS: 1", False, None), ("warnings: 1", False, None), ("WARNINGS: 1\nOK", False, None),
    ("WARNINGS: -1", False, None), ("WARNINGS: 1.5", False, None), ("WARNINGS: １", False, None),
    ("WARNINGS: 123456789", True, 123456789), ("WARNINGS: 1234567890", False, None),
    ("WARNINGS: " + "9" * 5000, False, None),                                  # a bound: int() of 5,000 digits raises
    ("unable to start", False, None), ("ok", False, None), (None, False, None), (1, False, None),
])
def test_only_the_vendors_exact_warnings_line_is_a_success(clock, text, succeeded, warnings):
    out = task_wait.poll_task(lambda: {"status": "stopped", "exitstatus": text}, timeout=5, interval=1)
    assert out["finished"] is True and out["succeeded"] is succeeded and out.get("warnings") == warnings
    assert ("warnings" in out) is (warnings is not None)


class Sequence:
    """A wire that answers the mutation with a UPID and each status poll in turn; the last repeats."""

    def __init__(self, polls, fail=None):
        self.polls, self.fail, self.calls = list(polls), fail, []

    def call(self, method, path, params=None):
        self.calls.append((method, path))
        if method != "GET":
            return UPID
        if self.fail is not None:
            raise self.fail
        return self.polls.pop(0) if len(self.polls) > 1 else self.polls[0]


def _start(armed_remote, monkeypatch, polls, wait=30, fail=None):
    row = engine.resolve("pve", "POST", "/nodes/{node}/qemu/{vmid}/status/start")
    row = Row(**{**row.__dict__})
    monkeypatch.setattr(engine, "_client", lambda product, c=None: Sequence(polls, fail))
    return engine.execute(row, {}, config=armed_remote, path=START, wait=wait)


def _rows(action):
    import os
    with open(os.environ["PROXIMO_LEDGER_LOG"], encoding="utf-8") as f:
        return [r for r in (json.loads(x) for x in f if x.strip()) if r["action"] == action]


def test_a_start_that_ends_in_warnings_is_finished_everywhere(armed_remote, monkeypatch, clock):
    out = _start(armed_remote, monkeypatch, [{"status": "stopped", "exitstatus": "WARNINGS: 1"}])
    assert out["task"]["succeeded"] is True and out["task"]["warnings"] == 1
    assert out["task"]["exitstatus"] == "WARNINGS: 1"                          # the vendor's words stay
    assert _rows("task")[-1]["outcome"] == "finished"
    assert shell.exit_of(out, None, command=True) == 0


# --- the engine's own answers, through the table ---------------------------------------------------

def test_a_failed_task_exits_5(armed_remote, monkeypatch, clock):
    out = _start(armed_remote, monkeypatch, [{"status": "stopped",
                                                    "exitstatus": "shrinking disks is not supported"}])
    assert shell.exit_of(out, None, command=True) == 5


def test_a_wait_that_runs_out_exits_6_and_wait_zero_exits_0(armed_remote, monkeypatch, clock):
    assert shell.exit_of(_start(armed_remote, monkeypatch, [{"status": "running"}], wait=1), 1, command=True) == 6
    assert shell.exit_of(_start(armed_remote, monkeypatch, [{"status": "running"}], wait=0), 0, command=True) == 0


def test_a_status_read_that_fails_after_the_call_exits_6_never_4(armed_remote, monkeypatch, clock):
    """The start was accepted and may be running. 4 is "the vendor refused or was not reached": a script
    that sends again on 4 would start it twice."""
    out = _start(armed_remote, monkeypatch, [{}], fail=httpx.ReadTimeout("read timed out"))
    assert out["task"]["poll_error"] and shell.exit_of(out, None, command=True) == 6


def test_an_id_the_door_would_not_poll_is_not_called_finished(armed_remote, monkeypatch, clock):
    row = engine.resolve("pve", "POST", "/nodes/{node}/qemu/{vmid}/status/start")
    row = Row(**{**row.__dict__})

    class Odd:
        def call(self, method, path, params=None):
            return "UPID:x"
    monkeypatch.setattr(engine, "_client", lambda product, c=None: Odd())
    out = engine.execute(row, {}, config=armed_remote, path=START, wait=30)
    assert out["task"]["polls"] == 0 and "not polled" in out["task"]["why"]
    assert shell.exit_of(out, 30, command=True) == 6 and shell.exit_of(out, 0, command=True) == 0


class Agent:
    def __init__(self, statuses, fail=None):
        self.statuses, self.fail = list(statuses), fail

    def call(self, method, path, params=None):
        if method == "POST":
            return {"pid": 4242}
        if self.fail is not None:
            raise self.fail
        return self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]


def _guest(armed_remote, monkeypatch, statuses, wait=20, fail=None):
    monkeypatch.setenv("PROXIMO_ENABLE_AGENT", "1")
    monkeypatch.setenv("PROXIMO_AGENT_ALLOWLIST", "101")
    monkeypatch.setattr(engine, "_client", lambda product, c=None: Agent(statuses, fail))
    return engine.execute(engine.resolve("pve", "POST", EXEC), {"command": ["false"]}, config=armed_remote,
                          path=EXEC,
                          wait=wait)


@pytest.mark.parametrize(("statuses", "wait", "code"), [
    ([{"exited": True, "exitcode": 0}], 20, 0),
    ([{"exited": True, "exitcode": 1}], 20, 5),                                # /usr/bin/false
    ([{"exited": True, "signal": 9}], 20, 5),                                  # kill -9 $$
    ([{"exited": False}], 3, 6),                                               # sleep 12 --wait 3
    ([{"exited": False}], 0, 0),                                               # --wait 0 submits only
])
def test_a_guest_commands_own_end_is_the_exit(armed_remote, monkeypatch, clock, statuses, wait, code):
    assert shell.exit_of(_guest(armed_remote, monkeypatch, statuses, wait=wait), wait, command=True) == code


def test_a_guest_status_read_that_fails_exits_6(armed_remote, monkeypatch, clock):
    out = _guest(armed_remote, monkeypatch, [{}], fail=httpx.ReadTimeout("read timed out"))
    assert shell.exit_of(out, 20, command=True) == 6


@pytest.mark.parametrize("fence", ["0", "1"])
@pytest.mark.parametrize(("rc", "code"), [(0, 0), (1, 5), (127, 5)])
def test_a_container_commands_return_code_is_the_exit_fenced_or_not(armed_remote, monkeypatch, estate, fence, rc,
                                                                    code):
    estate.change("pve", nodes={"pve1": "pve"})
    monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1")
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "101")
    monkeypatch.setenv("PROXIMO_TAINT_FENCE", fence)

    def run(argv, timeout=None):
        import re
        ran = re.search(r"proximo-ran-([0-9a-f]{32})", argv[-1]).group(1)
        return rc, "out\n", f"proximo-ran-{ran}\n"
    monkeypatch.setattr(pct, "_run", run)
    out = engine.execute(engine.resolve("pve", "POST", CT_EXEC), {"command": ["false"]},
                         config=estate.remote("pve"), path=CT_EXEC)
    assert shell.exit_of(out, None, command=True) == code


@pytest.mark.parametrize("fence", ["0", "1"])
def test_a_lane_read_that_found_a_nonzero_exit_is_still_exit_0_at_the_door(
        armed_remote, monkeypatch, capsys, estate,
                                                                           fence):
    """`GET /nodes/{node}/probe probe=cluster` on a standalone node: `pvecm status` exits 2 and the node is
    healthy (records/diagnose.toml: "its exit is data"). So the door exits 0, never 5."""
    _only_pve(estate, armed_remote, nodes={"pve": "pve"})
    monkeypatch.setenv("PROXIMO_ENABLE_NODE_SHELL", "1")
    monkeypatch.setenv("PROXIMO_TAINT_FENCE", fence)

    def run(argv, timeout=None):
        import re
        ran = re.search(r"proximo-ran-([0-9a-f]{32})", argv[-1]).group(1)
        return 2, "", f"proximo-ran-{ran}\nnot in a cluster\n"
    monkeypatch.setattr(pct, "_run", run)
    assert shell.main(["GET", "/nodes/pve/probe", "probe=cluster"]) == 0
    said = json.loads(capsys.readouterr().out)
    assert "returncode" in json.dumps(said)                                    # the 2 is in the answer, as data


# --- the door itself returns the table's answer ----------------------------------------------------

def _only_pve(estate, armed_remote=None, **more):
    """The sites file has one remote, a pve, so a command at the shell door names none. With
    `armed_remote`, it is that remote (its URL and its token file)."""
    if armed_remote is not None:
        more = {"base_url": armed_remote.base_url, "token_path": armed_remote.token_path, **more}
    estate.one("pve", **more)


@pytest.mark.parametrize(("answer", "argv", "code"), [
    ({"data": UPID, "task": TASK_FAILED}, ["POST", START, "--confirm"], 5),
    ({"data": UPID, "task": TASK_RUNNING}, ["POST", START, "--confirm", "--wait", "1"], 6),
    ({"data": UPID, "task": TASK_SUBMITTED}, ["POST", START, "--confirm", "--wait", "0"], 0),
    ({"data": UPID, "task": TASK_WARNED}, ["POST", START, "--confirm"], 0),
    ({"data": {"pid": 7}, "exec": EXEC_UNPOLLED}, ["POST", EXEC, "command=id", "--confirm", "--wait", "0"], 0),
    ({"data": {"pid": 7}, "exec": EXEC_UNPOLLED}, ["POST", EXEC, "command=id", "--confirm"], 6),
    (LANE_FAILED, ["POST", CT_EXEC, 'command=["false"]', "--confirm"], 5),           # a command: its exit
    (LANE_FAILED, ["POST", CT_EXEC, 'command=["false"]', "--confirm", "--wait", "0"], 5),   # no task to submit
    (LANE_FAILED, ["POST", "/nodes/pve1/lxc/101/psql", "sql=select 1", "--confirm"], 5),
    (LANE_DROPPED, ["POST", CT_EXEC, 'command=["sleep","9"]', "--confirm"], 6),       # may still be running
    ({"data": {"returncode": 255, "stdout": "", "stderr": ""}},                    # 255 with no note beside it
     ["POST", "/nodes/pve1/lxc/101/psql", "sql=select 1", "--confirm"], 6),
    (LANE_DROPPED, ["GET", "/nodes/pve1/lxc/101/logs", "unit=ssh"], 0),              # a read: still data
    (LANE_FAILED, ["POST", START, "--confirm"], 0),                                  # not a lane: a record
    (LANE_FAILED, ["GET", "/nodes/pve1/lxc/101/logs", "unit=ssh"], 0),               # a read: data
    ({"data": {"status": "stopped"}, "task": TASK_FAILED},
     ["GET", f"/nodes/pve1/tasks/{UPID}/status", "--wait", "5"], 5),                 # the one read that waits
])
def test_the_door_exits_with_the_tables_code_and_still_prints_the_answer(monkeypatch, capsys, estate, answer, argv,
                                                                         code):
    _only_pve(estate)
    monkeypatch.setattr(engine, "execute", lambda row, args, **kw: answer)
    assert shell.main(argv) == code
    assert json.loads(capsys.readouterr().out) == answer


def test_an_undo_whose_write_failed_exits_5_and_its_plan_is_untouched(monkeypatch, capsys, estate):
    _only_pve(estate)
    monkeypatch.setattr(undo, "restore", lambda *a, **k: {"allowed": True, "status": "failed", "task": TASK_FAILED})
    assert shell.main(["undo", "someid", "--confirm"]) == 5
    for wait, code in ((["--wait", "0"], 0), ([], 6)):                # an undo given --wait 0 submitted only
        monkeypatch.setattr(undo, "restore", lambda *a, **k: {"allowed": True, "status": "submitted",
                                                              "task": TASK_SUBMITTED})
        assert shell.main(["undo", "someid", "--confirm", *wait]) == code
    monkeypatch.setattr(undo, "restore", lambda *a, **k: {"allowed": True, "status": "noop"})
    assert shell.main(["undo", "someid", "--confirm"]) == 0
    for status, task, code in (("timed_out", TASK_RUNNING, 6), ("unknown", TASK_UNASKED, 6)):
        said = {"allowed": True, "status": status, "task": task}
        monkeypatch.setattr(undo, "restore", lambda *a, said=said, **k: said)
        assert shell.main(["undo", "someid", "--confirm"]) == code
    monkeypatch.setattr(undo, "restore", lambda *a, **k: {"allowed": True, "status": "plan"})
    assert shell.main(["undo", "someid", "--plan"]) == 0
    assert shell.main(["undo", "someid"]) == 3                 # a bare undo prints its plan and runs nothing
    monkeypatch.setattr(undo, "restore", lambda *a, **k: {"allowed": False, "status": "plan"})
    assert shell.main(["undo", "someid", "--confirm"]) == 2
    capsys.readouterr()


# --- sent, and not known whether it ran ------------------------------------------------------------
# A mutation sent and never answered is 6 (not known to have finished): the wire tells it, per request,
# from one that was never sent (4, unreachable). A lane command whose ssh timed out is 6 too, and one
# whose ssh never started is 2.

def _door(armed_remote, monkeypatch, estate, **more):
    _only_pve(estate, armed_remote, **more)
    monkeypatch.setattr(arm, "arm_state", lambda config: arm.ArmGateState(True, True, "armed"))


class Raises:
    def __init__(self, on, exc):
        self.on, self.exc = on, exc

    def call(self, method, path, params=None):
        if method == self.on:
            raise self.exc
        return {}


@pytest.mark.parametrize(("exc", "delivery"), [
    (httpx.ReadTimeout("read timed out"), "unknown"),                 # sent, no answer: it may have run
    (httpx.RemoteProtocolError("server disconnected"), "unknown"),
    (httpx.ConnectError("connection refused"), "never-sent"),         # nothing ran
])
def test_a_mutation_the_wire_failed_says_how_far_it_got(armed_remote, monkeypatch, capsys, estate, exc, delivery):
    """Sent and not answered: not known whether the vendor took it (6, its facts on stdout, `ran` null). Never
    sent: unreachable (4). The ledger says which."""
    _door(armed_remote, monkeypatch, estate)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: Raises("POST", exc))
    code = shell.main(["POST", "/pools", "poolid=exit-probe", "--confirm"])
    said = capsys.readouterr()
    if delivery == "unknown":
        assert code == 6 and "not known whether the vendor took the call" in said.err, said
        assert "unreachable" not in said.err and json.loads(said.out)["code"] == "ran_unknown", said
    else:
        assert code == 4 and said.err.startswith("vendor: unreachable") and not said.out, said
    assert _rows("error")[-1]["detail"]["delivery"] == delivery


def test_a_read_that_times_out_is_still_4(armed_remote, monkeypatch, capsys, estate):
    _door(armed_remote, monkeypatch, estate)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: Raises("GET", httpx.ReadTimeout("read timed out")))
    assert shell.main(["GET", "/nodes/pve1/status"]) == 4
    assert capsys.readouterr().err.startswith("vendor: no answer to the read")   # sent: never "unreachable"


def test_a_vendors_no_is_still_4(armed_remote, monkeypatch, capsys, estate):
    _door(armed_remote, monkeypatch, estate)
    req = httpx.Request("POST", "https://pve.invalid:8006/api2/json/pools")
    refused = httpx.HTTPStatusError("HTTP 403", request=req, response=httpx.Response(403, request=req))
    monkeypatch.setattr(engine, "_client", lambda product, c=None: Raises("POST", refused))
    assert shell.main(["POST", "/pools", "poolid=exit-probe", "--confirm"]) == 4
    assert capsys.readouterr().err.startswith("vendor: HTTP 403")


def _lane_door(armed_remote, monkeypatch, estate, run):
    _door(armed_remote, monkeypatch, estate, nodes={"pve1": "pve"})
    monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1")
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "101")
    monkeypatch.setattr(pct, "_run", run)


def _raising(raised):
    def run(argv, timeout=None):
        raise raised
    return run


@pytest.mark.parametrize("run", [
    _raising(__import__("subprocess").TimeoutExpired("ssh", 60)),
    _raising(BrokenPipeError(32, "broken pipe")),
    lambda argv, timeout=None: (255, "", "ssh: connect to host x port 22: No route to host\n"),   # no marker back
], ids=["timeout", "after-start", "no-marker"])
def test_a_lane_command_that_may_have_run_is_6_like_the_api_path(armed_remote, monkeypatch, capsys, estate, run):
    """Whether it ran is not known. The exit says so (6, `ran_unknown`, `ran` null), as it does for a mutation sent
    over the API with no status back. The sentence is the not-known one, never "refused:"."""
    _lane_door(armed_remote, monkeypatch, estate, run)
    psql = ["POST", "/nodes/pve1/lxc/101/psql", "sql=select 1"]
    for call in (["POST", CT_EXEC, 'command=["id"]'], psql):
        assert shell.main([*call, "--confirm"]) == 6
        said = capsys.readouterr()
        assert "not known whether the vendor took the call" in said.err and not said.err.startswith("refused:"), said
        facts = json.loads(said.out)
        assert facts["code"] == "ran_unknown" and facts["ran"] is None, said


def test_a_lane_command_that_never_started_is_2_and_says_nothing_ran(armed_remote, monkeypatch, capsys, estate):
    _lane_door(armed_remote, monkeypatch, estate, _raising(FileNotFoundError(2, "no ssh")))
    assert shell.main(["POST", CT_EXEC, 'command=["id"]', "--confirm"]) == 2
    err = capsys.readouterr().err
    assert err.startswith("refused: ssh to pve could not be started") and "nothing ran" in err


@pytest.mark.parametrize("exc", [RecursionError("maximum recursion depth exceeded"),
                                 NotImplementedError("not here"), type("Inner", (RuntimeError,), {})("inner")])
def test_a_failure_inside_proximo_is_never_said_as_unconfigured(capsys, exc):
    """Only a plain RuntimeError is the estate's configuration (3). A subclass of it, a RecursionError from an
    answer nested too deep among them, is Proximo failing inside: 6, said so, and never "unconfigured"."""
    assert shell._say_unconfigured(exc) == 6
    err = capsys.readouterr().err
    assert "failed inside Proximo" in err and type(exc).__name__ in err, err
    assert "unconfigured" not in err, err


def test_a_plain_runtime_error_is_the_estates_configuration(capsys):
    assert shell._say_unconfigured(RuntimeError("PROXIMO_SITES names no file")) == 3
    assert capsys.readouterr().err.startswith("unconfigured: PROXIMO_SITES names no file")


@pytest.mark.parametrize("argv", [["arm", "--no-such-flag"], ["disarm", "--no-such-flag"],
                                  ["mint", "--no-such-flag"], ["mint"], ["mint", "no-such-product"]])
def test_a_mistake_in_the_arguments_of_an_operators_verb_exits_3_not_2(argv, capsys):
    """2 says that Proximo refused a call. A flag or a product that the verb does not have is the mistake of the
    caller. It exits 3, as on each other verb. argparse exits 2 for it, so each verb maps the exit."""
    assert shell.main(argv) == shell.EXIT_USAGE == 3
    assert "usage:" in capsys.readouterr().err


@pytest.mark.parametrize("verb", ["arm", "disarm", "mint"])
def test_the_help_of_an_operators_verb_exits_0(verb, capsys):
    assert shell.main([verb, "--help"]) == 0
    assert f"proximo-shell {verb}" in capsys.readouterr().out
