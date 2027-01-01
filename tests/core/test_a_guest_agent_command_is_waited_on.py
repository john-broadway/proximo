"""The exec-status poll of a guest-agent command.

The vendor answers a guest exec with a `pid` and nothing else. The command is done only on an
observed exit: "exited" when the agent says so, "running" with the pid at the deadline, never a
faked finish.

A POST to `/nodes/{node}/qemu/{vmid}/agent/exec` whose answer carries an integer pid is
SUBMITTED, not done. `wait=` polls the vendor's `exec-status` for that pid. It has the argument and
the bounds of the task wait, and 0 submits only. The poll uses the client the mutation already
built, as the UPID wait does.

The output comes back through the status read's own envelope (bounded, labelled untrusted, fenced
when the fence is on). The answer carries the vendor's own `out-truncated`/`err-truncated`, which
say that the stream is a prefix. One `exec` receipt says exited / running / error with the exit
code and never the output.
"""
from __future__ import annotations

import json
import os

import pytest

from proximo.core import engine, gates, ledger_row, task_wait, unwritable
from proximo.errors import ProximoError

NODE, VM = "pve1", "101"
EXEC = f"/nodes/{NODE}/qemu/{VM}/agent/exec"
STATUS = EXEC + "-status"


class Agent:
    """The vendor: POST exec answers a pid; exec-status answers each queued status in turn."""

    def __init__(self, statuses, pid=4242, fail=None):
        self.statuses, self.pid, self.fail, self.calls = list(statuses), pid, fail, []

    def call(self, method, path, params=None):
        self.calls.append((method, path, dict(params or {})))
        if method == "POST":
            return {"pid": self.pid}
        if self.fail is not None:
            raise self.fail
        return self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]


@pytest.fixture
def remote(armed_remote, monkeypatch):
    monkeypatch.setenv("PROXIMO_ENABLE_AGENT", "1")
    monkeypatch.setenv("PROXIMO_AGENT_ALLOWLIST", VM)
    clock = [0.0]
    monkeypatch.setattr(task_wait, "_CLOCK", lambda: clock[0])
    monkeypatch.setattr(task_wait, "_SLEEP", lambda s: clock.__setitem__(0, clock[0] + s))
    return armed_remote


def _wire(monkeypatch, statuses, **kw):
    a = Agent(statuses, **kw)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: a)
    return a


def _exec(remote, wait=None, path=EXEC):
    return engine.execute(engine.resolve("pve", "POST", path), {"command": ["id"]}, config=remote, path=path,
                          wait=wait)


def _rows() -> list[dict]:
    log = os.environ["PROXIMO_LEDGER_LOG"]
    if not os.path.exists(log):
        return []
    with open(log, encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


DONE = {"exited": True, "exitcode": 0, "out-data": "uid=0(root)\n", "err-data": ""}


def test_a_guest_exec_waits_for_the_exit_and_hands_back_the_output(remote, monkeypatch):
    a = _wire(monkeypatch, [{"exited": False}, {"exited": 0}, DONE])     # 1 counts too: tested below
    out = _exec(remote)
    polls = [c for c in a.calls if c[0] == "GET"]
    assert [c[1] for c in polls] == [STATUS] * 3 and all(c[2] == {"pid": 4242} for c in polls)
    ex = out["exec"]
    assert ex["exited"] is True and ex["exitcode"] == 0 and ex["polls"] == 3 and ex["pid"] == 4242
    assert ex["output"]["data"]["out-data"] == "uid=0(root)\n" and ex["output"]["untrusted"] is True
    assert out["untrusted"] is True                          # guest bytes in the answer: labelled
    acts = [(r["action"], r["outcome"]) for r in _rows()]
    assert ("execute", "submitted") in acts and acts[-1] == ("exec", "exited")
    assert _rows()[-1]["detail"]["exitcode"] == 0 and _rows()[-1]["detail"]["pid"] == 4242


@pytest.mark.parametrize("never", [{"exited": False}, {"exited": 0}, {}, {"exited": "yes"}, {"exited": 1.0},
                                   {"exited": "1"}, "not a dict"])
def test_nothing_but_exited_true_is_a_finish(remote, monkeypatch, never):
    _wire(monkeypatch, [never])
    ex = _exec(remote, wait=3)["exec"]
    assert ex["exited"] is False and ex["timed_out"] is True and "output" not in ex
    assert _rows()[-1]["action"] == "exec" and _rows()[-1]["outcome"] == "running"


def test_the_deadline_says_running_with_the_pid_and_no_output(remote, monkeypatch):
    _wire(monkeypatch, [{"exited": False}])
    ex = _exec(remote, wait=5)["exec"]
    assert ex == {**ex, "pid": 4242, "exited": False, "timed_out": True} and "output" not in ex
    assert 5 <= ex["seconds"] <= 6


def test_wait_zero_submits_only_and_polls_nothing(remote, monkeypatch):
    a = _wire(monkeypatch, [DONE])
    out = _exec(remote, wait=0)
    assert [c for c in a.calls if c[0] == "GET"] == [] and out["exec"]["polls"] == 0
    assert out["exec"]["pid"] == 4242 and "exec-status" in out["exec"]["why"]
    assert not any(r["action"] == "exec" for r in _rows())


def test_a_poll_that_fails_is_receipted_and_keeps_the_pid(remote, monkeypatch):
    _wire(monkeypatch, [DONE], fail=RuntimeError("HTTP 500"))
    ex = _exec(remote)["exec"]
    assert ex["pid"] == 4242 and ex["exited"] is False and "poll_error" in ex
    assert _rows()[-1]["action"] == "exec" and _rows()[-1]["outcome"] == "error"


def test_the_guests_output_never_reaches_the_ledger(remote, monkeypatch):
    secret = "s3cr3t-guest-output-7f2a"
    _wire(monkeypatch, [{**DONE, "out-data": secret, "err-data": secret}])
    _exec(remote)
    assert secret not in json.dumps(_rows())


def test_the_vendors_own_truncation_is_carried_and_named(remote, monkeypatch):
    _wire(monkeypatch, [{**DONE, "out-truncated": True}])
    ex = _exec(remote)["exec"]
    assert ex["truncated"] == ["out-data"] and ex["output"]["data"]["out-truncated"] is True
    assert _rows()[-1]["detail"]["truncated"] == ["out-data"]


def test_a_signal_is_carried(remote, monkeypatch):
    _wire(monkeypatch, [{"exited": True, "signal": 9}])
    ex = _exec(remote)["exec"]
    assert ex["signal"] == 9 and _rows()[-1]["detail"]["signal"] == 9


def test_the_fence_wraps_the_guests_output(remote, monkeypatch):
    monkeypatch.setenv("PROXIMO_TAINT_FENCE", "1")
    _wire(monkeypatch, [DONE])
    ex = _exec(remote)["exec"]
    assert "proximo_untrusted" in json.dumps(ex["output"]["data"])


@pytest.mark.parametrize("answer", [{"pid": "4242"}, {"pid": True}, {"pid": -1}, {"pid": 0}, {}, ["4242"]])
def test_an_answer_without_an_integer_pid_is_not_polled(remote, monkeypatch, answer):
    a = _wire(monkeypatch, [DONE])
    monkeypatch.setattr(a, "call", lambda m, p, params=None: (a.calls.append((m, p, params)), answer)[1])
    out = _exec(remote)
    assert [c for c in a.calls if c[0] == "GET"] == [] and "exec" not in out


def test_another_post_that_answers_a_pid_is_not_polled(remote, monkeypatch):
    a = _wire(monkeypatch, [DONE])
    path = f"/nodes/{NODE}/qemu/{VM}/agent/fstrim"         # the trigger is the row, not the shape
    out = engine.execute(engine.resolve("pve", "POST", path), {}, config=remote, path=path)
    assert [c for c in a.calls if c[0] == "GET"] == [] and "exec" not in out


def test_the_poll_taints_before_it_reads_and_a_failed_mark_refuses(remote, monkeypatch, tmp_path):
    monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")
    marked = []
    monkeypatch.setattr(gates, "mark_tainted", lambda d, key: marked.append(key))
    _wire(monkeypatch, [DONE])
    _exec(remote)
    assert "pve:GET /nodes/{node}/qemu/{vmid}/agent/exec-status" in marked

    def boom(d, key):
        if key.endswith("exec-status"):
            raise OSError("no marker")
    monkeypatch.setattr(gates, "mark_tainted", boom)
    a = _wire(monkeypatch, [DONE])
    with pytest.raises(ProximoError, match="taint marker"):
        _exec(remote)
    # The status read is marked with the exec: the refusal comes before anything is sent.
    # A refusal AFTER the POST would lose the pid of a command that ran.
    assert a.calls == []


def test_the_integer_one_is_an_exit(remote, monkeypatch):
    _wire(monkeypatch, [{"exited": 1, "exitcode": 3}])
    ex = _exec(remote)["exec"]
    assert ex["exited"] is True and ex["exitcode"] == 3


# --- an unconfirmed exit says what did NOT happen, and how to ask again ---------------------------

def test_the_deadline_says_nothing_was_stopped_or_rerun_and_how_to_ask_again(remote, monkeypatch):
    a = _wire(monkeypatch, [{"exited": False}])
    ex = _exec(remote, wait=5)["exec"]
    assert "exitcode" not in ex                                   # no exit code is made up
    why = ex["why"]
    assert "not confirmed" in why and "not stopped" in why and "will not be run again" in why
    assert f"GET {STATUS}" in why and "pid=4242" in why
    assert [c for c in a.calls if c[0] == "POST"] == [("POST", EXEC, {"command": ["id"]})]   # ran once


def test_a_failed_poll_says_the_same_and_claims_no_exit(remote, monkeypatch):
    _wire(monkeypatch, [DONE], fail=RuntimeError("HTTP 500"))
    ex = _exec(remote)["exec"]
    assert "exitcode" not in ex and "not confirmed" in ex["why"] and "pid=4242" in ex["why"]


def test_an_observed_exit_carries_no_unconfirmed_sentence(remote, monkeypatch):
    _wire(monkeypatch, [DONE])
    ex = _exec(remote)["exec"]
    assert ex["exited"] is True and ex["exitcode"] == 0 and "why" not in ex


def test_a_later_check_reads_exec_status_for_the_pid_and_runs_nothing(remote, monkeypatch):
    a = _wire(monkeypatch, [DONE])
    row = engine.resolve("pve", "GET", STATUS)
    assert row.access == "read"
    out = engine.execute(row, {"pid": 4242}, config=remote, path=STATUS)
    assert a.calls == [("GET", STATUS, {"pid": 4242})]           # one read, no POST
    assert out["data"]["exitcode"] == 0 and out["untrusted"] is True


# --- an exit code needs an observed exit, and a wait that fails keeps the pid ---------------------

@pytest.mark.parametrize("status", [{"exited": False, "exitcode": 0}, {"exited": 0, "exitcode": 3, "signal": 9},
                                    {"exitcode": 0}, {"exited": "true", "exitcode": 0}])
def test_a_running_status_that_carries_an_exit_code_reports_none(remote, monkeypatch, status):
    _wire(monkeypatch, [status])
    ex = _exec(remote, wait=4)["exec"]
    assert ex["exited"] is False and "exitcode" not in ex and "signal" not in ex and "output" not in ex
    row = [r for r in _rows() if r["action"] == "exec"][-1]
    assert row["outcome"] == "running" and "exitcode" not in row["detail"]


@pytest.mark.parametrize("bad", [True, 1.0, "0", None, [0]])
def test_an_exit_code_or_signal_that_is_not_an_integer_is_dropped(remote, monkeypatch, bad):
    _wire(monkeypatch, [{"exited": True, "exitcode": bad, "signal": bad}])
    ex = _exec(remote)["exec"]
    assert ex["exited"] is True and "exitcode" not in ex and "signal" not in ex


def test_the_wait_is_clamped_to_the_task_wait_ceiling(remote, monkeypatch):
    _wire(monkeypatch, [{"exited": False}])
    ex = _exec(remote, wait=10**9)["exec"]
    assert ex["timed_out"] is True and ex["seconds"] <= task_wait.TASK_WAIT_MAX + task_wait.TASK_INTERVAL


@pytest.mark.parametrize("wait", [float("inf"), float("nan"), "soon"])
def test_a_wait_that_is_not_a_number_keeps_the_pid(remote, monkeypatch, wait):
    a = _wire(monkeypatch, [DONE])
    ex = _exec(remote, wait=wait)["exec"]
    assert ex["pid"] == 4242 and "exitcode" not in ex and "not confirmed" in ex["why"]
    assert [c for c in a.calls if c[0] == "GET"] == []


def test_a_second_failed_mark_inside_the_wait_keeps_the_pid(remote, monkeypatch):
    monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")
    seen = []

    def second_fails(d, key):          # the pre-wire mark lands; the poll's own mark does not
        seen.append(key)
        if key.endswith("exec-status") and seen.count(key) > 1:
            raise OSError("no marker")
    monkeypatch.setattr(gates, "mark_tainted", second_fails)
    a = _wire(monkeypatch, [DONE])
    ex = _exec(remote)["exec"]
    assert ex["pid"] == 4242 and "not confirmed" in ex["why"] and "exitcode" not in ex
    assert [c for c in a.calls if c[0] == "GET"] == []


def test_a_receipt_that_could_not_be_written_says_so(remote, monkeypatch):
    _wire(monkeypatch, [DONE])
    real = ledger_row.write
    monkeypatch.setattr(ledger_row, "write", lambda config, action, *a, **k:
                        None if action == "exec" else real(config, action, *a, **k))
    out = _exec(remote)
    ex = out["exec"]
    assert ex["exited"] is True and "not recorded" in ex["receipt"]
    assert unwritable.shape(out)["recorded"] is False   # the engine's own answer: not every outcome row is kept
    assert ex["receipt"] in (unwritable.ran(out) or ""), unwritable.ran(out)


# --- the taint mark of a wait, and a wait that fails twice ----------------------------------------

def test_wait_zero_marks_nothing_and_a_wait_marks_the_status_read_first(remote, monkeypatch):
    monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")
    marked = []
    monkeypatch.setattr(gates, "mark_tainted", lambda d, key: marked.append(key))
    _wire(monkeypatch, [DONE])
    _exec(remote, wait=0)
    assert not any(k.endswith("exec-status") for k in marked)   # no guest bytes read, no taint
    _exec(remote, wait=5)
    assert any(k.endswith("exec-status") for k in marked)


def test_a_failed_poll_whose_receipt_cannot_be_written_says_so(remote, monkeypatch):
    _wire(monkeypatch, [DONE], fail=RuntimeError("HTTP 500"))
    real = ledger_row.write
    monkeypatch.setattr(ledger_row, "write", lambda config, action, *a, **k:
                        None if action == "exec" else real(config, action, *a, **k))
    ex = _exec(remote)["exec"]
    assert "poll_error" in ex and "not recorded" in ex["receipt"]


def test_a_wait_whose_conversion_raises_anything_keeps_the_pid(remote, monkeypatch):
    class Odd:
        def __int__(self):
            raise RuntimeError("no")
    _wire(monkeypatch, [DONE])
    ex = _exec(remote, wait=Odd())["exec"]
    assert ex["pid"] == 4242 and "not confirmed" in ex["why"]
