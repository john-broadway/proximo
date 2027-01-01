"""Task wait: a task-backed mutation reports finished, not just submitted.

A migrate, backup, clone or snapshot that the vendor ACCEPTS is not yet FINISHED. A UPID
alone is an answer that a small model cannot use. One helper, `task_wait.poll_task`, holds the
contract: a failed or timed-out task is a RESULT, never an exception, and `succeeded` is
fail-closed. The engine polls the task-status path of the product through the client that it
already built, and writes one ledger row for the whole wait.
"""
from __future__ import annotations

import json
import os

import pytest

from proximo.core import engine, task_wait
from proximo.core.row import Row
from proximo.errors import ProximoError
from proximo.vendor import wire


@pytest.fixture
def armed(armed_remote, tmp_path):
    """The shared armed remote (conftest), in the (config, _, tmp) shape that these tests use."""
    return armed_remote, None, tmp_path


def _row_of(monkeypatch, product, method, path):
    row = engine.resolve(product, method, path)
    return Row(**{**row.__dict__})


def _rows() -> list[dict]:
    with open(os.environ["PROXIMO_LEDGER_LOG"], encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


UPID = "UPID:pve1:000A1B2C:0D3E4F50:68DA0000:qmstart:100:root@pam:"
CONFIG_PATH = "/nodes/pve1/qemu/100/status/start"


class Sequence:
    """A wire that answers the mutation with a UPID and the status polls in order. The last
    answer repeats, so a wait that outlives the script keeps seeing it."""

    def __init__(self, answer=UPID, polls=()):
        self.calls: list[tuple[str, str, dict]] = []
        self.answer = answer
        self.polls = list(polls)

    def call(self, method, path, params=None):
        self.calls.append((method, path, dict(params or {})))
        if method != "GET":
            return self.answer
        return self.polls.pop(0) if len(self.polls) > 1 else (self.polls[0] if self.polls else {})


def _no_sleep(monkeypatch, step: float = 0.0):
    """A clock the test owns: `_SLEEP` advances it by the seconds asked (or `step`), so a
    timeout is reached by counting, never by waiting."""
    now = [0.0]

    def sleep(s):
        now[0] += step if step else s

    monkeypatch.setattr(task_wait, "_SLEEP", sleep)
    monkeypatch.setattr(task_wait, "_CLOCK", lambda: now[0])
    return now


def _start_row(monkeypatch):
    return _row_of(monkeypatch, "pve", "POST", "/nodes/{node}/qemu/{vmid}/status/start")


# --- the helper: a failed or timed-out task is a result -----------------------------------------

def test_the_wait_polls_until_the_task_stops_and_counts_the_polls(monkeypatch):
    _no_sleep(monkeypatch)
    answers = iter([{"status": "running"}, {"status": "running"}, {"status": "stopped", "exitstatus": "OK"}])
    out = task_wait.poll_task(lambda: next(answers), timeout=30, interval=2)
    assert out == {"finished": True, "succeeded": True, "status": "stopped", "exitstatus": "OK",
                   "timed_out": False, "polls": 3}


def test_a_stopped_task_without_ok_is_not_a_success(monkeypatch):
    _no_sleep(monkeypatch)
    out = task_wait.poll_task(lambda: {"status": "stopped", "exitstatus": "unable to start"}, timeout=5, interval=1)
    assert out["finished"] and out["succeeded"] is False and out["exitstatus"] == "unable to start"
    out = task_wait.poll_task(lambda: {"status": "stopped"}, timeout=5, interval=1)
    assert out["finished"] and out["succeeded"] is False and out["exitstatus"] is None


def test_a_wait_that_outlives_its_timeout_says_so(monkeypatch):
    now = _no_sleep(monkeypatch)
    polls = []
    out = task_wait.poll_task(lambda: polls.append(1) or {"status": "running"}, timeout=7, interval=2)
    assert out["timed_out"] is True and out["finished"] is False and out["succeeded"] is False
    assert out["status"] == "running" and out["polls"] == len(polls) == 5   # 0, 2, 4, 6, 8 s: one past
    assert now[0] >= 7                                                        # the clock did move


def test_an_api_error_from_the_poll_still_raises(monkeypatch):
    _no_sleep(monkeypatch)

    def _boom():
        raise ConnectionError("gone")

    with pytest.raises(ConnectionError):
        task_wait.poll_task(_boom, timeout=5, interval=1)


@pytest.mark.parametrize("upid,node", [
    (UPID, "pve1"),
    ("UPID:pbs-a:00001B2C:0000000A:00000001:68DA0000:backup:store:root@pam:", "pbs-a"),
    ("UPID:pmg1:00001B2C:0D3E4F50:68DA0000:pmgbackup::root@pam:", "pmg1"),
    ("pve:lab!UPID:pve1:000A1B2C:0D3E4F50:68DA0000:qmstart:100:root@pam:", "pve1"),   # PDM's remote form
    ("UPID:pve1:000A1B2C:0D3E4F50:68DA0000:qmstart:100:root@pam!proximo:", "pve1"),   # a token's own !
    ("pve:lab!UPID:pve1:000A1B2C:0D3E4F50:68DA0000:qmstart:100:root@pam!tok:", "pve1"),
    ("UPID:pbs-a:00001B2C:0000000A:00000001:68DA0000:backup:store\\x3ahost\\x2fvm\\x2f100:root@pam:",
     "pbs-a"),                                                                        # PBS escapes
    ("UPID:pve1/../x:000A1B2C:0D3E4F50:68DA0000:qmstart:100:root@pam:", None),        # a slash is a path
    ("UPID:pve1:000A%2F:0D3E4F50:68DA0000:qmstart:100:root@pam:", None),              # so is an escape
    ("done", None),
    (None, None),
    ({"status": "ok"}, None),
])
def test_upid_node_reads_the_node_from_a_upid_and_nothing_else(upid, node):
    assert task_wait.upid_node(upid) == node


# --- the seam: a task-backed mutation ---------------------------------------------------------

def test_a_task_backed_mutation_reports_finished_and_polls_the_node_the_upid_names(armed, monkeypatch):
    # The UPID names a node the path does not (a cluster call's task runs where the vendor says):
    # with both `pve1` this test could not tell the UPID's node from the path's.
    upid = UPID.replace("UPID:pve1:", "UPID:pve2:")
    config, _, _ = armed
    _no_sleep(monkeypatch)
    w = Sequence(answer=upid,
                 polls=[{"status": "running"}, {"status": "running"}, {"status": "stopped", "exitstatus": "OK"}])
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    out = engine.execute(_start_row(monkeypatch), {}, config=config, path=CONFIG_PATH, wait=30)
    assert out["data"] == upid
    assert out["task"] == {"upid": upid, "finished": True, "succeeded": True, "status": "stopped",
                           "exitstatus": "OK", "timed_out": False, "polls": 3, "seconds": 4}
    gets = [p for m, p, _ in w.calls if m == "GET"]
    assert gets == [f"/nodes/pve2/tasks/{upid}/status"] * 3       # the node from the UPID, not the call
    rows = [r for r in _rows() if r["action"] in ("execute", "task")]
    assert [r["outcome"] for r in rows] == ["executing", "submitted", "finished"]
    task = rows[-1]
    assert task["detail"]["upid"] == upid and task["detail"]["polls"] == 3
    assert task["detail"]["intent"] == rows[0]["detail"]["intent"]   # the same intent closes it


def test_a_failed_task_is_a_result_with_the_vendors_reason_on_the_ledger(armed, monkeypatch):
    config, _, _ = armed
    _no_sleep(monkeypatch)
    reason = "unable to start: storage 'https://pve.example.invalid:8006/x' at 192.0.2.7:8007 is down"
    w = Sequence(polls=[{"status": "stopped", "exitstatus": reason}])
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    out = engine.execute(_start_row(monkeypatch), {}, config=config, path=CONFIG_PATH, wait=30)
    assert out["task"]["succeeded"] is False and out["task"]["finished"] is True
    assert out["task"]["exitstatus"] == reason                               # the vendor's words, as sent
    row = [r for r in _rows() if r["action"] == "task"][-1]
    assert row["outcome"] == "failed"
    assert row["detail"]["exitstatus"] == reason


def test_a_timed_out_wait_is_a_result_and_a_row(armed, monkeypatch):
    config, _, _ = armed
    now = _no_sleep(monkeypatch)
    w = Sequence(polls=[{"status": "running"}])
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    out = engine.execute(_start_row(monkeypatch), {}, config=config, path=CONFIG_PATH, wait=5)
    assert out["task"]["timed_out"] is True and out["task"]["finished"] is False
    assert out["task"]["polls"] == 4 and now[0] >= 5     # 0, 2, 4, 6 s: the last poll is past the deadline
    row = [r for r in _rows() if r["action"] == "task"][-1]
    assert row["outcome"] == "timed_out" and row["detail"]["seconds"] >= 5


def test_wait_zero_submits_only_and_the_row_says_submitted(armed, monkeypatch):
    config, _, _ = armed
    _no_sleep(monkeypatch)
    w = Sequence(polls=[{"status": "stopped", "exitstatus": "OK"}])
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    out = engine.execute(_start_row(monkeypatch), {}, config=config, path=CONFIG_PATH, wait=0)
    assert out["task"] == {"upid": UPID, "finished": False, "succeeded": False, "status": None,
                           "exitstatus": None, "timed_out": False, "polls": 0, "seconds": 0}
    assert [m for m, _, _ in w.calls] == ["POST"]                     # nothing polled
    rows = [r for r in _rows() if r["action"] in ("execute", "task")]
    assert [r["outcome"] for r in rows] == ["executing", "submitted"]


def test_an_answer_that_is_not_a_task_is_ok_and_carries_no_task(armed, monkeypatch):
    config, _, _ = armed
    w = Sequence(answer=None)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    out = engine.execute(_start_row(monkeypatch), {}, config=config, path=CONFIG_PATH, wait=30)
    assert "task" not in out and [m for m, _, _ in w.calls] == ["POST"]
    rows = [r for r in _rows() if r["action"] in ("execute", "task")]
    assert [r["outcome"] for r in rows] == ["executing", "ok"]


def test_a_task_id_that_is_not_a_upid_shape_is_reported_and_never_polled(armed, monkeypatch):
    """The UPID is vendor bytes going back into a URL path: a slash or an escape in it is a path
    the vendor wrote, not a task to poll."""
    config, _, _ = armed
    bad = "UPID:pve1/../access:000A1B2C:0D3E4F50:68DA0000:qmstart:100:root@pam:"
    w = Sequence(answer=bad, polls=[{"status": "stopped", "exitstatus": "OK"}])
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    out = engine.execute(_start_row(monkeypatch), {}, config=config, path=CONFIG_PATH, wait=30)
    assert out["data"] == bad and out["task"]["polls"] == 0 and "not polled" in out["task"]["why"]
    assert [m for m, _, _ in w.calls] == ["POST"]
    rows = [r for r in _rows() if r["action"] in ("execute", "task")]
    assert [r["outcome"] for r in rows] == ["executing", "submitted"]      # it said UPID: never ok
    assert rows[1]["detail"]["upid"] == bad


def test_a_token_started_task_is_polled(armed, monkeypatch):
    """The core authenticates by token, so the vendor's UPID ends `root@pam!proximo:`. The split
    on `!` for PDM's prefix does not read such a task as no task: the task is polled."""
    config, _, _ = armed
    _no_sleep(monkeypatch)
    tok_upid = "UPID:pve1:000A1B2C:0D3E4F50:68DA0000:qmstart:100:root@pam!proximo:"
    w = Sequence(answer=tok_upid, polls=[{"status": "stopped", "exitstatus": "OK"}])
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    out = engine.execute(_start_row(monkeypatch), {}, config=config, path=CONFIG_PATH, wait=30)
    assert out["task"]["succeeded"] is True and out["task"]["polls"] == 1
    assert [p for m, p, _ in w.calls if m == "GET"] == [f"/nodes/pve1/tasks/{tok_upid}/status"]
    rows = [r for r in _rows() if r["action"] in ("execute", "task")]
    assert [r["outcome"] for r in rows] == ["executing", "submitted", "finished"]
    assert rows[1]["detail"]["upid"] == tok_upid                          # the id on the submitted row


def test_a_pbs_task_with_escapes_in_its_worker_id_is_polled(armed, monkeypatch, tmp_path):
    config, _, _ = armed
    _no_sleep(monkeypatch)
    pbs = wire.Remote("pbs", "https://pbs.invalid:8007/api2/json", str(tmp_path / "token"))
    upid = "UPID:pbs-a:00001B2C:0000000A:00000001:68DA0000:prune:store\\x3ahost\\x2fvm\\x2f100:root@pam!tok:"
    w = Sequence(answer=upid, polls=[{"status": "stopped", "exitstatus": "OK"}])
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    row = _row_of(monkeypatch, "pbs", "POST", "/admin/prune/{id}/run")
    out = engine.execute(row, {}, config=pbs, path="/admin/prune/p1/run", wait=30)
    assert out["task"]["succeeded"] is True
    assert [p for m, p, _ in w.calls if m == "GET"] == [f"/nodes/pbs-a/tasks/{upid}/status"]


def test_a_poll_that_fails_is_receipted_and_the_id_still_comes_back(armed, monkeypatch):
    """The vendor accepted the work. A poll failure must not turn into an exception that loses
    the id, because a caller would then send the call again. It must not turn into a wire failure
    with no row."""
    import httpx
    config, _, _ = armed
    _no_sleep(monkeypatch)
    req = httpx.Request("GET", "https://pve.example.invalid:8006/api2/json/x")

    class Flaky(Sequence):
        def call(self, method, path, params=None):
            self.calls.append((method, path, dict(params or {})))
            if method != "GET":
                return UPID
            if len(self.calls) >= 3:
                raise httpx.HTTPStatusError(f"Server error '503' for url '{req.url}'", request=req,
                                            response=httpx.Response(503, request=req))
            return {"status": "running"}

    w = Flaky()
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    out = engine.execute(_start_row(monkeypatch), {}, config=config, path=CONFIG_PATH, wait=30)
    assert out["data"] == UPID and out["task"]["upid"] == UPID and out["task"]["finished"] is False
    assert out["task"]["poll_error"] == {"error": "HTTPStatusError", "status": 503} and out["task"]["polls"] == 2
    rows = [r for r in _rows() if r["action"] in ("execute", "task")]
    assert [r["outcome"] for r in rows] == ["executing", "submitted", "error"]
    assert rows[-1]["detail"]["poll_error"] == {"error": "HTTPStatusError", "status": 503}
    assert rows[-1]["detail"]["upid"] == UPID and "pve.example.invalid" not in json.dumps(rows)


def test_the_exit_text_is_whole_in_the_answer_and_the_ledger_with_its_secret_redacted(armed, monkeypatch):
    config, _, _ = armed
    _no_sleep(monkeypatch)
    from proximo.secret_file import register_secret
    register_secret("hunter2-shape-secret")
    reason = "failed: token hunter2-shape-secret at https://pve.example.invalid:8006/x " + "A" * 5000
    w = Sequence(polls=[{"status": "stopped", "exitstatus": reason}])
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    out = engine.execute(_start_row(monkeypatch), {}, config=config, path=CONFIG_PATH, wait=30)
    given = reason.replace("hunter2-shape-secret", "<redacted>")             # the one value removed
    assert out["task"]["exitstatus"] == given                                 # whole, uncut
    kept = [r for r in _rows() if r["action"] == "task"][-1]["detail"]["exitstatus"]
    assert kept == given                                                      # whole on the receipt too
    assert "https://pve.example.invalid:8006/x" in kept and len(kept) > 5000  # the URL stands, nothing is cut


def test_an_unshaped_id_lands_on_the_row_whole_with_its_secret_redacted(armed, monkeypatch):
    """Odd vendor bytes go on the row whole with the secret redacted, never raw into the hash chain."""
    from proximo.secret_file import register_secret
    config, _, _ = armed
    register_secret("hunter2-shape-secret")
    odd = "UPID: hunter2-shape-secret at https://pve.example.invalid:8006/x " + "A" * 20000
    w = Sequence(answer=odd)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    out = engine.execute(_start_row(monkeypatch), {}, config=config, path=CONFIG_PATH, wait=30)
    raw = open(os.environ["PROXIMO_LEDGER_LOG"], encoding="utf-8").read()
    assert "hunter2-shape-secret" not in raw
    row = [r for r in _rows() if r["outcome"] == "submitted"][-1]
    assert row["detail"]["upid"] == odd.replace("hunter2-shape-secret", "<redacted>")    # the vendor's words, whole
    assert out["task"]["upid"] == row["detail"]["upid"] and out["task"]["polls"] == 0


def test_a_failed_poll_carries_the_last_status_it_saw(armed, monkeypatch):
    config, _, _ = armed
    _no_sleep(monkeypatch)

    class Flaky(Sequence):
        def call(self, method, path, params=None):
            self.calls.append((method, path, dict(params or {})))
            if method != "GET":
                return UPID
            if len(self.calls) >= 3:
                raise ConnectionError("gone")
            return {"status": "running"}

    monkeypatch.setattr(engine, "_client", lambda product, c=None: Flaky())
    out = engine.execute(_start_row(monkeypatch), {}, config=config, path=CONFIG_PATH, wait=30)
    assert out["task"]["status"] == "running" and out["task"]["poll_error"] == {"error": "ConnectionError"}
    row = [r for r in _rows() if r["action"] == "task"][-1]
    assert row["detail"]["status"] == "running"


def test_the_undo_capture_does_not_close_a_twins_executing_row_either(armed, monkeypatch):
    """Same class as the wait's receipt: the UNDO capture is written BEFORE its own executing
    row, and a twin's capture does not close a stranded first executing row."""
    from proximo.core.ledger import in_flight
    config, _, _ = armed
    w = Sequence(answer=None)
    w.call = lambda m, p, params=None: {"memory": "1"} if m == "GET" else None
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    row = _row_of(monkeypatch, "pve", "PUT", "/nodes/{node}/qemu/{vmid}/config")
    engine.execute(row, {"memory": "2"}, config=config, path="/nodes/pve1/qemu/101/config")
    rows = [r for r in _rows() if r["action"] in ("undo_point", "execute")]
    undo_point, executing, ok = rows
    assert undo_point["action"] == "undo_point" and in_flight(rows) == []
    stranded = dict(executing)
    assert [e["outcome"] for e in in_flight([stranded, undo_point, executing, ok])] == ["executing"]


def test_the_waits_receipt_does_not_close_a_twins_executing_row(armed, monkeypatch):
    """An intent has three rows (executing, submitted, task). The task row closes the executing
    row of its own call only, so a twin's stranded executing row stays in flight."""
    from proximo.core.ledger import in_flight
    config, _, _ = armed
    _no_sleep(monkeypatch)
    w = Sequence(polls=[{"status": "stopped", "exitstatus": "OK"}])
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    engine.execute(_start_row(monkeypatch), {}, config=config, path=CONFIG_PATH, wait=30)
    rows = [r for r in _rows() if r["action"] in ("execute", "task")]
    executing, submitted, task = rows
    assert in_flight([executing, submitted, task]) == []
    twin = dict(executing)                                   # an identical op, overlapping, stranded
    assert [e["outcome"] for e in in_flight([executing, submitted, twin, task])] == ["executing"]


def test_a_pdm_remote_task_polls_the_remote_path_from_the_governed_path(armed, monkeypatch, tmp_path):
    config, _, _ = armed
    _no_sleep(monkeypatch)
    pdm = wire.Remote("pdm", "https://pdm.invalid:8443/api2/json", str(tmp_path / "token"))
    remote_upid = "pve:lab!" + UPID
    w = Sequence(answer=remote_upid, polls=[{"status": "stopped", "exitstatus": "OK"}])
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    row = _row_of(monkeypatch, "pdm", "POST", "/pve/remotes/{remote}/qemu/{vmid}/shutdown")
    out = engine.execute(row, {}, config=pdm, path="/pve/remotes/lab/qemu/100/shutdown", wait=30)
    assert out["task"]["succeeded"] is True
    assert [p for m, p, _ in w.calls if m == "GET"] == [f"/pve/remotes/lab/tasks/{remote_upid}/status"]


def test_the_wait_is_clamped_to_0_600(armed, monkeypatch):
    config, _, _ = armed
    now = _no_sleep(monkeypatch)
    w = Sequence(polls=[{"status": "running"}])
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    out = engine.execute(_start_row(monkeypatch), {}, config=config, path=CONFIG_PATH, wait=10_000)
    assert out["task"]["timed_out"] is True and 600 <= now[0] < 610
    w2 = Sequence(polls=[{"status": "stopped", "exitstatus": "OK"}])
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w2)
    out = engine.execute(_start_row(monkeypatch), {}, config=config, path=CONFIG_PATH, wait=-5)
    assert out["task"]["polls"] == 0


# --- the second way in: a status read with wait=, for a UPID in hand ---------------------------

def test_a_status_read_with_wait_polls_until_the_task_stops(armed, monkeypatch):
    config, _, _ = armed
    _no_sleep(monkeypatch)

    class Status(Sequence):
        def call(self, method, path, params=None):
            self.calls.append((method, path, dict(params or {})))
            return self.polls.pop(0) if len(self.polls) > 1 else self.polls[0]

    w = Status(polls=[{"status": "running"}, {"status": "running"}, {"status": "stopped", "exitstatus": "OK"}])
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    row = engine.resolve("pve", "GET", "/nodes/{node}/tasks/{upid}/status")
    path = f"/nodes/pve1/tasks/{UPID}/status"
    out = engine.execute(row, {}, config=config, path=path, wait=30)
    assert out["data"] == {"status": "stopped", "exitstatus": "OK"}
    assert out["task"]["succeeded"] is True and out["task"]["polls"] == 3 and out["task"]["upid"] == UPID
    assert len(w.calls) == 3 and all(p == path for _, p, _ in w.calls)
    rows = [r for r in _rows() if r["action"] in ("execute", "task")]
    assert [r["outcome"] for r in rows] == ["ok"]      # a read is one row; the wait rides in it
    assert rows[0]["detail"]["polls"] == 3


def test_a_read_with_wait_on_a_path_that_is_not_a_task_status_is_refused(armed, monkeypatch):
    config, _, _ = armed
    w = Sequence(answer={"status": "running"})
    sent = []
    w.call = lambda m, p, params=None: sent.append(p) or {"x": 1}
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    row = engine.resolve("pve", "GET", "/nodes/{node}/status")
    with pytest.raises(ProximoError, match="wait"):
        engine.execute(row, {}, config=config, path="/nodes/pve1/status", wait=5)
    assert sent == []                                   # the refusal is before the wire: Proxmox got no request
    new = _rows()
    assert [r["action"] for r in new] == ["refuse"] and "wait=" in new[0]["detail"]["reason"]
