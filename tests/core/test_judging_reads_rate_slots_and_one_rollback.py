# ruff: noqa: F811, I001  (the `remote_of` fixture is imported from the net tests, then used as an argument)
"""Judging reads taint nothing and keep nothing, a rollback and its safety snapshot take two rate slots,
and a capture is rolled back to once."""
from __future__ import annotations

import json
import os

import pytest
from test_a_rollback_takes_a_safety_snapshot_first import (  # noqa: F401
    GUESTS, STORAGES, Api, _paths, _plan, _posts, _rollback, _rows, _wire, remote_of,
)
from test_net_reads_taint_nothing import INJ, Hostile, _FIXED

from proximo.core.ledger import EXECUTING
from proximo.core import engine, governance, planner, safety_net, undo
from proximo.core import ledger_row
from proximo.core import task_wait

from proximo.core import gates
from proximo.errors import ProximoError

PVE_QEMU = GUESTS[0][4]
PVE_LXC = GUESTS[1][4]


@pytest.fixture
def grants(monkeypatch, tmp_path):
    g = tmp_path / "grants"
    g.mkdir()
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(g))
    return g


def _grant(g, cid):
    p = g / os.path.basename(gates.grant_path(cid))
    p.touch()
    return p


def _rollbacks(api, concrete, name="before"):
    return [p for p in _posts(api) if p.endswith(f"/snapshot/{name}/rollback")]


# --- the once-only guard compares the resolved id, whatever the spelling ------------------------------

@pytest.mark.parametrize("respell", ["full-hash", "eight-chars", "twelve-chars", "forty-chars"])
def test_a_capture_is_rolled_back_to_once_whatever_the_id_spelling(remote_of, monkeypatch, respell):
    api = _wire(monkeypatch)
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    ref = out["undo"]["id"]
    snap = out["undo"]["snapshot"]
    undo.restore(ref, config=remote_of("pve"), confirm=True)
    assert len(_rollbacks(api, PVE_QEMU, snap)) == 1
    full = next(r["entry_hash"] for r in _rows() if str(r.get("entry_hash", "")).startswith(ref))
    other = {"full-hash": full, "eight-chars": ref[:8], "twelve-chars": ref, "forty-chars": full[:40]}[respell]
    with pytest.raises(ProximoError, match="already rolled back"):
        undo.restore(other, config=remote_of("pve"), confirm=True)
    assert len(_rollbacks(api, PVE_QEMU, snap)) == 1
    # and the ledger names the capture by its resolved hash, whatever the caller typed
    restores = {r["detail"]["restores"] for r in _rows() if r["detail"].get("restores")}
    assert restores == {full}


def test_a_mixed_case_id_is_not_an_id_at_all(remote_of, monkeypatch):
    _wire(monkeypatch)
    ref = _rollback(remote_of, "pve", "qemu", PVE_QEMU)["undo"]["id"]
    with pytest.raises(ProximoError, match="at least 8 hex characters"):
        undo.restore(ref.upper() if ref.upper() != ref else "AbCdEf012345", config=remote_of("pve"), confirm=True)


def test_held_the_same_spelling_is_refused_a_second_time(remote_of, monkeypatch):
    api = _wire(monkeypatch)
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    ref, snap = out["undo"]["id"], out["undo"]["snapshot"]
    undo.restore(ref, config=remote_of("pve"), confirm=True)
    with pytest.raises(ProximoError, match="already rolled back"):
        undo.restore(ref, config=remote_of("pve"), confirm=True)
    assert len(_rollbacks(api, PVE_QEMU, snap)) == 1


class RollbackFails(Api):
    """A guest whose rollback task ends in an error while `fail_rollback` is set."""

    fail_rollback = False

    def call(self, method, path, params=None):
        if method == "GET" and "/tasks/" in path and self.fail_rollback:
            posts = [p for m, p, _ in self.calls if m == "POST"]
            if posts and posts[-1].endswith("/rollback"):
                self.calls.append((method, path, dict(params or {})))
                return {"status": "stopped", "exitstatus": "rollback failed: storage busy", "upid": "x"}
        return super().call(method, path, params)


def test_a_rollback_whose_task_failed_may_be_retried(remote_of, monkeypatch):
    """The capture is closed by a rollback that LANDED (or may have), not by one the vendor's task
    reported as failed: nothing was rolled back, so trying again discards no work."""
    api = RollbackFails()
    monkeypatch.setattr(engine, "_client", lambda p, c: api)
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    ref, snap = out["undo"]["id"], out["undo"]["snapshot"]
    api.fail_rollback = True
    first = undo.restore(ref, config=remote_of("pve"), confirm=True)
    assert first.get("status") == "failed"
    api.fail_rollback = False
    second = undo.restore(ref, config=remote_of("pve"), confirm=True)
    assert second.get("status") != "failed"
    assert len(_rollbacks(api, PVE_QEMU, snap)) == 2
    with pytest.raises(ProximoError, match="already rolled back"):          # and now it did land: once
        undo.restore(ref, config=remote_of("pve"), confirm=True)


def test_a_rollback_whose_wire_call_failed_may_be_retried(remote_of, monkeypatch):
    api = _wire(monkeypatch)
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    ref = out["undo"]["id"]
    api.fail_on = "/rollback"
    with pytest.raises(Exception):  # noqa: B017,PT011  (the vendor refused; the type is the wire's)
        undo.restore(ref, config=remote_of("pve"), confirm=True)
    api.fail_on = None
    assert undo.restore(ref, config=remote_of("pve"), confirm=True)["restores"] == ref


@pytest.mark.parametrize("how", ["crash-after-the-executing-row", "task-never-seen-to-finish"])
def test_a_rollback_that_may_have_landed_closes_the_capture_and_says_how_to_go_on(remote_of, monkeypatch, how):
    """Unknown reads as done: a second rollback over work that may already have been rolled back is
    the harm. The refusal says so and says what to read."""
    api = _wire(monkeypatch)
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    ref, snap = out["undo"]["id"], out["undo"]["snapshot"]
    full = next(r["entry_hash"] for r in _rows() if str(r.get("entry_hash", "")).startswith(ref))
    if how == "crash-after-the-executing-row":
        real = ledger_row.write

        def dying(config, action, row, *, outcome, detail, **kw):
            if action == "execute" and outcome != EXECUTING and detail.get("restores"):
                raise KeyboardInterrupt                      # the process dies after the POST, before any terminal row
            return real(config, action, row, outcome=outcome, detail=detail, **kw)
        monkeypatch.setattr(ledger_row, "write", dying)
        with pytest.raises(KeyboardInterrupt):
            undo.restore(ref, config=remote_of("pve"), confirm=True)
        monkeypatch.setattr(ledger_row, "write", real)
    else:
        monkeypatch.setattr(task_wait, "TASK_WAIT_DEFAULT", 0)
        undo.restore(ref, config=remote_of("pve"), confirm=True, wait=0)           # submitted, never polled
    n = len(_rollbacks(api, PVE_QEMU, snap))
    with pytest.raises(ProximoError, match="does not show how it ended") as caught:
        undo.restore(full, config=remote_of("pve"), confirm=True)
    assert "Read the guest and the vendor's task log" in str(caught.value) and "proximo_call" in str(caught.value)
    assert len(_rollbacks(api, PVE_QEMU, snap)) == n


# --- an attempt that is refused at the spend keeps no rate slot --------------------------------------

def test_a_rollback_refused_at_the_spend_costs_no_rate_slot(remote_of, monkeypatch, grants):
    monkeypatch.setenv("PROXIMO_RATE_MAX", "2")
    monkeypatch.setenv("PROXIMO_RATE_WINDOW", "600")
    api = _wire(monkeypatch)
    cid = _plan(remote_of, "pve", "qemu", PVE_QEMU)["consent_id"]
    grant = _grant(grants, cid)
    real = gates.spend_consent

    def racing(c, d):                           # another process spends the one grant right after our look
        grant.unlink()
        return real(c, d)
    monkeypatch.setattr(gates, "spend_consent", racing)
    with pytest.raises(ProximoError):
        _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    assert _posts(api) == []
    monkeypatch.setattr(gates, "spend_consent", real)
    _grant(grants, cid)                         # the operator approves again: the budget must still hold two
    _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    assert _paths(PVE_QEMU)[1] in _posts(api)


# --- the fixed vocabulary holds the device sentence --------------------------------------------------

def test_the_device_sentence_is_in_the_pinned_vocabulary(remote_of, monkeypatch):
    config = {"rootfs": "local-lvm:vm-100-disk-0", "mp0": f"/srv/{INJ},mp=/{INJ}"}
    api = Hostile(config=config, snapshot_config={"rootfs": "local-lvm:vm-100-disk-0"})
    monkeypatch.setattr(engine, "_client", lambda p, c: api)
    why = _plan(remote_of, "pve", "lxc", PVE_LXC)["safety_net"]["why"]
    assert INJ not in why and safety_net.DEVICE_REASON in why          # the premise holds ...
    assert any(rx.match(why) for rx in _FIXED)                        # ... and the vocabulary covers it


# --- a storage type that is not a string does not crash the net --------------------------------------

def test_an_unhashable_storage_type_is_unsettled_not_a_crash(remote_of, monkeypatch):
    api = _wire(monkeypatch, storages=[{"storage": "local-lvm", "type": ["lvmthin"]}])
    before = len(_rows())
    try:
        _rollback(remote_of, "pve", "qemu", PVE_QEMU)              # a TypeError must not escape here
    except ProximoError:
        pass
    assert _paths(PVE_QEMU)[1] in _posts(api) or any(r["action"] == "refuse" for r in _rows()[before:])


# --- held: judging skips taint and nothing else -------------------------------------------------------

def test_held_a_judging_read_still_receipts_ok(remote_of, monkeypatch):
    monkeypatch.setenv(gates.TAINT_TRACK_ENV, "1")
    _wire(monkeypatch)
    row = governance.table()[("pve", "GET", "/nodes/{node}/qemu/{vmid}/config")]
    engine.execute(row, {}, config=remote_of("pve"), path="/nodes/pve1/qemu/100/config",
                   judging=safety_net.JUDGING)
    last = _rows()[-1]
    assert last["action"] == "execute" and last["outcome"] == "ok" and last["detail"].get("untrusted") is True


def test_held_judging_has_no_effect_on_a_mutation(remote_of, monkeypatch, grants):
    """A mutation's own untrusted mark is unconditional: judging is only on the READ branch."""
    _wire(monkeypatch)
    row = governance.table()[("pve", "POST", "/nodes/{node}/qemu/{vmid}/snapshot")]
    with pytest.raises(ProximoError):
        engine.execute(row, {"snapname": "x"}, config=remote_of("pve"), path="/nodes/pve1/qemu/100/snapshot",
                       judging=safety_net.JUDGING)


def test_held_a_vendor_error_on_a_net_read_carries_no_text(remote_of, monkeypatch):
    class Loud(Api):
        def call(self, method, path, params=None):
            if method == "GET" and path.endswith("/config"):
                raise RuntimeError(f"HTTP 500: {INJ}")
            return super().call(method, path, params)
    api = Loud()
    monkeypatch.setattr(engine, "_client", lambda p, c: api)
    planned = _plan(remote_of, "pve", "qemu", PVE_QEMU)
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    with open(os.environ["PROXIMO_LEDGER_LOG"], encoding="utf-8") as f:
        ledger = f.read()
    assert INJ not in json.dumps([planned, out], default=str) and INJ not in ledger


def test_a_net_read_keeps_nothing_in_the_store(remote_of, monkeypatch, tmp_path):
    store_dir = tmp_path / "store"
    monkeypatch.setenv("PROXIMO_STORE", "1")
    monkeypatch.setenv("PROXIMO_STORE_DIR", str(store_dir))
    api = Hostile()
    monkeypatch.setattr(engine, "_client", lambda p, c: api)
    _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    hits = []
    for d, _, files in os.walk(store_dir):
        for f in files:
            with open(os.path.join(d, f), "rb") as fh:
                raw = fh.read()
            if f.endswith(".gz"):
                import gzip
                raw = gzip.decompress(raw)
            if INJ.encode() in raw:
                hits.append(os.path.relpath(os.path.join(d, f), store_dir))
    assert hits == []


# --- the shell lane's snapshot=true meets the rate budget before the grant is spent -------------------

def _with_ssh(estate, node):
    """The armed remote `lab/pve`, with an SSH destination for `node` in the sites file."""
    estate.change("pve", nodes={node: "pve"})
    return estate.remote("pve")


def test_shell_snapshot_on_the_last_slot_refuses_before_the_grant_is_spent(monkeypatch, tmp_path, armed_remote,
                                                                           estate):
    import test_a_container_command_takes_a_snapshot_first as ss
    armed_remote = _with_ssh(estate, ss.NODE)
    monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1")
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", ss.CT)
    monkeypatch.setattr(task_wait, "_SLEEP", lambda s: None)
    monkeypatch.setenv("PROXIMO_RATE_MAX", "1")
    monkeypatch.setenv("PROXIMO_RATE_WINDOW", "600")
    g = ss._grants(monkeypatch, tmp_path)
    api, sh = ss._wire(monkeypatch)
    ss._grant_the_command(armed_remote, g, snapshot=True)
    with pytest.raises(ProximoError, match="rate refused: over the budget of 1"):
        ss._exec(armed_remote, snapshot=True)
    assert list(g.iterdir()), "the operator's one grant was burned by a call that could never run"
    assert sh.calls == [] and not [p for m, p, _ in api.calls if m == "POST"]


# --- a wall that refuses only the net's snapshot is met before the grant is spent -------------------

def test_a_forbid_only_the_net_meets_is_shown_by_the_plan_and_refuses_before_the_grant_is_spent(
        remote_of, monkeypatch, grants):
    api = _wire(monkeypatch)
    cid = _plan(remote_of, "pve", "qemu", PVE_QEMU)["consent_id"]          # approved on a plan that saw no wall
    grant = _grant(grants, cid)
    monkeypatch.setenv("PROXIMO_FORBID", "description=")
    planned = _plan(remote_of, "pve", "qemu", PVE_QEMU)
    assert planned["allowed"] is False and planned["needs"] == "forbid" and "safety snapshot" in planned["reason"]
    with pytest.raises(ProximoError, match="forbid"):
        _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    assert _posts(api) == []
    assert grant.exists(), "the grant was spent on a rollback whose net could never be taken"
    assert not any(r["action"] == "consent_spent" for r in _rows())


def test_the_shell_lanes_snapshot_walls_are_shown_and_met_before_the_grant(monkeypatch, tmp_path, armed_remote,
                                                                          estate):
    import test_a_container_command_takes_a_snapshot_first as ss
    armed_remote = _with_ssh(estate, ss.NODE)
    monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1")
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", ss.CT)
    monkeypatch.setattr(task_wait, "_SLEEP", lambda s: None)
    g = ss._grants(monkeypatch, tmp_path)
    api, sh = ss._wire(monkeypatch)
    ss._grant_the_command(armed_remote, g, snapshot=True)
    monkeypatch.setenv("PROXIMO_FORBID", "description=")
    row = engine.resolve("pve", "POST", ss.EXEC)
    planned = planner.plan(row, {"command": ["id"], "snapshot": True}, ss.EXEC, config=armed_remote)
    assert planned["allowed"] is False and planned["needs"] == "forbid"
    with pytest.raises(ProximoError, match="forbid"):
        ss._exec(armed_remote, snapshot=True)
    assert list(g.iterdir()) and api.calls == [] and sh.calls == []


# --- what the net says of a mount, a CD-ROM, a storage type and a judgement it cannot finish -----------

def test_a_bind_mount_guest_does_not_also_list_the_names_no_storage_reason(remote_of, monkeypatch):
    """The path is the cause, named once; it is not a volume that 'names no storage'."""
    _wire(monkeypatch, config={"rootfs": "local-lvm:vm-100-disk-0", "mp0": "/srv/data,mp=/data"},
          snapshot_config={"rootfs": "local-lvm:vm-100-disk-0"})
    net = _plan(remote_of, "pve", "lxc", PVE_LXC)["safety_net"]
    assert safety_net.DEVICE_REASON in net["why"]
    assert not any("names no storage" in u for u in net.get("unsettled", []))


def test_a_passthrough_cdrom_does_not_cost_the_guest_its_net(remote_of, monkeypatch):
    """PVE's has_feature skips a CD-ROM drive, a passthrough `/dev/sr0` included."""
    _wire(monkeypatch, config={"scsi0": "local-lvm:vm-100-disk-0", "ide2": "/dev/sr0,media=cdrom"})
    net = _plan(remote_of, "pve", "qemu", PVE_QEMU)["safety_net"]
    assert net["taken"] is True and not net.get("unsettled")


@pytest.mark.parametrize("bad", [["lvmthin"], {"a": 1}, 5, None, True, "", ["a", ["b"]]])
def test_a_storage_type_that_is_not_text_is_unsettled_and_the_net_is_taken(remote_of, monkeypatch, bad):
    api = _wire(monkeypatch, storages=[{"storage": "local-lvm", "type": bad}])
    net = _plan(remote_of, "pve", "qemu", PVE_QEMU)["safety_net"]
    assert net["taken"] is True and "unknown" in net["unsettled"]
    assert _rollback(remote_of, "pve", "qemu", PVE_QEMU)["undo"]["captured"] is True
    assert _paths(PVE_QEMU)[0] in _posts(api)


def test_a_judgement_that_cannot_finish_is_unsettled_and_receipted_never_a_crash(remote_of, monkeypatch):
    _wire(monkeypatch)

    def boom(*a, **k):
        raise TypeError("unhashable type: 'list'")
    monkeypatch.setattr(safety_net, "judge_blocking", boom)
    net = _plan(remote_of, "pve", "qemu", PVE_QEMU)["safety_net"]
    assert net["taken"] is True and safety_net.JUDGEMENT_FAILED in net["unsettled"]
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    assert out["undo"]["captured"] is True and safety_net.JUDGEMENT_FAILED in out["undo"]["note"]
    executing = [r for r in _rows() if r["action"] == "execute" and r["outcome"] == "executing"][-1]
    assert safety_net.JUDGEMENT_FAILED in executing["detail"]["undo"]["note"]       # in the receipt


def test_a_judging_read_keeps_nothing_in_the_store_and_a_callers_read_does(remote_of, monkeypatch, tmp_path):
    from proximo.estate import store
    kept = []
    monkeypatch.setenv("PROXIMO_STORE", "1")
    monkeypatch.setenv("PROXIMO_STORE_DIR", str(tmp_path / "s"))
    monkeypatch.setattr(store, "keep", lambda *a, **k: kept.append(a))
    _wire(monkeypatch)
    row = governance.table()[("pve", "GET", "/nodes/{node}/qemu/{vmid}/snapshot")]
    engine.execute(row, {}, config=remote_of("pve"), path="/nodes/pve1/qemu/100/snapshot",
                   judging=safety_net.JUDGING)
    assert kept == []
    engine.execute(row, {}, config=remote_of("pve"), path="/nodes/pve1/qemu/100/snapshot")
    assert len(kept) == 1


def test_a_task_exit_status_never_reaches_the_caller_or_the_refusal_row(remote_of, monkeypatch):
    """The snapshot task's exit status can carry what a guest agent said. The refusal says a fixed
    word and the task's id (the id is what to read the real status by). The generic `task` row
    of any task, this one included, carries the vendor's status, because the operator reads
    the ledger for how each task ended."""
    _wire(monkeypatch, exitstatus=f"guest-fsfreeze-freeze failed: {INJ}")
    with pytest.raises(ProximoError) as e:
        _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    assert INJ not in str(e.value) and "the vendor's task ended in an error" in str(e.value)
    refuse = [r for r in _rows() if r["action"] == "refuse"][-1]
    assert INJ not in json.dumps(refuse) and str(refuse["detail"]["upid"]).startswith("UPID:")


# --- two undos racing -------------------------------------------------------------------------------------

def test_two_undos_racing_roll_back_once(remote_of, monkeypatch):
    """Both see a clean ledger. The lock beside it holds the once-check and the rollback together,
    so the second sees the first's rows and is refused."""
    import threading
    import time as _time
    api = _wire(monkeypatch)
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    ref, snap = out["undo"]["id"], out["undo"]["snapshot"]
    real = engine.execute

    def slow(row, args=None, **kw):
        if kw.get("restores"):
            _time.sleep(0.15)                       # widen the window between the check and the write
        return real(row, args, **kw)
    monkeypatch.setattr(engine, "execute", slow)
    results = []

    def attempt():
        try:
            results.append(("ran", undo.restore(ref, config=remote_of("pve"), confirm=True)))
        except ProximoError as exc:
            results.append(("refused", str(exc)))
    threads = [threading.Thread(target=attempt) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert sorted(k for k, _ in results) == ["ran", "refused"]
    assert len(_rollbacks(api, PVE_QEMU, snap)) == 1


CAPTURE = "ab" * 32


@pytest.mark.timing
def test_the_undo_lock_excludes_another_process_on_the_same_capture_only(tmp_path):
    """A second process holds the lock file of THIS capture; the call waits for it. Another capture's
    lock is a different file and does not wait."""
    import subprocess
    import sys
    import time as _time

    from proximo.core.ledger import LedgerConfig
    ledger_config = LedgerConfig(ledger_log_path=str(tmp_path / "audit.log"))
    (tmp_path / ".proximo-undo").mkdir()
    script = "\n".join(["import fcntl, os, sys, time",
                        "fd = os.open(sys.argv[1], os.O_RDWR | os.O_CREAT, 0o600)",
                        "fcntl.flock(fd, fcntl.LOCK_EX)",
                        "print('held', flush=True)",
                        "time.sleep(1.2)"])
    holder = subprocess.Popen([sys.executable, "-c", script, str(tmp_path / ".proximo-undo" / f"{CAPTURE}.lock")],  # noqa: S603
                              stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout.readline().strip() == "held"
        start = _time.monotonic()
        with undo._once_lock(ledger_config, "cd" * 32):
            assert _time.monotonic() - start < 0.5            # another capture: no wait
        start = _time.monotonic()
        with undo._once_lock(ledger_config, CAPTURE):
            assert _time.monotonic() - start > 0.5            # the same capture: it blocked until the other let go
    finally:
        holder.kill()
        holder.wait()


def test_a_restore_recorded_under_a_short_spelling_still_closes_the_capture(remote_of, monkeypatch):
    """A ledger can hold a row with a 12-character `restores`, and the guard reads it: the capture's
    resolved hash starts with what the row holds."""
    api = _wire(monkeypatch)
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    ref, snap = out["undo"]["id"], out["undo"]["snapshot"]
    row = governance.table()[("pve", "POST", "/nodes/{node}/qemu/{vmid}/snapshot/{snapname}/rollback")]
    old_style = _paths(PVE_QEMU, snap)[1]
    # `restores` holds the short id, not the resolved hash
    engine.execute(row, {"start": True}, config=remote_of("pve"), path=old_style, restores=ref)
    full = next(r["entry_hash"] for r in _rows() if str(r.get("entry_hash", "")).startswith(ref))
    n = len(_rollbacks(api, PVE_QEMU, snap))
    with pytest.raises(ProximoError, match="already rolled back"):
        undo.restore(full, config=remote_of("pve"), confirm=True)
    assert len(_rollbacks(api, PVE_QEMU, snap)) == n
