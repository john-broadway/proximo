"""The rollback safety net stands against the cases that could drop it or make its plan false.

The net judges only the volumes that PVE checks for a rollback. The plan says when the storage is not
settled and when it could not read the snapshot list. A grant holds what the plan said about the net,
so a rollback never runs with less protection than the operator approved.
"""
# ruff: noqa: F811, I001  (the `remote_of` fixture is imported from the net tests, then used as an argument)
from __future__ import annotations

import os

import pytest
from test_a_rollback_takes_a_safety_snapshot_first import (  # noqa: F401
    GUESTS,
    Api,
    _paths,
    _plan,
    _posts,
    _rollback,
    _rows,
    _wire,
    remote_of,
)

from proximo.core import engine, governance, planner, undo

from proximo.core import gates
from proximo.errors import ProximoError

PVE_QEMU = GUESTS[0][4]
PVE_LXC = GUESTS[1][4]
PDM_QEMU = GUESTS[2][4]


# --- the net judges only the volumes that PVE checks on rollback -------------------------------
# pve-guest-common AbstractConfig::snapshot_rollback runs __snapshot_rollback_vol_possible via
# foreach_volume over the SNAPSHOT's config: no include_unused, vmstate handled apart. A volume
# outside that set cannot make the rollback refuse, so a blocking storage there is no reason to
# drop the net.

def test_an_unused_volume_on_zfs_does_not_drop_the_net(remote_of, monkeypatch):
    api = _wire(monkeypatch, config={"scsi0": "local-lvm:vm-100-disk-0", "unused0": "tank:vm-100-disk-1"},
                snapshot_config={"scsi0": "local-lvm:vm-100-disk-0"})
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    assert out["undo"]["captured"] is True and _paths(PVE_QEMU)[0] in _posts(api)


def test_a_vmstate_on_zfs_does_not_drop_the_net(remote_of, monkeypatch):
    api = _wire(monkeypatch, config={"scsi0": "local-lvm:vm-100-disk-0"},
                snapshot_config={"vmstate": "tank:vm-100-state-before", "scsi0": "local-lvm:vm-100-disk-0"})
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    assert out["undo"]["captured"] is True and _paths(PVE_QEMU)[0] in _posts(api)


def test_a_disk_added_after_the_named_snapshot_does_not_drop_the_net(remote_of, monkeypatch):
    api = _wire(monkeypatch, config={"scsi0": "local-lvm:vm-100-disk-0", "scsi1": "tank:vm-100-disk-1"},
                snapshot_config={"scsi0": "local-lvm:vm-100-disk-0"})
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    assert out["undo"]["captured"] is True and _paths(PVE_QEMU)[0] in _posts(api)


def test_a_containers_unused_volume_on_zfs_does_not_drop_the_net(remote_of, monkeypatch):
    api = _wire(monkeypatch, config={"rootfs": "local-lvm:subvol-100-disk-0", "unused0": "tank:subvol-100-disk-1"},
                snapshot_config={"rootfs": "local-lvm:subvol-100-disk-0"})
    out = _rollback(remote_of, "pve", "lxc", PVE_LXC)
    assert out["undo"]["captured"] is True and _paths(PVE_LXC)[0] in _posts(api)


# --- `zfs` (ZFS over iSCSI) is settled, and it blocks ------------------------------------------
# pve-storage ZFSPlugin.pm: `use base qw(PVE::Storage::ZFSPoolPlugin)`, type 'zfs', no override
# of volume_rollback_is_possible: it dies "not most recent snapshot" exactly like zfspool.

def test_zfs_over_iscsi_takes_no_net(remote_of, monkeypatch):
    api = _wire(monkeypatch, config={"scsi0": "iscsi-zfs:vm-100-disk-0"},
                storages=[{"storage": "iscsi-zfs", "type": "zfs"}])
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    assert out["undo"]["captured"] is False and _paths(PVE_QEMU)[0] not in _posts(api)


# --- PDM's node storage list is a STATUS list: the chain flag is never there ----------------------
# PDM GET /pve/remotes/{remote}/nodes/{node}/storage is "Get status for all datastores" (vendor
# schema), PVE's /nodes/{node}/storage. The flag snapshot-as-volume-chain lives only in /storage config.
# With a chained qcow2 dir behind PDM, the net is taken and the rollback can then fail. So the plan
# says beforehand that the storage is not settled.

def test_a_dir_behind_pdm_is_not_settled(remote_of, monkeypatch):
    _wire(monkeypatch, config={"scsi0": "local:100/vm-100-disk-0.qcow2"},
          storages=[{"storage": "local", "type": "dir", "active": 1, "enabled": 1}])   # what a status list holds
    planned = _plan(remote_of, "pdm", "qemu", PDM_QEMU, node="pve1")
    assert planned["safety_net"].get("unsettled")


# --- the plan promises no net when it could not read the snapshot list -------------------------

def test_a_plan_whose_read_of_the_record_failed_does_not_promise_the_net(remote_of, monkeypatch):
    _wire(monkeypatch, unreadable=("/snapshot",))
    planned = _plan(remote_of, "pve", "qemu", PVE_QEMU)
    with pytest.raises(ProximoError, match="could not confirm"):
        _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    assert planned["safety_net"]["taken"] is False or planned["safety_net"].get("why")


def test_a_plan_whose_read_of_the_record_failed_says_execute_will_refuse(remote_of, monkeypatch):
    _wire(monkeypatch, unreadable=("/snapshot",))
    net = _plan(remote_of, "pve", "qemu", PVE_QEMU)["safety_net"]
    assert "could not confirm" in net["why"] and "refused unless it can be confirmed" in net["why"]


# --- a snapshot that is refused before the wire ------------------------------------------------

@pytest.fixture
def forbid_post(monkeypatch):
    monkeypatch.setenv(gates.TAINT_FORBID_ENV, "POST")


def test_a_snapshot_refused_before_the_wire_does_not_claim_an_orphan(remote_of, monkeypatch):
    """Nothing was sent: the sentence about a snapshot the vendor may have created is not said."""
    api = _wire(monkeypatch)
    real = engine.execute

    def wall(row, args=None, **kw):
        if kw.get("net_of") is not None:
            raise ProximoError("a wall in front of the snapshot")
        return real(row, args, **kw)
    monkeypatch.setattr(engine, "execute", wall)
    with pytest.raises(ProximoError) as e:
        _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    said = str(e.value)
    assert "Nothing was sent to the vendor" in said and "if the vendor created it anyway" not in said
    assert _posts(api) == []
    assert "snapshot" not in _rows()[-1]["detail"]


# --- the grant holds what the plan said about the net ------------------------------------------

def test_a_grant_approved_on_net_taken_does_not_run_a_rollback_with_no_net(remote_of, monkeypatch, tmp_path):
    g = tmp_path / "grants"
    g.mkdir()
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(g))
    api = _wire(monkeypatch)                                   # lvmthin: the plan says the net is taken
    planned = _plan(remote_of, "pve", "qemu", PVE_QEMU)
    assert planned["safety_net"]["taken"] is True
    grant = g / os.path.basename(gates.grant_path(planned["consent_id"]))
    grant.touch()
    api.config["scsi0"] = "tank:vm-100-disk-0"                 # the guest's config moves before execute
    api.snapshot_config = api.config
    with pytest.raises(ProximoError, match="the safety net changed since the plan"):
        _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    assert _posts(api) == [] and grant.exists()                # nothing written, the grant not spent


def test_a_grant_approved_on_net_skipped_does_not_run_a_rollback_that_would_take_one(
        remote_of, monkeypatch, tmp_path):
    g = tmp_path / "grants"
    g.mkdir()
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(g))
    api = _wire(monkeypatch, config={"scsi0": "tank:vm-100-disk-0"})
    planned = _plan(remote_of, "pve", "qemu", PVE_QEMU)
    assert planned["safety_net"]["taken"] is False
    (g / os.path.basename(gates.grant_path(planned["consent_id"]))).touch()
    api.config["scsi0"] = "local-lvm:vm-100-disk-0"
    api.snapshot_config = api.config
    with pytest.raises(ProximoError, match="the safety net changed since the plan"):
        _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    assert _posts(api) == []


def test_the_grant_for_the_plan_as_shown_still_runs_and_is_spent(remote_of, monkeypatch, tmp_path):
    g = tmp_path / "grants"
    g.mkdir()
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(g))
    _wire(monkeypatch)
    planned = _plan(remote_of, "pve", "qemu", PVE_QEMU)
    (g / os.path.basename(gates.grant_path(planned["consent_id"]))).touch()
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    assert out["undo"]["captured"] is True and list(g.iterdir()) == []


def test_a_missing_record_spends_no_grant_and_no_rate_slot(remote_of, monkeypatch, tmp_path):
    g = tmp_path / "grants"
    g.mkdir()
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(g))
    monkeypatch.setenv("PROXIMO_RATE_MAX", "2")
    monkeypatch.setenv("PROXIMO_RATE_WINDOW", "600")
    api = _wire(monkeypatch, snaps=("other", "before"))
    planned = _plan(remote_of, "pve", "qemu", PVE_QEMU)
    grant = g / os.path.basename(gates.grant_path(planned["consent_id"]))
    grant.touch()
    api.snaps.remove("before")                                 # deleted between the approval and the call
    with pytest.raises(ProximoError, match="not on this guest"):
        _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    assert grant.exists() and _posts(api) == []
    api.snaps.append("before")
    # both rate slots and the grant were still there
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    assert out["undo"]["captured"] is True


# --- the off switch ----------------------------------------------------------------------------

@pytest.mark.parametrize("value,on", [("off", False), (" OFF ", False), ("0", False), ("false", False),
                                      ("no", False), ("junk", True), ("", True), ("disable", True),
                                      ("none", True), ("n", True)])
def test_only_the_four_falsy_words_turn_the_net_off(remote_of, monkeypatch, value, on):
    monkeypatch.setenv(gates.UNDO_ENV, value)
    api = _wire(monkeypatch)
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    assert (_paths(PVE_QEMU)[0] in _posts(api)) is on
    assert out["undo"]["captured"] is on


# --- undo of an unread state -------------------------------------------------------------------

def test_undo_of_an_unread_state_starts_nothing_and_says_so(remote_of, monkeypatch):
    api = _wire(monkeypatch, unreadable=("/status/current",))
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    assert out["undo"]["running"] is None
    planned = undo.restore(out["undo"]["id"], config=remote_of("pve"))
    assert "start" not in planned["arguments"]
    notes = " ".join(planned["undo_notes"])
    assert "not known" in notes and "nothing is started" in notes
    assert "safety snapshot" in notes and api.calls          # and it says a further net is taken


def test_undo_of_a_stopped_guest_says_it_stays_stopped(remote_of, monkeypatch):
    _wire(monkeypatch, status="stopped")
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    planned = undo.restore(out["undo"]["id"], config=remote_of("pve"))
    assert "start" not in planned["arguments"] and "stays stopped" in " ".join(planned["undo_notes"])


def test_an_old_capture_without_running_starts_nothing(remote_of, monkeypatch):
    """A ledger can hold a capture with no `running` key: the state is not known, so nothing is
    started, and the plan says so."""
    _wire(monkeypatch, status="stopped")
    out = _rollback(remote_of, "pve", "qemu", PVE_QEMU)
    point = next(r for r in _rows() if r["action"] == "undo_point" and "rollback" in r["detail"])
    detail = dict(point["detail"])
    detail.pop("running")
    entry = {**point, "detail": detail}
    monkeypatch.setattr(undo, "_verify", lambda ledger_config, lines: None)
    monkeypatch.setattr(planner, "plan", lambda row, args, *a, **k: {"arguments": args})
    got = undo._rollback(out["undo"]["id"], entry, detail, [], None, remote_of("pve"), None, None, False, None)
    assert got["arguments"] == {} and "not known" in " ".join(got["undo_notes"])


def test_the_restore_of_a_rollback_says_it_takes_a_further_net(remote_of, monkeypatch):
    _wire(monkeypatch)
    out = _rollback(remote_of, "pve", "lxc", PVE_LXC)
    planned = undo.restore(out["undo"]["id"], config=remote_of("pve"))
    assert any("further net" in n for n in planned["undo_notes"])


def test_a_template_plan_with_the_net_off_says_it_is_off(monkeypatch, estate):
    """The plan of a template path reads no storage, and it also says that the net is off."""
    monkeypatch.setenv(gates.UNDO_ENV, "off")
    row = governance.table()[("pve", "POST", "/nodes/{node}/qemu/{vmid}/snapshot/{snapname}/rollback")]
    net = planner.plan(row, {}, None, config=estate.remote("pve"))["safety_net"]
    assert net["taken"] is False and gates.UNDO_ENV in net["why"]
