"""An undo plan is whole.

`undo.restore` with no confirm hands back the plan of the restore's write. It is whole, and the shell
door prints it whole: every key of the record as it is, every note, and the
vendor's own words as the engine built them. An operator who reads a part of it could approve a write
that the plan did not show.

The vendor's sentence below is copied from Proxmox's published API document (pve-apidoc.js, as
`records/vendor.json.gz` was built from it): the `start` parameter of
POST /nodes/{node}/lxc/{vmid}/snapshot/{snapname}/rollback.
"""
from __future__ import annotations

import json

import pytest

import test_a_container_command_takes_a_snapshot_first as S
import test_undo_writes_back_what_the_receipt_captured as U
from proximo.core import engine, planner, task_wait, undo

START_SAYS = "Whether the container should get started after rolling back successfully"
#: the config record as it stands when the restore is planned: the capture (U.QEMU) with four keys changed
CONFIG_NOW = {**U.QEMU, "memory": "8192", "description": "x" * 40, "cores": 4, "onboot": 1, "digest": "1" * 40}
CONFIG_CHANGE = {"memory": "8192", "description": "x" * 40, "cores": 4, "onboot": 1}


def _rollback_capture(remote, monkeypatch) -> dict:
    """A container command run with snapshot=true: its capture is restored by the vendor's rollback."""
    assert dict(remote.nodes) == {S.NODE: "pve"}        # the SSH destination of the node is in the sites file
    monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1")
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", S.CT)
    monkeypatch.setattr(task_wait, "_SLEEP", lambda s: None)
    S._wire(monkeypatch)
    out = S._exec(remote, snapshot=True)
    assert out["undo"]["captured"] is True and out["undo"]["running"] is True      # so the rollback sends start
    return out["undo"]


def _config_capture(remote, monkeypatch) -> dict:
    """A config write whose capture is restored by the vendor's PUT at the same path."""
    out = U._mutate(remote, monkeypatch, U.QEMU_PATH, CONFIG_CHANGE, U.QEMU)
    U._wire(monkeypatch, CONFIG_NOW)
    return out["undo"]


@pytest.fixture
def remote(armed_remote, estate):
    """`lab/pve` of the sites file, armed, with an SSH destination for the node of the container command."""
    estate.change("pve", nodes={S.NODE: "pve"})
    return estate.remote("pve")


def _engine_whole_rollback(remote, undo_point) -> dict:
    """What `planner.plan` hands the operator for the same rollback the undo plans."""
    method, _, path = undo_point["rollback"].partition(" ")
    return planner.plan(engine.resolve("pve", method, path), {"start": True}, path, config=remote)


def _assert_whole(plan: dict) -> None:
    assert plan["status"] == "plan"
    assert "trimmed" not in plan and "notes_cut" not in plan and "cut" not in plan, plan
    assert all("says" in n for n in plan.get("notes") or []), plan.get("notes")
    if isinstance(plan.get("published"), dict):
        assert "cut" not in plan["published"], plan["published"]


# --- the plan that `undo.restore` hands back: whole --------------------------------------------------

def test_the_operators_rollback_undo_plan_is_whole(remote, monkeypatch):
    point = _rollback_capture(remote, monkeypatch)
    plan = undo.restore(point["id"], config=remote)
    _assert_whole(plan)
    whole = _engine_whole_rollback(remote, point)
    assert whole["published"]["says"]["start"] == START_SAYS                    # the engine built the vendor's words
    assert plan["published"] == whole["published"]
    assert plan["notes"] == whole["notes"] and plan["notes"]
    assert plan["restores"] == point["id"] and plan["snapshot"] == point["snapshot"] and plan["undo_notes"]


def test_the_operators_config_undo_plan_carries_the_whole_record(remote, monkeypatch):
    point = _config_capture(remote, monkeypatch)
    plan = undo.restore(point["id"], config=remote)
    _assert_whole(plan)
    assert {k: plan["current"].get(k) for k in CONFIG_NOW} == CONFIG_NOW        # every key of the record, as read
    assert plan["arguments"]["memory"] == U.QEMU["memory"] and plan["restores"] == point["id"]


def test_the_operators_noop_undo_answer_is_whole(remote, monkeypatch):
    out = U._mutate(remote, monkeypatch, U.QEMU_PATH, CONFIG_CHANGE, U.QEMU)
    U._wire(monkeypatch, U.QEMU)                                                  # nothing drifted: a noop
    plan = undo.restore(out["undo"]["id"], config=remote)
    assert plan["status"] == "noop" and "trimmed" not in plan and "cut" not in plan


# --- the shell door prints the whole plan ------------------------------------------------------

@pytest.mark.parametrize("kind", ["rollback", "config"])
def test_the_shell_door_prints_the_whole_undo_plan(remote, monkeypatch, capsys, kind):
    from proximo.doors import shell as shell
    point = (_rollback_capture if kind == "rollback" else _config_capture)(remote, monkeypatch)
    # the door finds `lab/pve` in the sites file by name: it is the remote of the capture
    assert shell.main(["undo", point["id"], "--remote", "pve"]) == shell.EXIT_USAGE     # a bare undo is its plan
    printed = json.loads(capsys.readouterr().out)
    _assert_whole(printed)
    if kind == "rollback":
        assert printed["published"] == _engine_whole_rollback(remote, point)["published"]
        assert printed["published"]["says"]["start"] == START_SAYS
    else:
        assert {k: printed["current"].get(k) for k in CONFIG_NOW} == CONFIG_NOW
