"""An undo plan is whole, at the shell and at every other door.

`undo.restore` with no confirm hands back the plan of the restore's write. The operator's view (the
shell door, no model) reads it whole: every key of the record now, every note with its `why`, and the
vendor's own words as the engine built them. A model reads it under one cap, fitted once: a note of
ours gives way only for a vendor word it buys, and when the vendor's words do not ride whole the plan
names the cut.

The vendor's sentence below is copied from Proxmox's published API document (pve-apidoc.js, as
`records/vendor.json.gz` was built from it): the `start` parameter of
POST /nodes/{node}/lxc/{vmid}/snapshot/{snapname}/rollback.
"""
from __future__ import annotations

import json

import pytest

import test_core_shell_snapshot as S
import test_core_undo as U
from proximo.core.engine import engine, rawdoor, spine, undo
from proximo.core.vendor import shell, wire

START_SAYS = "Whether the container should get started after rolling back successfully"
#: the config record as it stands when the restore is planned: the capture (U.QEMU) with four keys changed
CONFIG_NOW = {**U.QEMU, "memory": "8192", "description": "x" * 40, "cores": 4, "onboot": 1, "digest": "1" * 40}
CONFIG_CHANGE = {"memory": "8192", "description": "x" * 40, "cores": 4, "onboot": 1}


def _size(p) -> int:
    return len(json.dumps(p, separators=(",", ":"), default=str).encode())


def _fits(p) -> bool:
    body = json.dumps(p, separators=(",", ":"), default=str)
    return rawdoor.fits(len(body.encode()), body, cap=rawdoor.answer_cap())


def _rollback_capture(box, monkeypatch) -> dict:
    """A container command run with snapshot=true: its capture is restored by the vendor's rollback."""
    monkeypatch.setenv(shell.TARGET_ENV, "pve")
    monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1")
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", S.CT)
    monkeypatch.setattr(spine, "_SLEEP", lambda s: None)
    S._wire(monkeypatch)
    out = S._exec(box, snapshot=True)
    assert out["undo"]["captured"] is True and out["undo"]["running"] is True      # so the rollback sends start
    return out["undo"]


def _config_capture(box, monkeypatch) -> dict:
    """A config write whose capture is restored by the vendor's PUT at the same path."""
    out = U._mutate(box, monkeypatch, U.QEMU_PATH, CONFIG_CHANGE, U.QEMU)
    U._wire(monkeypatch, CONFIG_NOW)
    return out["undo"]


def _engine_whole_rollback(box, undo_point) -> dict:
    """What `engine.plan` hands the operator for the same rollback the undo plans."""
    method, _, path = undo_point["rollback"].partition(" ")
    return engine.plan(engine.resolve("pve", method, path), {"start": True}, path, cfg=box)


def _assert_whole(plan: dict) -> None:
    assert plan["status"] == "plan"
    assert "trimmed" not in plan and "notes_cut" not in plan and "cut" not in plan, plan
    assert all("why" in n for n in plan.get("notes") or []), plan.get("notes")
    if isinstance(plan.get("published"), dict):
        assert "cut" not in plan["published"], plan["published"]


def _assert_fitted_once(plan: dict, whole: dict) -> None:
    """The two invariants of a model's undo plan, against the operator's whole plan of the same call."""
    built = whole.get("published")
    said = plan.get("published")
    words = {k: v for k, v in said.items() if k in ("says", "allowed", "defaults")} if isinstance(said, dict) else {}
    if "notes_cut" in plan:
        # A NOTE IS GIVEN UP ONLY FOR WHAT IT BUYS: the vendor's words ride, and with our notes whole they would not
        assert words, plan
        with_notes = {k: v for k, v in plan.items() if k != "notes_cut"}
        with_notes["notes"] = whole["notes"]
        assert not _fits(with_notes), "a note gave way for words that fitted beside it"
    if isinstance(built, dict) and built:
        # THE CUT IS NAMED: the vendor's words are whole, or the plan says they were cut
        assert said == built or said == "cut" or (isinstance(said, dict) and "cut" in said), plan


# --- (a) the operator's view: whole ------------------------------------------------------------------

def test_the_operators_rollback_undo_plan_is_whole(armed_plane, monkeypatch):
    point = _rollback_capture(armed_plane, monkeypatch)
    plan = undo.restore(point["id"], cfg=armed_plane)
    _assert_whole(plan)
    whole = _engine_whole_rollback(armed_plane, point)
    assert whole["published"]["says"]["start"] == START_SAYS                    # the engine built the vendor's words
    assert plan["published"] == whole["published"]
    assert plan["notes"] == whole["notes"] and plan["notes"]
    assert plan["restores"] == point["id"] and plan["snapshot"] == point["snapshot"] and plan["undo_notes"]


def test_the_operators_config_undo_plan_carries_the_whole_record(armed_plane, monkeypatch):
    point = _config_capture(armed_plane, monkeypatch)
    plan = undo.restore(point["id"], cfg=armed_plane)
    _assert_whole(plan)
    assert {k: plan["current"].get(k) for k in CONFIG_NOW} == CONFIG_NOW        # every key of the record, as read
    assert plan["arguments"]["memory"] == U.QEMU["memory"] and plan["restores"] == point["id"]


def test_the_operators_noop_undo_answer_is_whole(armed_plane, monkeypatch):
    out = U._mutate(armed_plane, monkeypatch, U.QEMU_PATH, CONFIG_CHANGE, U.QEMU)
    U._wire(monkeypatch, U.QEMU)                                                  # nothing drifted: a noop
    plan = undo.restore(out["undo"]["id"], cfg=armed_plane)
    assert plan["status"] == "noop" and "trimmed" not in plan and "cut" not in plan


# --- (c) the shell door prints the whole plan ------------------------------------------------------

@pytest.mark.parametrize("kind", ["rollback", "config"])
def test_the_shell_door_prints_the_whole_undo_plan(armed_plane, monkeypatch, capsys, kind):
    from proximo.core.doors import cli
    point = (_rollback_capture if kind == "rollback" else _config_capture)(armed_plane, monkeypatch)
    monkeypatch.setattr(wire.Plane, "from_env", classmethod(lambda cls, product: armed_plane))
    assert cli.main(["pve", "undo", point["id"]]) == cli.EXIT_USAGE              # a bare undo is its plan
    printed = json.loads(capsys.readouterr().out)
    _assert_whole(printed)
    if kind == "rollback":
        assert printed["published"] == _engine_whole_rollback(armed_plane, point)["published"]
        assert printed["published"]["says"]["start"] == START_SAYS
    else:
        assert {k: printed["current"].get(k) for k in CONFIG_NOW} == CONFIG_NOW
