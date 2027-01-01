"""A rollback plan says the guest's description and tags are not reverted.

Proxmox does not snapshot a guest's `description` or `tags`, so a rollback leaves them as they
are: a description set after the snapshot survives the rollback.
The family sentence on `/nodes/qemu` and `/nodes/lxc` says a rollback discards everything since
the snapshot. This note corrects that claim at the path that makes it.

The note rides the four rollback paths (a guest's own, and the datacenter manager's proxy of
each) and holds for every call. The rollback's one argument, `start`, has nothing to do with it,
so the note is written `always = true`. It reads no argument and no
target, so it is the same with no credential, unarmed, or with the read refused.
"""
from __future__ import annotations

import json
import os

import pytest

from proximo.core import engine, governance, planner

PATHS = [
    ("pve", "/nodes/{node}/lxc/{vmid}/snapshot/{snapname}/rollback", "/nodes/pve1/lxc/105/snapshot/before/rollback"),
    ("pve", "/nodes/{node}/qemu/{vmid}/snapshot/{snapname}/rollback", "/nodes/pve1/qemu/100/snapshot/before/rollback"),
    ("pdm", "/pve/remotes/{remote}/lxc/{vmid}/snapshot/{snapname}/rollback",
     "/pve/remotes/dc1/lxc/105/snapshot/before/rollback"),
    ("pdm", "/pve/remotes/{remote}/qemu/{vmid}/snapshot/{snapname}/rollback",
     "/pve/remotes/dc1/qemu/100/snapshot/before/rollback"),
]
IDS = ["pve-lxc", "pve-qemu", "pdm-lxc", "pdm-qemu"]


def _rows() -> list[dict]:
    log = os.environ["PROXIMO_LEDGER_LOG"]
    if not os.path.exists(log):
        return []
    with open(log, encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


def _says(out) -> list[str]:
    return [n["says"] for n in out.get("notes", [])]


@pytest.mark.parametrize("product,template,concrete", PATHS, ids=IDS)
def test_the_rollback_plan_says_description_and_tags_are_not_reverted(estate, product, template, concrete):
    """The note is in the plan of a remote that is not armed: the plan refuses, and still says it."""
    row = engine.resolve(product, "POST", template)
    out = planner.plan(row, {}, concrete, config=estate.remote(product))
    assert out["allowed"] is False and out["needs"] == "arm"
    says = _says(out)
    assert len(says) == 1
    assert "description" in says[0] and "tags" in says[0] and "not" in says[0]


@pytest.mark.parametrize("product,template,concrete", PATHS, ids=IDS)
def test_the_note_is_the_same_for_every_argument_the_rollback_takes(estate, product, template, concrete):
    row = engine.resolve(product, "POST", template)
    config = estate.remote(product)
    plain = _says(planner.plan(row, {}, concrete, config=config))
    assert plain and _says(planner.plan(row, {"start": 1}, concrete, config=config)) == plain
    assert _says(planner.plan(row, {"start": False}, concrete, config=config)) == plain
    assert _says(planner.plan(row, {}, template, config=config)) == plain         # the template spelling too


def test_only_the_rollbacks_carry_it():
    carried = sorted(r.key for r in governance.table().values()
                     if any(n.get("always") is True for n in r.notes))
    assert carried == sorted(f"{p}:POST {t}" for p, t, _ in PATHS)
    # the snapshot's own create and delete say nothing about it
    for method, t in (("POST", "/nodes/{node}/qemu/{vmid}/snapshot"),
                      ("DELETE", "/nodes/{node}/lxc/{vmid}/snapshot/{snapname}")):
        assert engine.resolve("pve", method, t).notes == ()


def test_the_note_gates_nothing(armed_remote, monkeypatch):
    class Wire:
        def call(self, method, path, params=None):
            return {}

    monkeypatch.setattr(engine, "_client", lambda product, c: Wire())
    row = engine.resolve("pve", "POST", PATHS[1][1])
    out = planner.plan(row, {}, PATHS[1][2], config=armed_remote)
    assert out["allowed"] is True and out["notes"]


def test_the_executing_row_carries_the_note(armed_remote, monkeypatch):
    class Wire:
        def call(self, method, path, params=None):
            if method == "GET" and path.endswith("/snapshot"):
                return [{"name": "before"}]
            if method == "GET" and path.endswith("/config"):
                return {"scsi0": "tank:vm-100-disk-0"}          # a blocking storage: no safety snapshot, one write
            if method == "GET" and path == "/storage":
                return [{"storage": "tank", "type": "zfspool"}]
            return None

    monkeypatch.setattr(engine, "_client", lambda product, c: Wire())
    row = engine.resolve("pve", "POST", PATHS[1][1])
    engine.execute(row, {}, config=armed_remote, path=PATHS[1][2])
    executing = [r for r in _rows() if r["action"] == "execute" and r["outcome"] == "executing"]
    assert [r["detail"].get("notes") for r in executing] == [[row.notes[0]["says"]]]
