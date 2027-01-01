"""A plan shows the vendor's own words about the parameters in play, and none of ours beside them.

An operator who approves a call must see what Proxmox says that each parameter does. A plan that leaves
out a default or a limit asks for an approval without the facts.

Every expected word below is copied from Proxmox's published API document (pve-apidoc.js as
`records/vendor.json.gz` was built from it), never from the code under test.
"""
from __future__ import annotations

import gzip
import json
import pathlib
from dataclasses import dataclass

import pytest

from proximo.core import engine, planner
from proximo.vendor import wire

_REPO = pathlib.Path(__file__).resolve().parent.parent.parent
Q = "/nodes/pve1/qemu/100"


@pytest.fixture
def config(tmp_path):
    @dataclass(frozen=True)
    class _Config(wire.Remote):
        ledger_log_path: str = ""
        ledger_key_path: str | None = None

    return _Config("pve", "https://unreachable.invalid:8006/api2/json", "/dev/null",
                ledger_log_path=str(tmp_path / "audit.log"))


def _plan(config, method, path, args=None):
    return planner.plan(engine.resolve("pve", method, path), dict(args or {}), path, config=config,
                        ledger_config=config)


def test_a_plan_shows_the_description_and_the_permissions_that_proxmox_publishes(config):
    out = _plan(config, "DELETE", Q)
    assert out["description"] == ("Destroy the VM and all used/owned volumes. "
                                  "Removes any VM specific permissions and firewall rules")
    assert out["permissions"] == "VM.Allocate on /vms/100"
    assert "why" not in out


def test_a_row_of_the_shell_lane_has_no_permissions_of_proxmox(config):
    out = _plan(config, "POST", "/nodes/pve1/lxc/100/exec")
    assert "permissions" not in out


# --- the four plans, whole on every door -------------------------------------------------------------

def test_a_rollback_planned_without_start_shows_the_vendors_default_for_it(config):
    out = _plan(config, "POST", f"{Q}/snapshot/before/rollback")
    assert out["published"]["defaults"] == {"start": 0}
    given = _plan(config, "POST", f"{Q}/snapshot/before/rollback", {"start": 1})
    assert "defaults" not in given["published"]                                     # given: no longer a default
    assert given["published_parameters"]["start"] == {
        "type": "boolean", "default": 0, "optional": True,
        "description": "Whether the VM should get started after rolling back successfully. "
                       "(Note: VMs will be automatically started if the snapshot includes RAM.)"}
    assert given["published"]["says"]["start"] == (
        "Whether the VM should get started after rolling back successfully. "
        "(Note: VMs will be automatically started if the snapshot includes RAM.)")


def test_a_restore_with_force_shows_what_the_vendor_says_force_does(config):
    out = _plan(config, "POST", "/nodes/pve1/qemu", {"vmid": 100, "archive": "x", "force": 1})
    assert out["published"]["says"]["force"] == "Allow to overwrite existing VM."
    assert out["published_parameters"]["force"] == {"type": "boolean", "requires": "archive", "optional": True,
                                                    "description": "Allow to overwrite existing VM."}
    assert out["published"]["defaults"]["onboot"] == 0 and "force" not in out["published"]["defaults"]


def test_a_resize_shows_the_vendors_whole_sentence_about_size(config):
    out = _plan(config, "PUT", f"{Q}/resize", {"disk": "scsi0", "size": "1G"})
    assert out["published"]["says"]["size"].endswith("Shrinking disk size is not supported.")
    assert "defaults" not in out["published"]              # a PUT changes what it names: no defaults listed


def test_a_guest_firewall_switch_shows_the_vendors_default(config):
    out = _plan(config, "PUT", f"{Q}/firewall/options", {"enable": 1})
    assert out["published_parameters"]["enable"] == {"type": "boolean", "default": 0, "optional": True,
                                                     "description": "Enable/disable firewall rules."}
    assert out["published"]["says"]["enable"] == "Enable/disable firewall rules."
    # this path publishes defaults for parameters not given here (`dhcp`, `macfilter`, `ndp`): a PUT
    # changes what it names, so they are not listed as what the call would apply
    assert "defaults" not in out["published"]


# --- advice: it changes no verdict ------------------------------------------------------------------

@pytest.mark.parametrize(("method", "path", "args"), [
    ("POST", f"{Q}/snapshot/before/rollback", {}),
    ("PUT", f"{Q}/resize", {"disk": "nosuchdisk", "size": "1G"}),      # a value the vendor does not list
    ("POST", "/nodes/pve1/qemu", {"vmid": 1, "archive": "x"}),         # under the vendor's published minimum
])
def test_the_vendors_words_never_change_the_verdict(config, monkeypatch, method, path, args):
    with_words = _plan(config, method, path, args)
    monkeypatch.setattr(planner, "_vendors_words", lambda *a, **k: {})
    without = _plan(config, method, path, args)
    assert "published" in with_words and "published" not in without
    for key in ("allowed", "reason", "needs"):
        assert with_words[key] == without[key]


# --- every door hands the plan whole -----------------------------------------------------------------

@pytest.mark.parametrize(("method", "path", "args"), [
    ("POST", "/nodes/pve1/qemu", {"vmid": 100, "archive": "x"}),            # the restore's identity note
    ("POST", f"{Q}/snapshot/before/rollback", {}),                          # the rollback's always-on note
])
def test_a_model_is_never_left_unaware_that_a_note_applies(config, method, path, args):
    plan = _plan(config, method, path, args)
    assert plan["notes"]                                                    # each of these calls earns a note
    assert all(n["says"] for n in plan["notes"]) and "notes_cut" not in plan   # each whole


# --- the build keeps the vendor's words as published ------------------------------------------------

def test_the_shipped_rows_carry_the_vendors_words_under_the_vendors_keys():
    rows = json.load(gzip.open(_REPO / "records" / "vendor.json.gz"))
    by = {(r["product"], r["method"], r["path"]): r["params"] for r in rows}
    start = by[("pve", "POST", "/nodes/{node}/qemu/{vmid}/snapshot/{snapname}/rollback")]["start"]
    assert start["default"] == 0 and start["type"] == "boolean" and start["optional"] is True
    rule = by[("pve", "POST", "/nodes/{node}/qemu/{vmid}/firewall/rules")]["enable"]
    assert "default" not in rule                # the vendor publishes none: absent, never a null we wrote
    assert by[("pve", "POST", "/nodes/{node}/qemu")]["vmid"]["minimum"] == 100
    words = {k for params in by.values() for spec in params.values() for k in spec}
    assert words == {"type", "optional", "description", "default", "enum", "minimum", "maximum", "requires"}
    assert max(len(s["description"]) for params in by.values() for s in params.values()) > 200   # no cut at 200
