"""`learn`, the one deliberate pass over the reads, and the relations that it keeps."""
from __future__ import annotations

import json
import os
import time
from dataclasses import replace

import pytest

from estate_memory_remote import LISTS, OTHER_URL, RESOURCES, URL, _Config, _db, _feed, _read, _where, _Wire
from proximo.core import engine
from proximo.errors import ProximoError
from proximo.estate import memory


@pytest.fixture
def config(tmp_path):
    return _Config("pve", URL, "/dev/null", ledger_log_path=str(tmp_path / "audit.log"))


@pytest.fixture
def vendor(monkeypatch):
    w = _Wire(LISTS)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    return w


# --- learn: the one deliberate pass ---------------------------------------------------------------

def test_learn_reads_every_source_through_execute_and_says_complete(config, vendor, monkeypatch):
    seen = []
    real = engine.execute

    def counted(row, *a, **k):
        seen.append(k.get("path"))
        return real(row, *a, **k)
    monkeypatch.setattr(engine, "execute", counted)
    out = engine.learn("pve", config=config, ledger_config=config)
    assert out["complete"] is True, out
    assert set(seen) == {"/cluster/resources", "/access/permissions", "/storage", "/cluster/backup", "/pools",
                         "/access/acl", "/nodes/pve1/network", "/nodes/pve1/lxc/105/pending",
                         "/nodes/pve1/qemu/100/pending"}
    assert out["reads"] == len(seen) == len(vendor.calls)          # every vendor call was a governed read
    from proximo.core.ledger_open import open_ledger
    rows = [json.loads(line) for line in open(config.ledger_log_path, encoding="utf-8") if line.strip()]
    assert sum(1 for r in rows if r.get("action") == "execute") >= len(seen)   # receipted
    assert open_ledger(config).verify().ok
    assert memory.uses(config.ledger_log_path, "pve", URL, "nas")["complete"] is True
    held = memory.of_remote(config.ledger_log_path, "pve", URL)
    assert held is not None and held["learned"] == "complete" and held["entities"] > 0, held
    assert memory.of_remote(config.ledger_log_path, "pve", OTHER_URL) == {"learned": "never", "entities": 0}
    assert "learned" not in memory.status(config.ledger_log_path)


def test_learn_over_its_budget_is_incomplete_and_names_it(config, vendor, monkeypatch):
    monkeypatch.setattr(memory, "LEARN_MAX_READS", 4)
    out = engine.learn("pve", config=config, ledger_config=config)
    assert out["complete"] is False and "budget" in out["why"]
    assert out["reads"] == 4


def test_learn_with_a_failed_read_is_incomplete(config, vendor):
    vendor.fail.add("/nodes/pve1/qemu/100/pending")
    out = engine.learn("pve", config=config, ledger_config=config)
    assert out["complete"] is False and "qemu/100" in out["why"]


def test_learn_when_the_token_cannot_see_every_guest_is_incomplete(config, vendor):
    vendor.bodies["/access/permissions"] = {"/": {"Sys.Audit": 1}, "/vms/105": {"VM.Audit": 1}}
    out = engine.learn("pve", config=config, ledger_config=config)
    assert out["complete"] is False and "VM.Audit" in out["why"]


def test_learn_with_memory_off_refuses_before_any_read(config, vendor, monkeypatch):
    monkeypatch.setenv("PROXIMO_MEMORY", "off")
    with pytest.raises(ProximoError, match="PROXIMO_MEMORY"):
        engine.learn("pve", config=config, ledger_config=config)
    assert vendor.calls == []


def test_memory_never_dials_on_its_own(config, vendor):
    _read(config, "/cluster/resources")
    assert vendor.calls == ["/cluster/resources"]          # one read, one call: feeding reads nothing
    _where(config, "105")
    memory.uses(config.ledger_log_path, "pve", URL, "local")
    assert vendor.calls == ["/cluster/resources"]


def test_learn_with_the_permission_map_unreadable_is_incomplete(config, vendor):
    vendor.fail.add("/access/permissions")
    out = engine.learn("pve", config=config, ledger_config=config)
    assert out["complete"] is False and "VM.Audit" in out["why"]


def _not_kept(monkeypatch, template):
    """The memory fails on each answer of this read."""
    pve = memory.shape("pve")

    def things(read):
        assert read.template != template
        return pve.things(read)
    monkeypatch.setitem(memory.SHAPES, "pve", replace(pve, things=things))


def test_learn_with_a_list_not_kept_this_pass_is_incomplete(config, vendor, monkeypatch):
    assert engine.learn("pve", config=config, ledger_config=config)["complete"] is True
    _not_kept(monkeypatch, "/storage")
    out = engine.learn("pve", config=config, ledger_config=config)
    assert out["complete"] is False and "/storage" in out["why"]


def test_learn_with_configs_not_kept_this_pass_is_incomplete(config, vendor, monkeypatch):
    assert engine.learn("pve", config=config, ledger_config=config)["complete"] is True
    _not_kept(monkeypatch, "/nodes/{node}/qemu/{vmid}/pending")
    out = engine.learn("pve", config=config, ledger_config=config)
    assert out["complete"] is False and "qemu/100" in out["why"]


def test_learn_with_a_network_not_kept_is_incomplete(config, vendor, monkeypatch):
    _not_kept(monkeypatch, "/nodes/{node}/network")
    out = engine.learn("pve", config=config, ledger_config=config)
    assert out["complete"] is False and "network" in out["why"]


def test_learn_reads_only_the_guests_this_pass_listed(config, vendor, monkeypatch):
    monkeypatch.setattr(memory, "_now", lambda: 1_000_000.0)
    _feed(config, "/cluster/resources", [{"type": "lxc", "vmid": 4242, "node": "pve1", "status": "running"}])
    monkeypatch.setattr(memory, "_now", time.time)
    engine.learn("pve", config=config, ledger_config=config)
    assert "/nodes/pve1/lxc/4242/pending" not in vendor.calls


def test_the_permission_map_is_the_tokens_and_never_kept(config):
    _feed(config, "/access/permissions", {"/": {"VM.Audit": 1}})
    assert not os.path.exists(_db(config))


@pytest.mark.parametrize("path,bad", [
    ("/cluster/resources", {"type": "qemu", "node": "pve1"}), ("/storage", {"bogus": 1}),
    ("/cluster/backup", {"bogus": 1}), ("/pools", {"bogus": 1}), ("/access/acl", {"path": "/", "ugid": "a@pve"}),
    ("/nodes/pve1/network", {"type": "bridge"})])
def test_a_pve_learn_is_incomplete_when_a_list_it_read_could_not_own(config, vendor, path, bad):
    """Such a list retires nothing; learn must not then say complete, or a thing truly removed stays found
    and nothing says so."""
    assert engine.learn("pve", config=config, ledger_config=config)["complete"] is True
    clean = vendor.bodies[path]
    vendor.bodies[path] = [*clean, bad]
    out = engine.learn("pve", config=config, ledger_config=config)
    assert out["complete"] is False and f"GET {path} was read but could not own its list" in out["why"], out
    vendor.bodies[path] = clean                                          # the control: every row keyed
    out = engine.learn("pve", config=config, ledger_config=config)
    assert out["complete"] is True, out.get("why")


def test_a_learn_whose_resources_list_could_not_own_still_reads_the_networks_and_configs(config, vendor):
    """The fan-out does not depend on the owner's sightings. With one row short of the vendor's, learn
    still reads every node's network and every guest's config, and says that the list could not own."""
    vendor.bodies["/cluster/resources"] = [*RESOURCES, {"type": "storage", "node": "pve1"}]
    out = engine.learn("pve", config=config, ledger_config=config)
    assert out["complete"] is False and "GET /cluster/resources was read but could not own its list" in out["why"]
    assert out["guests"] == 2 and out["reads"] == 9
    assert {"/nodes/pve1/network", "/nodes/pve1/lxc/105/pending", "/nodes/pve1/qemu/100/pending"} <= set(vendor.calls)


def test_a_failed_list_read_is_not_called_one_that_could_not_own(config, vendor):
    vendor.fail.add("/nodes/pve1/network")
    vendor.fail.add("/pools")
    out = engine.learn("pve", config=config, ledger_config=config)
    assert out["complete"] is False and "failed" in out["why"] and "could not own" not in out["why"], out
