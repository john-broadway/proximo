"""`uses` names who has a disk or a NIC on a thing, and says when it did not see every guest."""
from __future__ import annotations

import sqlite3
from dataclasses import replace

import pytest

from estate_memory_remote import LISTS, PENDING, RESOURCES, URL, _Config, _db, _feed, _feed_all, _read, _Wire
from proximo.core import engine
from proximo.estate import memory


@pytest.fixture
def config(tmp_path):
    return _Config("pve", URL, "/dev/null", ledger_log_path=str(tmp_path / "audit.log"))


@pytest.fixture
def vendor(monkeypatch):
    w = _Wire(LISTS)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    return w


# --- uses: who has disks or NICs on it, by the estate's own relations ----------------------------

def test_uses_names_each_guest_with_a_disk_or_a_nic_there(config, vendor):
    _feed_all(config)
    for thing, guests in (("local", {"lxc/105"}), ("nas", {"qemu/100"}), ("vmbr0", {"lxc/105"}),
                          ("vmbr1", {"qemu/100"})):
        assert {g["guest"] for g in memory.uses(config.ledger_log_path, "pve", URL, thing)["guests"]} == guests, thing
    out = memory.uses(config.ledger_log_path, "pve", URL, "local")
    assert out["complete"] is True and out["guests"] == [
        {"guest": "lxc/105", "name": "web", "node": "pve1", "status": "running", "via": ["rootfs"]}]


def test_a_cdrom_is_not_a_use_of_its_storage(config, vendor):
    _feed_all(config)
    assert "qemu/100" not in {g["guest"] for g in memory.uses(config.ledger_log_path, "pve", URL, "local")["guests"]}


def test_uses_is_incomplete_while_a_guest_config_is_not_in_memory(config, vendor):
    _read(config, "/cluster/resources")
    _read(config, "/nodes/pve1/lxc/105/pending")
    out = memory.uses(config.ledger_log_path, "pve", URL, "nas")
    assert out["complete"] is False and out["unread"] == ["qemu/100"]
    assert out["verdict"] == "incomplete" and out["why"] == ["configs_unread"]
    assert out["next"] == ["GET /nodes/pve1/qemu/100/pending"]


def test_a_detached_disk_leaves_uses(config, vendor):
    _feed_all(config)
    vendor.bodies["/nodes/pve1/qemu/100/pending"] = [{"key": "name", "value": "db"},
                                                    {"key": "net0", "value": "virtio=AA,bridge=vmbr1"}]
    _read(config, "/nodes/pve1/qemu/100/pending")
    assert memory.uses(config.ledger_log_path, "pve", URL, "nas")["guests"] == []


def test_answers_stay_bounded_on_a_big_estate(config, monkeypatch):
    rows = [{"type": "lxc", "vmid": 1000 + i, "node": "pve1", "name": f"guest-{i}-" + "x" * 300,
             "status": "running"} for i in range(300)]
    memory.feed(config.ledger_log_path, "pve", URL, "/cluster/resources", {}, {}, rows,
                source="pve:GET /cluster/resources", untrusted=True)
    for i in range(300):
        memory.feed(config.ledger_log_path, "pve", URL, "/nodes/{node}/lxc/{vmid}/pending",
                    {"node": "pve1", "vmid": str(1000 + i)}, {},
                    [{"key": "rootfs", "value": f"local:{1000 + i}/vm-{1000 + i}-disk-0.raw"}],
                    source="pve:GET /nodes/{node}/lxc/{vmid}/pending", untrusted=True)
    out = memory.uses(config.ledger_log_path, "pve", URL, "local")
    assert out["total"] == 300 and len(out["guests"]) == 300 and "guests_shown" not in out   # every guest
    assert all(len(g["name"]) <= memory.TEXT for g in out["guests"])   # what memory keeps of a name: its bound


# --- uses is complete only when it is -------------------------------------------------------------

def test_uses_is_incomplete_without_a_whole_resources_read(config, vendor):
    _read(config, "/nodes/pve1/lxc/105/pending")
    out = memory.uses(config.ledger_log_path, "pve", URL, "nas")
    assert out["complete"] is False and "no_whole_read" in out["why"]
    assert out["next"][0] == "GET /cluster/resources"


def test_uses_is_incomplete_from_one_node_list(config, vendor):
    vendor.bodies["/nodes/pve1/lxc"] = [{"vmid": 105, "name": "web", "status": "running"}]
    _read(config, "/nodes/pve1/lxc")
    _read(config, "/nodes/pve1/lxc/105/pending")
    assert memory.uses(config.ledger_log_path, "pve", URL, "nas")["complete"] is False


def test_uses_is_incomplete_after_learn_saw_part(config, vendor):
    vendor.bodies["/access/permissions"] = {"/": {"Sys.Audit": 1}, "/vms/105": {"VM.Audit": 1}}
    engine.learn("pve", config=config, ledger_config=config)
    out = memory.uses(config.ledger_log_path, "pve", URL, "nas")
    assert out["complete"] is False and "partial_sight" in out["why"]
    vendor.bodies["/access/permissions"] = LISTS["/access/permissions"]
    engine.learn("pve", config=config, ledger_config=config)                 # a later learn that sees it all clears it
    assert memory.uses(config.ledger_log_path, "pve", URL, "nas")["complete"] is True


def test_a_learn_that_dies_midway_leaves_partial_sight_never_a_stale_whole(config, vendor, monkeypatch):
    engine.learn("pve", config=config, ledger_config=config)                 # a whole learn: the sight reads whole
    assert memory.uses(config.ledger_log_path, "pve", URL, "nas")["complete"] is True

    def dies(p):
        p.read("/cluster/resources")                             # began to read, then died
        raise RuntimeError("killed")
    monkeypatch.setitem(memory.SHAPES, "pve", replace(memory.shape("pve"), learn=dies))
    with pytest.raises(RuntimeError):
        engine.learn("pve", config=config, ledger_config=config)
    out = memory.uses(config.ledger_log_path, "pve", URL, "nas")
    assert out["complete"] is False and "partial_sight" in out["why"]


def test_a_gone_guest_is_not_a_user(config, vendor, monkeypatch):
    monkeypatch.setattr(memory, "_now", lambda: 1_000_000.0)
    _feed_all(config)
    vendor.bodies["/cluster/resources"] = [r for r in RESOURCES if r.get("vmid") != 100]
    monkeypatch.setattr(memory, "_now", lambda: 1_003_600.0)
    _read(config, "/cluster/resources")
    out = memory.uses(config.ledger_log_path, "pve", URL, "nas")
    assert out["guests"] == [] and out["complete"] is True


def test_an_empty_config_is_a_failed_read_and_keeps_the_disks(config, vendor):
    _feed_all(config)
    vendor.bodies["/nodes/pve1/qemu/100/pending"] = []
    _read(config, "/nodes/pve1/qemu/100/pending")
    assert [g["guest"] for g in memory.uses(config.ledger_log_path, "pve", URL, "nas")["guests"]] == ["qemu/100"]


def test_a_guest_that_moved_runs_on_its_new_node_only(config, vendor):
    _read(config, "/cluster/resources")
    vendor.bodies["/cluster/resources"] = [{**r, "node": "pve2"} if r.get("vmid") == 105 else r for r in RESOURCES]
    _read(config, "/cluster/resources")
    [m] = memory.where(config.ledger_log_path, "pve", URL, "105")["matches"]
    assert m["node"] == "pve2" and all(p.startswith("GET /nodes/pve2/") for p in m["paths"])


def test_a_storage_on_two_nodes_answers_a_path_on_each(config):
    _feed(config, "/cluster/resources", [{"type": "storage", "storage": "nas", "node": n, "status": "available"}
                                      for n in ("pve1", "pve2")])
    assert memory.resolve("nas", product="pve", url=URL, ledger_path=config.ledger_log_path)["paths"] == [
        "GET /nodes/pve1/storage/nas/status", "GET /nodes/pve2/storage/nas/status"]


def test_an_eviction_that_drops_an_edge_makes_uses_incomplete(config, monkeypatch):
    """A guest that leaves at the size limit takes its disks with it: `uses` then says `edges_evicted`, and not
    `complete` with no guests."""
    t = iter(range(1, 1000))
    monkeypatch.setattr(memory, "_now", lambda: 1_000_000.0 + next(t))
    _feed(config, "/cluster/resources", RESOURCES)
    for p, k, v in (("/nodes/pve1/lxc/105/pending", "lxc", "105"), ("/nodes/pve1/qemu/100/pending", "qemu", "100")):
        _feed(config, f"/nodes/{{node}}/{k}/{{vmid}}/pending", PENDING[p], bound={"node": "pve1", "vmid": v})
    assert memory.uses(config.ledger_log_path, "pve", URL, "nas")["guests"][0]["guest"] == "qemu/100"
    monkeypatch.setattr(memory, "MAX_ENTITIES", 5)
    _feed(config, "/nodes/{node}/qemu", [{"vmid": 100, "name": "db", "status": "stopped"}], bound={"node": "pve1"})
    _feed(config, "/nodes/{node}/lxc", [{"vmid": 105, "name": "web", "status": "running"}], bound={"node": "pve1"})
    _feed(config, "/storage", [{"storage": f"extra{i}", "type": "dir"} for i in range(3)])
    with sqlite3.connect(_db(config)) as db:
        ents = [n for (n,) in db.execute("SELECT nid FROM entity")]
    assert "qemu/100" in ents and "storage/nas" not in ents
    out = memory.uses(config.ledger_log_path, "pve", URL, "nas")
    assert out["complete"] is False and "edges_evicted" in out["why"]


def test_an_evicted_guest_leaves_uses_incomplete_even_with_no_edge_to_lose(config, monkeypatch):
    """A guest whose config was never kept counts as `configs_unread`; evicted, it would vanish from
    that count and `uses` would turn complete by forgetting. Any eviction since the configs were kept
    is a reason."""
    t = iter(range(1, 1000))
    monkeypatch.setattr(memory, "_now", lambda: 1_000_000.0 + next(t))
    _feed(config, "/cluster/resources", RESOURCES)
    _feed(config, "/nodes/{node}/lxc/{vmid}/pending", PENDING["/nodes/pve1/lxc/105/pending"],
          bound={"node": "pve1", "vmid": "105"})
    assert "configs_unread" in memory.uses(config.ledger_log_path, "pve", URL, "nas")["why"]
    monkeypatch.setattr(memory, "MAX_ENTITIES", 3)
    _feed(config, "/nodes/{node}/lxc", [{"vmid": 105, "name": "web", "status": "running"}], bound={"node": "pve1"})
    _feed(config, "/storage", [{"storage": f"extra{i}", "type": "dir"} for i in range(2)])
    with sqlite3.connect(_db(config)) as db:
        ents = [n for (n,) in db.execute("SELECT nid FROM entity")]
    assert "qemu/100" not in ents
    out = memory.uses(config.ledger_log_path, "pve", URL, "nas")
    assert out["complete"] is False and "edges_evicted" in out["why"]
