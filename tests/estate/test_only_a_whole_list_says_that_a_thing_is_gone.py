"""What can retire a thing: a whole list from the reads that own it, and no other read."""
from __future__ import annotations

import json
import sqlite3

import pytest

from estate_memory_remote import (
    LISTS,
    RESOURCES,
    URL,
    _Config,
    _db,
    _feed,
    _feed_all,
    _gone_things,
    _owner,
    _read,
    _where,
    _Wire,
)
from proximo.core import engine, planner
from proximo.estate import memory


@pytest.fixture
def config(tmp_path):
    return _Config("pve", URL, "/dev/null", ledger_log_path=str(tmp_path / "audit.log"))


@pytest.fixture
def vendor(monkeypatch):
    w = _Wire(LISTS)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    return w


# --- gone, and back ---------------------------------------------------------------------------------

def test_a_whole_read_says_what_is_gone_and_a_later_one_brings_it_back(config, vendor, monkeypatch):
    t0 = 1_000_000.0
    monkeypatch.setattr(memory, "_now", lambda: t0)
    _read(config, "/cluster/resources")
    later = [r for r in RESOURCES if r.get("vmid") != 100]
    later.append({"id": "lxc/106", "type": "lxc", "vmid": 106, "node": "pve1", "name": "new", "status": "running"})
    vendor.bodies["/cluster/resources"] = later
    monkeypatch.setattr(memory, "_now", lambda: t0 + 3600)
    _read(config, "/cluster/resources")
    # The nightly shape: 100 was last seen an hour before the whole read that found it gone. The date of
    # the retire is that read: when it went, not when it was last seen.
    [gone] = _gone_things(config.ledger_log_path, "pve", URL)
    assert gone["id"] == "100" and gone["last_seen"] < gone["gone_at"]
    assert _where(config, "100")["matches"][0]["status"] == "gone"
    vendor.bodies["/cluster/resources"] = RESOURCES          # 100 seen again: not gone; 106 is gone
    monkeypatch.setattr(memory, "_now", lambda: t0 + 7200)
    _read(config, "/cluster/resources")
    assert [g["id"] for g in _gone_things(config.ledger_log_path, "pve", URL)] == ["106"]


def test_a_node_scoped_read_never_makes_anything_gone(config, vendor, monkeypatch):
    t0 = 1_000_000.0
    monkeypatch.setattr(memory, "_now", lambda: t0)
    _read(config, "/cluster/resources")
    vendor.bodies["/nodes/pve1/lxc"] = [{"vmid": 105, "name": "web", "status": "running"}]
    monkeypatch.setattr(memory, "_now", lambda: t0 + 60)
    _read(config, "/nodes/pve1/lxc")
    assert _gone_things(config.ledger_log_path, "pve", URL) == []


# ======================== what retires a thing =====================================

def _gone(config):
    return [g["id"] for g in _gone_things(config.ledger_log_path, "pve", URL)]


# --- only a WHOLE read can retire or begin -----------------------------------------------------

@pytest.mark.parametrize("args,fields",
                         [({"type": "vm"}, None), ({}, "type,vmid,node,status"), ({"type": "node"}, None)])
def test_a_filtered_or_projected_resources_read_never_retires(config, monkeypatch, args, fields):
    monkeypatch.setattr(memory, "_now", lambda: 1_000_000.0)
    _feed(config, "/cluster/resources", RESOURCES)
    monkeypatch.setattr(memory, "_now", lambda: 1_000_060.0)
    _feed(config, "/cluster/resources", [r for r in RESOURCES if r.get("vmid") != 100], args=args, fields=fields)
    assert _gone(config) == []


def test_an_empty_resources_read_never_retires(config, monkeypatch):
    monkeypatch.setattr(memory, "_now", lambda: 1_000_000.0)
    _feed(config, "/cluster/resources", RESOURCES)
    monkeypatch.setattr(memory, "_now", lambda: 1_000_060.0)
    _feed(config, "/cluster/resources", [])
    assert _gone(config) == []


def test_a_remote_with_no_name_never_retires(config, monkeypatch):
    for t, rows in ((1_000_000.0, RESOURCES), (1_000_060.0, RESOURCES[:1])):
        monkeypatch.setattr(memory, "_now", lambda t=t: t)
        memory.feed(config.ledger_log_path, "pve", "", "/cluster/resources", {}, {}, rows, source="s", untrusted=False)
    assert _gone_things(config.ledger_log_path, "pve", "") == []


def test_a_whole_list_retires_what_it_no_longer_has(config, vendor, monkeypatch):
    monkeypatch.setattr(memory, "_now", lambda: 1_000_000.0)
    _feed_all(config)
    _feed(config, "/nodes/{node}/storage/{storage}/content",
          [{"volid": "nas:backup/vzdump-lxc-105-x.tar.zst", "format": "tar.zst", "content": "backup", "vmid": 105}],
          bound={"node": "pve1", "storage": "nas"})
    for p in ("/access/acl", "/cluster/backup", "/pools"):
        vendor.bodies[p] = []
    vendor.bodies["/nodes/pve1/network"] = [{"iface": "vmbr1", "type": "bridge", "active": 1}]
    monkeypatch.setattr(memory, "_now", lambda: 1_000_060.0)
    for p in ("/access/acl", "/cluster/backup", "/pools", "/nodes/pve1/network"):
        _read(config, p)
    _feed(config, "/nodes/{node}/storage/{storage}/content", [], bound={"node": "pve1", "storage": "nas"})
    assert sorted(_gone(config)) == sorted(["/vms/105 user/ops@pve PVEVMUser", "backup-nightly", "core", "pve1/vmbr0",
                                         "nas:backup/vzdump-lxc-105-x.tar.zst"])


def test_a_filtered_content_read_retires_nothing(config, monkeypatch):
    monkeypatch.setattr(memory, "_now", lambda: 1_000_000.0)
    rows = [{"volid": "nas:backup/a.tar", "content": "backup", "vmid": 105}]
    _feed(config, "/nodes/{node}/storage/{storage}/content", rows, bound={"node": "pve1", "storage": "nas"})
    monkeypatch.setattr(memory, "_now", lambda: 1_000_060.0)
    _feed(config, "/nodes/{node}/storage/{storage}/content", [], bound={"node": "pve1", "storage": "nas"},
          args={"vmid": "106"})
    assert _gone(config) == []


# --- owners retire their own facts ------------------------------------------------------------------

def test_a_disabled_storage_the_definitions_hold_does_not_flap(config, vendor, monkeypatch):
    monkeypatch.setattr(memory, "_now", lambda: 1_000_000.0)
    vendor.bodies["/storage"] = LISTS["/storage"] + [{"storage": "cold", "type": "dir", "disable": 1}]
    _read(config, "/storage")
    _read(config, "/cluster/resources")
    monkeypatch.setattr(memory, "_now", lambda: 1_000_060.0)
    _read(config, "/cluster/resources")
    assert "cold" not in _gone(config)
    vendor.bodies["/storage"] = LISTS["/storage"]                 # its owner drops it: now it is gone
    monkeypatch.setattr(memory, "_now", lambda: 1_000_120.0)
    _read(config, "/storage")
    assert "cold" in _gone(config)


_X = [{"id": "storage/pve1/x", "type": "storage", "storage": "x", "node": "pve1", "status": "available"}]


def _x_dropped_by_resources(config, monkeypatch):
    """`/storage` never read whole: `resources` is the one owner of storage x, and its whole read drops x.
    The rule guards against a PVE that leaves a storage disabled in the definitions out of `resources`. That PVE
    does so is not verified."""
    monkeypatch.setattr(memory, "_now", lambda: 1_000_000.0)
    _feed(config, "/cluster/resources", RESOURCES + _X)
    monkeypatch.setattr(memory, "_now", lambda: 1_000_060.0)
    _feed(config, "/cluster/resources", RESOURCES)
    assert _gone(config) == ["x"]
    monkeypatch.setattr(memory, "_now", lambda: 1_000_120.0)


@pytest.mark.parametrize("how", [{"args": {"type": "dir"}}, {"fields": "storage,type"}, {"evaluating": True}],
                         ids=["an-argument", "a-field-subset", "the-doors-own-look"])
def test_a_storage_list_read_that_cannot_own_never_brings_back_a_storage_resources_dropped(config, monkeypatch, how):
    """A `/storage` read that cannot own lists x: it feeds no storage, so x stays gone, dated by the drop,
    and the next `resources` read does not retire it a second time."""
    _x_dropped_by_resources(config, monkeypatch)
    memory.feed(config.ledger_log_path, "pve", URL, "/storage", {}, how.get("args", {}),
                [{"storage": "x", "type": "dir", "disable": 1}], source="s", untrusted=False,
                fields=how.get("fields"), evaluating=how.get("evaluating", False))
    assert _gone(config) == ["x"]
    monkeypatch.setattr(memory, "_now", lambda: 1_000_180.0)
    _feed(config, "/cluster/resources", RESOURCES)
    with sqlite3.connect(_db(config)) as db:
        assert db.execute("SELECT gone_at FROM entity WHERE kind='storage' AND key='x'").fetchone() == (1_000_060.0,)
    out = _gone_things(config.ledger_log_path, "pve", URL)
    assert [g["gone_at"] for g in out if g["id"] == "x"] == [memory._iso(1_000_060.0)]


def test_a_whole_storage_list_read_still_feeds_and_owns_a_storage_resources_dropped(config, monkeypatch):
    """The control. A whole `/storage` read lists x, so x is back and `/storage` holds it. A `resources`
    read without x keeps it. The whole `/storage` read without x retires it, dated by that read."""
    _x_dropped_by_resources(config, monkeypatch)
    _feed(config, "/storage", [{"storage": "local", "type": "dir"}, {"storage": "x", "type": "dir", "disable": 1}])
    assert _gone(config) == []
    monkeypatch.setattr(memory, "_now", lambda: 1_000_180.0)
    _feed(config, "/cluster/resources", RESOURCES)
    assert _gone(config) == []
    monkeypatch.setattr(memory, "_now", lambda: 1_000_240.0)
    _feed(config, "/storage", [{"storage": "local", "type": "dir"}])
    with sqlite3.connect(_db(config)) as db:
        assert db.execute("SELECT gone_at FROM entity WHERE kind='storage' AND key='x'").fetchone() == (1_000_240.0,)


# --- what the engine hands the feed, eviction, the cut, the key, the open ---

@pytest.mark.parametrize("path,fields,key", [("/storage", "storage", "nas"),
                                             ("/cluster/resources", "type,vmid,node,status", "100")])
def test_a_field_subset_read_through_the_engine_never_retires(config, vendor, monkeypatch, path, fields, key):
    """THROUGH THE ENGINE: `fields` reaches the feed, so a projected read does not retire.
    The control is the same read asked whole, which does retire."""
    monkeypatch.setattr(memory, "_now", lambda: 1_000_000.0)
    _read(config, path)
    vendor.bodies[path] = [r for r in LISTS[path] if str(r.get("storage", r.get("vmid"))) != key]
    monkeypatch.setattr(memory, "_now", lambda: 1_000_060.0)
    out = _read(config, path, fields=fields)
    assert all(set(r) <= set(fields.split(",")) for r in out["data"])      # the model got a projection
    assert _gone(config) == []
    monkeypatch.setattr(memory, "_now", lambda: 1_000_120.0)
    _read(config, path)                                                      # the control: whole, so it retires
    assert _gone(config) == [key]


@pytest.mark.parametrize("method,path,args,key", [
    ("POST", "/pools", {"poolid": "new"}, "core"),
    ("PUT", "/access/acl", {"path": "/vms/105", "roles": "PVEVMUser", "users": "x@pve"},
     "/vms/105 user/ops@pve PVEVMUser"),
    ("POST", "/cluster/backup", {"id": "j2", "starttime": "02:00"}, "backup-nightly"),
])
def test_a_plans_own_look_at_its_record_never_retires(config, vendor, monkeypatch, method, path, args, key):
    """A plan's `_live_state` read of its twin is whole and unfiltered (`fields="all"`,
    `evaluating=True`), so only the `evaluating` flag keeps it from retiring. The flag
    reaches the feed: an emptied twin list does not make its things gone."""
    monkeypatch.setattr(memory, "_now", lambda: 1_000_000.0)
    _feed_all(config)
    vendor.bodies[path] = []
    monkeypatch.setattr(memory, "_now", lambda: 1_000_060.0)
    planner.plan(engine.resolve("pve", method, path), dict(args), path=path, config=config, ledger_config=config)
    assert path in vendor.calls[8:], "the plan did not read its twin"
    assert key not in _gone(config)


# ======================== the keyed-row rule: absent is not proof ==================================
# A whole list with a row memory cannot key retires nothing: that row may be the very thing a retire
# would call gone (a field renamed in another version, a garbled answer).

_CONTENT_T = "/nodes/{node}/storage/{storage}/content"


_VOLS = [{"volid": "nas:backup/vzdump-lxc-105-a.tar.zst", "format": "tar.zst", "content": "backup", "vmid": 105},
         {"volid": "nas:backup/vzdump-lxc-105-b.tar.zst", "format": "tar.zst", "content": "backup", "vmid": 105}]


#: template, bound, owner, the first whole answer, a later whole answer that lists less
KEYED = [
    ("/cluster/resources", {}, "resources", RESOURCES, RESOURCES[:4]),
    ("/storage", {}, "/storage", LISTS["/storage"], LISTS["/storage"][:1]),
    ("/cluster/backup", {}, "/cluster/backup", LISTS["/cluster/backup"], [{"id": "backup-other"}]),
    ("/pools", {}, "/pools", LISTS["/pools"], [{"poolid": "other"}]),
    ("/access/acl", {}, "/access/acl", LISTS["/access/acl"],
     [{"path": "/", "type": "user", "ugid": "new@pve", "roleid": "PVEAuditor"}]),
    ("/nodes/{node}/network", {"node": "pve1"}, "network/pve1", LISTS["/nodes/pve1/network"],
     LISTS["/nodes/pve1/network"][1:]),
    (_CONTENT_T, {"node": "pve1", "storage": "nas"}, "content/pve1/nas", _VOLS, _VOLS[1:]),
]


#: rows no list can key, then each list's own (a kept row missing a field its key is built from)
UNKEYABLE = ["x", None, 7, {"bogus": 1}, ["lxc/105"]]


UNKEYABLE_BY = {
    "/cluster/resources": [{"type": "qemu"}, {"type": "lxc", "vmid": None}, {"type": "node"},
                           {"type": "storage", "node": "pve1"}, {"vmid": 100, "node": "pve1"}, {"type": 5},
                           {"type": "qemu", "vmid": 9, "node": "pve1"},                  # the vendor's `id` missing
                           # the vendor's row whole (`id`, `type`), and no id of a guest, a node or a storage
                           {"id": "guest-9", "type": "qemu", "node": "pve1"},
                           {"id": "node/pve9", "type": "node"},
                           {"id": "storage/pve1/y", "type": "storage", "node": "pve1"}],
    "/storage": [{"storage": ""}, {"storage": None, "type": "dir"}, {"storage": "  "}],
    "/cluster/backup": [{"id": None}, {"enabled": 1}],
    "/pools": [{"poolid": ""}, {"members": []}],
    "/access/acl": [{"path": "/vms/105", "ugid": "ops@pve", "roleid": "PVEVMUser"},          # no type
                    {"path": "/vms/105", "type": "user", "ugid": "ops@pve"},                 # no role
                    {"path": "/vms/105", "type": "user", "roleid": "PVEVMUser"},             # no subject
                    {"type": "user", "ugid": "ops@pve", "roleid": "PVEVMUser"}],             # no path
    "/nodes/{node}/network": [{"type": "bridge", "active": 1}, {"iface": None}, {"iface": "vmbr9"}],   # no `type`
    _CONTENT_T: [{"content": "backup", "vmid": 105}, {"volid": ""}, {"volid": "", "format": "raw"},
                 {"volid": "nas:backup/vzdump-lxc-105-c.tar.zst"}],                              # no `format`
}


_KEYED_CASES = [(*c, bad) for c in KEYED for bad in (*UNKEYABLE, *UNKEYABLE_BY[c[0]])]


def _drops(config, owner):
    with sqlite3.connect(_db(config)) as db:
        return db.execute("SELECT count(*) FROM sighting WHERE product='pve' AND owner=? AND dropped IS NOT NULL",
                          (owner,)).fetchone()[0]


def _whole_at(config, owner):
    with sqlite3.connect(_db(config)) as db:
        return float(db.execute("SELECT v FROM meta WHERE product='pve' AND k=?", (f"whole:{owner}",)).fetchone()[0])


@pytest.mark.parametrize("template,bound,owner,first,later,bad", _KEYED_CASES,
                         ids=[f"{c[0]} {json.dumps(c[5])}" for c in _KEYED_CASES])
def test_a_pve_list_with_a_row_it_cannot_key_retires_nothing(config, monkeypatch, template, bound, owner, first,
                                                             later, bad):
    monkeypatch.setattr(memory, "_now", lambda: 1_000_000.0)
    _feed(config, template, first, bound=bound)
    assert _whole_at(config, owner) == 1_000_000.0                          # the first answer owned
    monkeypatch.setattr(memory, "_now", lambda: 1_000_060.0)
    _feed(config, template, [*later, bad], bound=bound)
    assert _drops(config, owner) == 0 and _gone(config) == []
    assert _whole_at(config, owner) == 1_000_000.0                          # and this one did not
    monkeypatch.setattr(memory, "_now", lambda: 1_000_120.0)
    _feed(config, template, later, bound=bound)                             # the control: every row keyed
    assert _drops(config, owner) >= 1 and _whole_at(config, owner) == 1_000_120.0


def test_a_resources_row_of_a_type_memory_does_not_keep_never_stops_the_retiring(config, monkeypatch):
    """The vendor lists more than this shape keeps (a network, an sdn zone, a pool): such a row needs no
    key, or a healthy estate would never retire anything again."""
    others = [{"id": "network/pve1/vmbr0", "type": "network", "node": "pve1"},
              {"id": "sdn/pve1/zone1", "type": "sdn"}, {"id": "/pool/core", "type": "pool"}]
    monkeypatch.setattr(memory, "_now", lambda: 1_000_000.0)
    _feed(config, "/cluster/resources", [*RESOURCES, *others])
    monkeypatch.setattr(memory, "_now", lambda: 1_000_060.0)
    _feed(config, "/cluster/resources", [*RESOURCES[:4], *others])
    assert _gone(config) == ["100"]


@pytest.mark.parametrize("template", ["/storage", "/cluster/backup", "/pools", "/access/acl"])
def test_a_true_empty_pve_list_still_retires(config, monkeypatch, template):
    monkeypatch.setattr(memory, "_now", lambda: 1_000_000.0)
    _feed(config, template, LISTS[template])
    monkeypatch.setattr(memory, "_now", lambda: 1_000_060.0)
    _feed(config, template, [])
    assert _drops(config, template) >= 1


def test_an_unkeyable_storage_list_feeds_no_storage(config, monkeypatch):
    """A `/storage` read that cannot own feeds nothing (the frame's rule for the one two-owner pair). So a
    list with a row it cannot key neither retires nor brings back what `resources` dropped."""
    _feed(config, "/storage", [{"storage": "fresh", "type": "dir"}, {"bogus": 1}])
    assert _where(config, "fresh")["verdict"] != "found"


# --- memory's own need, apart from the vendor's row (which `memory.feed` holds first) --------------

@pytest.mark.parametrize("template,rows", [
    ("/cluster/resources", [*RESOURCES, "x"]), ("/storage", [{"storage": "local"}, None]),
    ("/cluster/resources", [*RESOURCES, {"vmid": 100, "node": "pve1"}]),                  # no `type`
    ("/access/acl", [{"type": "user", "ugid": "ops@pve", "roleid": "PVEVMUser"}]),        # no path
    ("/access/acl", [{"path": "/", "type": "user", "roleid": "PVEVMUser"}]),              # no subject
    ("/access/acl", [{"path": "/", "ugid": "ops@pve", "roleid": "PVEVMUser"}]),           # no type
    ("/access/acl", [{"path": "/", "type": "user", "ugid": "ops@pve"}]),                  # no role
    ("/nodes/{node}/network", [{"type": "bridge"}]), ("/pools", [{"poolid": " "}]),
])
def test_the_pve_shape_owns_no_list_it_cannot_key_whatever_the_frame_holds(config, template, rows):
    assert None in [memory.shape("pve").row_id(template, r) for r in rows]
    assert _owner(config.ledger_log_path, "pve", template, rows, bound={"node": "pve1"}, url=URL) is None


def test_a_grant_short_of_its_key_is_never_kept(config, monkeypatch):
    """A grant with no type has no key. Kept under `subject/...`, a name no whole read lists
    again, it would never leave."""
    good = LISTS["/access/acl"][0]
    _feed(config, "/access/acl", [good, {k: v for k, v in good.items() if k != "type"},
                               {k: v for k, v in good.items() if k != "roleid"}])
    with sqlite3.connect(_db(config)) as db:
        assert [k for (k,) in db.execute("SELECT key FROM entity WHERE kind='acl'")] == \
            ["/vms/105 user/ops@pve PVEVMUser"]
