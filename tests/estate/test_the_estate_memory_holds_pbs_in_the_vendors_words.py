"""PBS's shape for the estate memory (vendor/pbs/memory.py): datastores, namespaces, backup groups,
remotes and sync/verify/prune jobs, kept in the vendor's own words and answered by its own ids. Field
names are the vendor's documented ones (the PBS api-viewer schema: `store`, `name`, `ns`,
`backup-type`, `backup-id`, `last-backup`, `backup-count`, `host`, `remote`, `remote-store`, `id`).
Every value here is invented; the remote is unreachable by construction.
"""
from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass

import pytest

from estate_memory_remote import _gone_things, _learn_sight, _owner, _sight, _whole_read
from proximo.core import engine, gates, governance
from proximo.doors import shell as shell
from proximo.estate import memory
from proximo.operator import settings
from proximo.vendor import arm, wire
from proximo.vendor.pbs import memory as memory_pbs

URL = "https://unreachable.invalid:8007/api2/json"
PVE_URL = "https://unreachable.invalid:8006/api2/json"

PBS = {
    "/admin/datastore": [{"store": "tank", "backend-type": "filesystem", "comment": None,
                          "mount-status": "nonremovable"},
                         {"store": "cold", "backend-type": "filesystem", "mount-status": "nonremovable",
                          "maintenance": "read-only"}],
    "/config/datastore": [{"name": "tank", "path": "/invented/tank"}, {"name": "cold", "path": "/invented/cold"}],
    "/admin/datastore/tank/namespace": [{"ns": ""}, {"ns": "prod"}, {"ns": "prod/web"}],
    "/admin/datastore/cold/namespace": [{"ns": ""}],
    "/admin/datastore/tank/groups": [{"backup-type": "vm", "backup-id": "105", "last-backup": 1_700_000_000,
                                      "backup-count": 3, "files": ["index.json.blob"], "owner": "ops@pbs"}],
    "/admin/datastore/tank/groups?ns=prod": [{"backup-type": "ct", "backup-id": "200", "last-backup": 1_700_000_100,
                                              "backup-count": 1, "files": [], "owner": "ops@pbs"}],
    "/admin/datastore/tank/groups?ns=prod/web": [],
    "/admin/datastore/cold/groups": [{"backup-type": "vm", "backup-id": "105", "last-backup": 1_690_000_000,
                                      "backup-count": 9, "files": []}],
    "/config/remote": [{"name": "offsite", "host": "backup.example", "auth-id": "sync@pbs"}],
    "/config/sync": [{"id": "s-offsite", "store": "cold", "remote": "offsite", "remote-store": "far",
                      "ns": "", "schedule": "daily"}],
    "/config/verify": [{"id": "v-tank", "store": "tank", "ns": "prod"}],
    "/config/prune": [{"id": "p-cold", "store": "cold", "schedule": "daily"}],
    # PBS writes the propagate bit as a bool, where PVE writes 1 or 0
    "/access/permissions": {"/": {"Datastore.Audit": True, "Remote.Audit": True, "RemoteDatastore.Audit": True,
                                  "Sys.Audit": True}},
}

#: The served token: its public id, and a secret no file memory writes may ever hold.
TOKEN_A, TOKEN_B = "invented@pbs!wide", "invented@pbs!narrow"
SECRET_A, SECRET_B = "PLANTED-SECRET-AAAA-0000", "PLANTED-SECRET-BBBB-1111"

PVE = {
    "/cluster/resources": [
        {"id": "node/pve1", "type": "node", "node": "pve1", "status": "online"},
        {"id": "lxc/105", "type": "lxc", "vmid": 105, "node": "pve1", "name": "web", "status": "running"},
        {"id": "qemu/100", "type": "qemu", "vmid": 100, "node": "pve1", "name": "105", "status": "stopped"},
    ],
}


class _Wire:
    """The vendor, by path (and `ns`, which a groups read carries as a parameter). A path it does not
    hold answers a 500-shaped failure."""

    def __init__(self, bodies):
        self.bodies, self.calls, self.params = dict(bodies), [], []

    def call(self, method, path, params=None):
        ns = (params or {}).get("ns")
        at = f"{path}?ns={ns}" if ns else path
        self.calls.append(at)
        self.params.append((path, dict(params or {})))
        if at not in self.bodies:
            raise RuntimeError(f"vendor down for {at}")
        return self.bodies[at]


@dataclass(frozen=True)
class _Config(wire.Remote):
    ledger_log_path: str = ""
    ledger_key_path: str | None = None


@pytest.fixture
def _wires(monkeypatch):
    held: dict[str, _Wire] = {}
    monkeypatch.setattr(engine, "_client", lambda product, c=None: held[product])
    return held


def _serve(config, token_id, secret):
    """Swap the served token behind the one URL, as arm and disarm do."""
    with open(config.token_path, "w") as f:
        f.write(f"{token_id}:{secret}\n")


@pytest.fixture
def config(tmp_path):
    token = tmp_path / "pbs.served"
    token.write_text(f"{TOKEN_A}:{SECRET_A}\n")
    token.chmod(0o600)
    return _Config("pbs", URL, str(token), ledger_log_path=str(tmp_path / "audit.log"))


@pytest.fixture
def pve_config(tmp_path):
    return _Config("pve", PVE_URL, "/dev/null", ledger_log_path=str(tmp_path / "audit.log"))


@pytest.fixture
def vendor(_wires):
    _wires["pbs"] = _Wire(PBS)
    return _wires["pbs"]


@pytest.fixture
def pve_vendor(_wires):
    _wires["pve"] = _Wire(PVE)
    return _wires["pve"]


def _read(config, path, args=None, **kw):
    return engine.execute(engine.resolve("pbs", "GET", path), dict(args or {}), config=config, ledger_config=config,
                          path=path, **kw)


def _feed_all(config):
    for p in ("/admin/datastore", "/config/datastore", "/admin/datastore/tank/namespace",
              "/admin/datastore/cold/namespace", "/config/remote", "/config/sync", "/config/verify",
              "/config/prune"):
        _read(config, p)
    _read(config, "/admin/datastore/tank/groups")
    _read(config, "/admin/datastore/tank/groups", args={"ns": "prod"})
    _read(config, "/admin/datastore/cold/groups")


def _feed_all_pve(config):
    engine.execute(engine.resolve("pve", "GET", "/cluster/resources"), {}, config=config, ledger_config=config,
                   path="/cluster/resources")


def _where(config, words, **kw):
    return memory.where(config.ledger_log_path, "pbs", URL, words, **kw)


def _db(config):
    return sqlite3.connect(settings.memory_path(config.ledger_log_path))


def _owners(config):
    with _db(config) as db:
        return sorted(o for (o,) in db.execute("SELECT DISTINCT owner FROM sighting WHERE product='pbs'"))


def _kinds_with_ident(config, kind, ident):
    with _db(config) as db:
        return [k for (k,) in db.execute("SELECT key FROM entity WHERE product='pbs' AND kind=? AND ident=?",
                                         (kind, ident))]


def _see_all(config):
    """What a learn with every sight leaves: every flag whole for the served token, so a whole read by
    that token owns its list. The id is the production reader's, never spelled here."""
    _sight(config.ledger_log_path, "pbs", URL, ("datastore_sight", "remote_sight", "push_sight"), arm.served_id(config))


def _sync_all(template):
    """The args a read of `template` owns its list with: every direction for the sync list."""
    return {"sync-direction": "all"} if template == "/config/sync" else None


def _taint_marked(config, product):
    ledger_dir = os.path.dirname(config.ledger_log_path)
    if not gates.is_tainted(ledger_dir):
        return False
    with open(gates._marker_path(ledger_dir), encoding="utf-8") as marker:
        return any(s.startswith(f"{product}:") for s in json.load(marker)["sources"])


def _raise_oserror(*a, **k):
    raise OSError("read-only")


# --- the seam -------------------------------------------------------------------------------------

def test_each_product_points_a_miss_at_its_own_live_read(config, vendor, pve_config, pve_vendor):
    _read(config, "/admin/datastore")
    _feed_all_pve(pve_config)
    assert _where(config, "nothing-here")["next"] == ["GET /admin/datastore"]
    assert memory.where(pve_config.ledger_log_path, "pve", PVE_URL, "nothing-here")["next"] == \
        ["GET /cluster/resources"]
    assert memory.where(config.ledger_log_path, "pbs", "https://never.invalid:8007/api2/json", "x")["next"] == \
        ["GET /admin/datastore"]                               # an empty memory too


def test_changed_begins_at_the_products_whole_list(config, vendor):
    _see_all(config)
    _read(config, "/config/remote")                                 # fed, but not the datastore list
    assert _whole_read(config.ledger_log_path, "pbs", URL, "datastores") is None
    _read(config, "/admin/datastore")
    assert _whole_read(config.ledger_log_path, "pbs", URL, "datastores") is not None


# --- finding things in the vendor's words ---------------------------------------------------------

def test_a_datastore_read_feeds_memory_and_where_finds_it(config, vendor):
    _read(config, "/admin/datastore")
    out = _where(config, "tank")
    assert out["verdict"] == "found"
    assert out["matches"][0] == {**out["matches"][0], "kind": "datastore", "id": "tank"}
    assert out["matches"][0]["paths"] == ["GET /admin/datastore/tank/status"]


def test_a_read_through_the_engine_feeds_memory(config, vendor):
    """The engine's own seam (`kept.keep`, `memory.feeds(row.product)`): a PBS read through
    `engine.execute` is what feeds, not a direct `memory.feed`."""
    engine.execute(engine.resolve("pbs", "GET", "/admin/datastore"), {}, config=config, ledger_config=config,
                   path="/admin/datastore")
    assert _where(config, "tank")["verdict"] == "found"


def test_the_engines_own_evaluating_read_retires_nothing(config, vendor):
    _see_all(config)
    _read(config, "/admin/datastore")                                       # the one list that names tank here
    vendor.bodies["/admin/datastore"] = []
    _read(config, "/admin/datastore", evaluating=True)                      # the door's own look, not a whole read
    assert [m["status"] for m in _where(config, "tank")["matches"] if m["kind"] == "datastore"] != ["gone"]
    _read(config, "/admin/datastore")                                       # the control: a whole read does retire it
    assert [m["status"] for m in _where(config, "tank")["matches"] if m["kind"] == "datastore"] == ["gone"]


def test_the_config_list_names_a_store_by_name(config, vendor):
    """`/config/datastore` spells the store `name` (the vendor's schema), `/admin/datastore` `store`."""
    _read(config, "/config/datastore")
    out = _where(config, "datastore cold")
    assert [(m["kind"], m["id"]) for m in out["matches"]] == [("datastore", "cold")]


def test_a_group_matches_by_its_vendor_spelling_only(config, vendor):
    _feed_all(config)
    assert _where(config, "vm/105")["verdict"] == "found"
    assert {x["id"] for x in _where(config, "105")["matches"]} == {"vm/105"}   # the bare backup-id
    assert _where(config, "VM/105")["verdict"] == "not_in_memory"           # case is the vendor's
    assert _where(config, "10")["verdict"] == "not_in_memory"               # exact, never a prefix


def test_the_bare_id_never_widens_pve(pve_config, pve_vendor):
    """PVE's id_names is empty: a digits word matches only a vmid there, never
    the guest whose NAME is those digits."""
    _feed_all_pve(pve_config)
    out = memory.where(pve_config.ledger_log_path, "pve", PVE_URL, "105")
    assert [(m["kind"], m["id"]) for m in out["matches"]] == [("lxc", "105")]


def test_the_same_group_in_two_stores_is_two_matches_in_store_order(config, vendor):
    _feed_all(config)
    m = _where(config, "group vm/105")["matches"]
    assert [(x["id"], x["store"]) for x in m] == [("vm/105", "cold"), ("vm/105", "tank")]


def test_the_answer_shows_the_vendor_id_never_memorys_key(config, vendor):
    _feed_all(config)
    ids = [x["id"] for x in _where(config, "ct/200")["matches"]] + [x["id"] for x in _where(config,
                                                                                            "prod/web")["matches"]]
    assert ids == ["ct/200", "prod/web"]                                 # never "tank/prod/ct/200"
    [group] = _where(config, "ct/200")["matches"]
    assert (group["store"], group["ns"], group["name"]) == ("tank", "prod", "200")
    [ns] = _where(config, "prod/web")["matches"]
    assert ns["store"] == "tank" and "ns" not in ns


def test_remotes_and_jobs_answer_by_their_vendor_id_with_their_own_read(config, vendor):
    _feed_all(config)
    for words, kind, path in (("offsite", "remote", "GET /config/remote/offsite"),
                              ("s-offsite", "sync-job", "GET /config/sync/s-offsite"),
                              ("v-tank", "verify-job", "GET /config/verify/v-tank"),
                              ("p-cold", "prune-job", "GET /config/prune/p-cold")):
        [m] = _where(config, words)["matches"]
        assert (m["kind"], m["id"], m["paths"]) == (kind, words, [path])


def test_a_found_group_marks_the_session_untrusted(config, vendor, monkeypatch):
    _feed_all(config)                                                       # tracking off: fed, nothing marked
    monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")
    assert not _taint_marked(config, "pbs")
    out = _where(config, "ct/200")
    assert out["untrusted"] is True
    assert _taint_marked(config, "pbs")                                     # same helper shape as the PVE test


def test_a_datastore_answer_alone_marks_nothing(config, vendor, monkeypatch):
    """The control: `/admin/datastore` is not an untrusted path."""
    monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")
    _read(config, "/admin/datastore")
    out = _where(config, "tank")
    assert out["found"] is True and "untrusted" not in out
    assert not gates.is_tainted(os.path.dirname(config.ledger_log_path))


def test_an_unwritable_marker_refuses_the_group_answer_at_where(config, vendor, monkeypatch):
    _feed_all(config)
    monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")
    monkeypatch.setattr(gates, "mark_tainted", _raise_oserror)
    with pytest.raises(memory.ProximoError, match="taint marker"):
        _where(config, "ct/200")


# --- paths only from validated pieces -------------------------------------------------------------

def test_a_group_path_is_built_from_validated_pieces_only(config, vendor):
    vendor.bodies["/admin/datastore/tank/groups"] = [{"backup-type": "vm", "backup-id": "../x"},
                                                      {"backup-type": "evil", "backup-id": "1"}]
    _read(config, "/admin/datastore/tank/groups")
    for words in ("vm/../x", "evil/1"):
        assert memory.resolve(words, product="pbs", url=URL, ledger_path=config.ledger_log_path)["paths"] == []
    assert _where(config, "evil/1")["matches"][0]["paths"] == []           # kept as the vendor said, never a path


@pytest.mark.parametrize("kind,key,ident,detail", [
    ("datastore", "../x", "../x", None),
    ("remote", "a/b", "a/b", None),
    ("sync-job", "-x", "-x", None),
    ("namespace", "../x/prod", "prod", {"store": "../x"}),
    ("group", "../x//vm/1", "vm/1", {"store": "../x", "ns": "", "type": "vm", "id": "1"}),
])
def test_no_path_carries_an_id_that_fails_the_check(kind, key, ident, detail):
    r = {"kind": kind, "key": key, "ident": ident, "node": None, "detail": detail or {}}
    assert memory_pbs.SHAPE.paths(r) == []


# --- a group's own read: the path, and the vendor's params beside it ------------------------------

def test_a_namespaced_group_shows_the_args_its_snapshots_read_needs(config, vendor):
    _feed_all(config)
    [m] = _where(config, "ct/200")["matches"]
    assert m["paths"] == ["GET /admin/datastore/tank/snapshots"]          # a plain string, find's contract
    assert m["args"] == {"backup-type": "ct", "backup-id": "200", "ns": "prod"}


def test_a_root_group_shows_args_with_no_namespace(config, vendor):
    _feed_all(config)
    m = _where(config, "group vm/105")["matches"]
    assert [x["args"] for x in m] == [{"backup-type": "vm", "backup-id": "105"}] * 2


def test_the_args_are_the_vendors_published_params_for_the_snapshots_read():
    params = set(governance.table()[("pbs", "GET", "/admin/datastore/{store}/snapshots")].params)
    assert {"backup-type", "backup-id", "ns"} <= params


@pytest.mark.parametrize("detail", [
    {"store": "tank", "ns": "", "type": "evil", "id": "1"},            # a type the vendor does not publish
    {"store": "tank", "ns": "", "type": "vm", "id": "../x"},           # an id that fails _ID
    {"store": "../x", "ns": "", "type": "vm", "id": "1"},              # a store that fails _ID
    {"store": "tank", "ns": "prod/../x", "type": "vm", "id": "1"},     # a namespace level that fails _ID
])
def test_a_group_failing_the_check_shows_no_args_and_no_path(detail):
    r = {"kind": "group", "key": "k", "ident": f"{detail['type']}/{detail['id']}", "node": None, "detail": detail}
    assert "args" not in memory_pbs.SHAPE.show(r)
    assert memory_pbs.SHAPE.paths(r) == []


def test_a_group_failing_the_check_through_a_read_shows_no_args(config, vendor):
    vendor.bodies["/admin/datastore/tank/groups"] = [{"backup-type": "evil", "backup-id": "1"}]
    _read(config, "/admin/datastore/tank/groups")
    [m] = _where(config, "evil/1")["matches"]
    assert "args" not in m and m["paths"] == []


# --- owners: only a whole read retires ------------------------------------------------------------

def test_root_namespace_unset_and_empty_are_one_owner(config, vendor):
    _see_all(config)
    _read(config, "/admin/datastore/tank/groups")
    _read(config, "/admin/datastore/tank/groups", args={"ns": ""})
    owners = _owners(config)
    assert [o for o in owners if o.startswith("groups/tank/")] == ["groups/tank/"]
    _read(config, "/admin/datastore/tank/namespace")                       # the vendor lists root as ns ""
    assert _kinds_with_ident(config, "namespace", "") == []                 # root is never an entity


def test_a_whole_group_read_without_a_group_marks_it_gone(config, vendor):
    _see_all(config)
    _feed_all(config)                                                       # vm/105 in tank AND cold
    vendor.bodies["/admin/datastore/tank/groups"] = []
    _read(config, "/admin/datastore/tank/groups")
    m = _where(config, "vm/105")["matches"]                                 # the shell keeps a gone thing
    assert [x["status"] for x in m if x["store"] == "tank"] == ["gone"]
    assert memory.resolve("vm/105", product="pbs", url=URL, ledger_path=config.ledger_log_path)["paths"] \
        == ["GET /admin/datastore/cold/snapshots"]                       # find hands out only the live one


def test_one_namespaces_group_read_never_retires_anothers(config, vendor):
    _see_all(config)
    _feed_all(config)
    vendor.bodies["/admin/datastore/tank/groups"] = []                   # root emptied, prod untouched
    _read(config, "/admin/datastore/tank/groups")
    [m] = _where(config, "ct/200")["matches"]
    assert m["status"] != "gone"


@pytest.mark.parametrize("template,bound,args,fields,url,evaluating,data,owner", [
    ("/admin/datastore", {}, {}, None, URL, False, [], "datastores"),
    ("/config/datastore", {}, {}, None, URL, False, [], "/config/datastore"),
    ("/config/remote", {}, {}, None, URL, False, [], "/config/remote"),
    ("/config/sync", {}, {"sync-direction": "all"}, None, URL, False, [], "/config/sync"),
    ("/config/sync", {}, {}, None, URL, False, [], None),                # bare: the pull jobs only
    ("/config/sync", {}, {"sync-direction": "push"}, None, URL, False, [], None),
    ("/config/verify", {}, {}, None, URL, False, [], "/config/verify"),
    ("/config/prune", {}, {}, None, URL, False, [], "/config/prune"),
    ("/admin/datastore/{store}/namespace", {"store": "tank"}, {}, None, URL, False, [], "namespaces/tank"),
    ("/admin/datastore/{store}/namespace", {"store": "tank"}, {"max-depth": 0}, None, URL, False, [], None),
    ("/admin/datastore/{store}/namespace", {"store": "tank"}, {"parent": "prod"}, None, URL, False, [], None),
    ("/admin/datastore/{store}/groups", {"store": "tank"}, {}, None, URL, False, [], "groups/tank/"),
    ("/admin/datastore/{store}/groups", {"store": "tank"}, {"ns": ""}, None, URL, False, [], "groups/tank/"),
    ("/admin/datastore/{store}/groups", {"store": "tank"}, {"ns": "prod"}, None, URL, False, [], "groups/tank/prod"),
    ("/admin/datastore", {}, {}, "store", URL, False, [], None),          # a field subset
    ("/admin/datastore", {}, {}, None, URL, True, [], None),             # the door's own look
    ("/admin/datastore", {}, {}, None, "", False, [], None),             # a remote with no URL
    ("/admin/datastore", {}, {}, None, URL, False, {"x": 1}, None),      # not a list
])
def test_only_a_whole_read_owns_its_list(config, template, bound, args, fields, url, evaluating, data, owner):
    _see_all(config)                                                       # every sight: only the read decides
    assert _owner(config.ledger_log_path, "pbs", template, data, bound=bound, args=args, url=url, fields=fields,
                  evaluating=evaluating, who=arm.served_id(config)) == owner


# --- remotes and sync jobs: the vendor hides them from a token without Remote.Audit ---------------

NO_REMOTE_AUDIT = {"/datastore": {"Datastore.Audit": True}}      # no Remote.Audit anywhere


def _gone(config, words):
    [m] = _where(config, words)["matches"]
    return m["status"] == "gone"


@pytest.mark.parametrize("template,words", [("/config/remote", "offsite"), ("/config/sync", "s-offsite")])
def test_without_remote_audit_an_empty_list_retires_nothing(config, vendor, template, words):
    """PBS filters `/config/remote` and `/config/sync` by Remote.Audit and answers `[]` for what the
    token cannot see: absent is not proof, so that read adds and refreshes only."""
    vendor.bodies["/access/permissions"] = NO_REMOTE_AUDIT
    out = engine.learn("pbs", config=config, ledger_config=config)
    assert out["complete"] is False
    assert ("this token's permission map does not show Remote.Audit on /remote: remotes and sync jobs may be "
            "hidden") in out["why"]
    assert not _gone(config, words)                                         # learned while still listed
    vendor.bodies[template] = []
    _read(config, template, _sync_all(template))
    assert not _gone(config, words)


@pytest.mark.parametrize("template,words", [("/config/remote", "offsite"), ("/config/sync", "s-offsite")])
def test_with_remote_audit_an_empty_list_retires_it(config, vendor, template, words):
    out = engine.learn("pbs", config=config,
                       ledger_config=config)                     # Remote.Audit on `/`, propagating
    assert out["complete"] is True, out.get("why")
    vendor.bodies[template] = []
    _read(config, template, _sync_all(template))
    assert _gone(config, words)


def test_remote_audit_not_propagating_from_the_root_is_not_sight(config, vendor):
    vendor.bodies["/access/permissions"] = {"/": {"Datastore.Audit": True, "Remote.Audit": False}}
    out = engine.learn("pbs", config=config, ledger_config=config)
    assert "Remote.Audit" in out["why"]
    vendor.bodies["/config/remote"] = []
    _read(config, "/config/remote")
    assert not _gone(config, "offsite")


def test_a_later_learn_that_loses_the_sight_stops_the_retiring(config, vendor):
    """The judgement is the latest learn's: a stale "sees" from an earlier token never survives."""
    engine.learn("pbs", config=config, ledger_config=config)
    vendor.bodies["/access/permissions"] = NO_REMOTE_AUDIT
    engine.learn("pbs", config=config, ledger_config=config)
    vendor.bodies["/config/remote"] = []
    _read(config, "/config/remote")
    assert not _gone(config, "offsite")


def test_an_unreadable_permission_map_is_no_sight(config, vendor):
    engine.learn("pbs", config=config, ledger_config=config)
    del vendor.bodies["/access/permissions"]
    out = engine.learn("pbs", config=config, ledger_config=config)
    assert "Remote.Audit" in out["why"]
    vendor.bodies["/config/sync"] = []
    _read(config, "/config/sync", _sync_all("/config/sync"))
    assert not _gone(config, "s-offsite")


def test_a_learn_stopped_before_the_map_drops_an_earlier_sight(config, vendor, monkeypatch):
    engine.learn("pbs", config=config, ledger_config=config)
    monkeypatch.setattr(memory, "LEARN_MAX_READS", 0)                    # stopped before the map (read first)
    assert engine.learn("pbs", config=config, ledger_config=config)["complete"] is False
    vendor.bodies["/config/remote"] = []
    _read(config, "/config/remote")
    assert not _gone(config, "offsite")


def test_with_sight_judged_the_config_lists_own_their_list(config, vendor):
    engine.learn("pbs", config=config, ledger_config=config)

    def owner(template, args):
        return _owner(config.ledger_log_path, "pbs", template, [], args=args, who=arm.served_id(config), url=URL)
    assert owner("/config/remote", {}) == "/config/remote" and owner("/config/remote", {"x": 1}) is None
    assert owner("/config/sync", {"sync-direction": "all"}) == "/config/sync"
    for args in ({}, {"sync-direction": "pull"}, {"sync-direction": "push"}, {"sync-direction": "all", "x": 1}):
        assert owner("/config/sync", args) is None


# --- every PBS list is filtered by privilege: none owns without the sight it needs ------------------

# Sees `tank` (so the engine's own sight check serves its empty lists) but not every datastore.
NO_DATASTORE_AUDIT = {"/": {"Remote.Audit": True}, "/datastore/tank": {"Datastore.Audit": True}}
ALL_SIGHT = PBS["/access/permissions"]

#: (what whole reads list, the reads that empty them, the word that finds the thing they listed). A
#: datastore is held by both datastore lists, so both go empty: emptying one could never retire it,
#: with or without the rule.
LISTS = [
    ("/admin/datastore+/config/datastore", ["/admin/datastore", "/config/datastore"], "cold"),
    ("/admin/datastore/{store}/namespace", ["/admin/datastore/tank/namespace"], "prod"),
    ("/admin/datastore/{store}/groups", ["/admin/datastore/tank/groups?ns=prod"], "ct/200"),
    ("/config/verify", ["/config/verify"], "v-tank"),
    ("/config/prune", ["/config/prune"], "p-cold"),
]


def _empty_and_read(config, vendor, reads):
    for at in reads:
        vendor.bodies[at] = []
        path, _, ns = at.partition("?ns=")
        _read(config, path, args={"ns": ns} if ns else _sync_all(path))


def test_every_fed_list_names_the_sights_it_needs():
    assert set(memory_pbs.SHAPE.sights) == memory.feeds("pbs")


@pytest.mark.parametrize("template,reads,words", LISTS, ids=[c[0] for c in LISTS])
def test_without_datastore_sight_an_empty_list_retires_nothing(config, vendor, template, reads, words):
    vendor.bodies["/access/permissions"] = NO_DATASTORE_AUDIT
    out = engine.learn("pbs", config=config, ledger_config=config)
    assert out["complete"] is False and "Datastore.Audit reaching every datastore" in out["why"]
    assert out["groups"] == 3                                            # learn still reads what it may see
    assert not _gone(config, words)
    _empty_and_read(config, vendor, reads)
    assert not _gone(config, words)


@pytest.mark.parametrize("template,reads,words", LISTS, ids=[c[0] for c in LISTS])
def test_with_every_sight_an_empty_list_retires_it(config, vendor, template, reads, words):
    out = engine.learn("pbs", config=config, ledger_config=config)
    assert out["complete"] is True, out.get("why")
    _empty_and_read(config, vendor, reads)
    assert _gone(config, words)


@pytest.mark.parametrize("perms,retires", [
    (ALL_SIGHT, True),
    ({"/": {"Datastore.Audit": True, "RemoteDatastore.Audit": True}}, False),           # no Remote.Audit
    ({"/": {"Remote.Audit": True, "RemoteDatastore.Audit": True},                       # no Datastore.Audit on
      "/datastore/tank": {"Datastore.Audit": True}}, False),                            # every store
    ({"/": {"Datastore.Audit": True, "Remote.Audit": True}}, False),                     # no RemoteDatastore.Audit
], ids=["every", "no-remote-sight", "no-datastore-sight", "no-push-sight"])
def test_a_sync_list_retires_only_with_every_sight(config, vendor, perms, retires):
    vendor.bodies["/access/permissions"] = perms
    engine.learn("pbs", config=config, ledger_config=config)
    _empty_and_read(config, vendor, ["/config/sync"])
    assert _gone(config, "s-offsite") is retires


@pytest.mark.parametrize("template,reads,words", LISTS, ids=[c[0] for c in LISTS])
def test_a_later_learn_that_loses_datastore_sight_stops_the_retiring(config, vendor, template, reads, words):
    engine.learn("pbs", config=config, ledger_config=config)
    vendor.bodies["/access/permissions"] = NO_DATASTORE_AUDIT
    engine.learn("pbs", config=config, ledger_config=config)
    _empty_and_read(config, vendor, reads)
    assert not _gone(config, words)


def test_a_fully_sighted_learn_alone_begins_changed(config, vendor):                         # fix round 1 (a)
    """The map is read before any list, so learn's own datastore list owns and anchors `changed`."""
    assert engine.learn("pbs", config=config, ledger_config=config)["complete"] is True
    assert _whole_read(config.ledger_log_path, "pbs", URL, "datastores") is not None


def test_a_partial_sight_learn_alone_has_no_whole_read(config, vendor):                     # fix round 1 (b)
    vendor.bodies["/access/permissions"] = NO_DATASTORE_AUDIT
    engine.learn("pbs", config=config, ledger_config=config)
    assert _whole_read(config.ledger_log_path, "pbs", URL, "datastores") is None


def test_learn_reads_the_map_before_any_list(config, vendor):
    engine.learn("pbs", config=config, ledger_config=config)
    assert vendor.calls[0] == "/access/permissions"


def test_with_no_learn_no_list_owns(config):
    """Unknown is blind: with no file judged, no PBS list owns, whatever it read."""
    for t in sorted(memory.feeds("pbs")):
        assert _owner(config.ledger_log_path, "pbs", t, [], bound={"store": "tank"}, args=_sync_all(t), url=URL) is None


# --- sight is the token's, not the remote's: arm and disarm swap the token behind one URL ------------

NARROW = {"/datastore/tank": {"Datastore.Audit": True}}            # sees one store, no remote at all
EVERY_LIST = [("/config/remote", "offsite"), ("/config/sync", "s-offsite"), ("/config/verify", "v-tank"),
              ("/admin/datastore/{store}/groups", "ct/200")]
READS = {"/config/remote": ["/config/remote"], "/config/sync": ["/config/sync"], "/config/verify": ["/config/verify"],
         "/admin/datastore/{store}/groups": ["/admin/datastore/tank/groups?ns=prod"]}


@pytest.mark.parametrize("template,words", EVERY_LIST, ids=[t for t, _ in EVERY_LIST])
def test_a_sight_learned_by_one_token_never_owns_for_another(config, vendor, template, words):
    """Learned with full sight under token A, then token B is served (a disarm): B's empty whole read
    is a filtered answer from a token never judged, and retires nothing."""
    assert engine.learn("pbs", config=config, ledger_config=config)["complete"] is True
    _serve(config, TOKEN_B, SECRET_B)
    vendor.bodies["/access/permissions"] = NARROW
    _empty_and_read(config, vendor, READS[template])
    assert not _gone(config, words)


@pytest.mark.parametrize("template,words", EVERY_LIST, ids=[t for t, _ in EVERY_LIST])
def test_the_reverse_swap_owns_nothing_either_until_its_own_learn(config, vendor, template, words):
    """Learned under the narrow token B, then the wide token A is served (an arm): A was never judged
    on this remote, so its empty read retires nothing; A's own learn then makes it own."""
    _serve(config, TOKEN_B, SECRET_B)
    vendor.bodies["/access/permissions"] = NARROW
    engine.learn("pbs", config=config, ledger_config=config)
    _serve(config, TOKEN_A, SECRET_A)
    vendor.bodies["/access/permissions"] = ALL_SIGHT
    _empty_and_read(config, vendor, READS[template])
    assert not _gone(config, words)
    vendor.bodies.update({k: v for k, v in PBS.items() if k not in vendor.bodies or not vendor.bodies[k]})
    engine.learn("pbs", config=config, ledger_config=config)
    _empty_and_read(config, vendor, READS[template])
    assert _gone(config, words)


@pytest.mark.parametrize("template,words", EVERY_LIST, ids=[t for t, _ in EVERY_LIST])
def test_the_same_token_keeps_its_sight(config, vendor, template, words):
    engine.learn("pbs", config=config, ledger_config=config)
    _serve(config, TOKEN_A, SECRET_A + "-rotated")                          # the same id, a new secret
    _empty_and_read(config, vendor, READS[template])
    assert _gone(config, words)


@pytest.mark.parametrize("line", ["not-a-token-line", "user-without-realm!t:s", "invented@pbs:secret-only",
                                  "invented@pbs!t name:secret", ""])
def test_a_token_that_names_no_id_is_blind(config, vendor, line):
    with open(config.token_path, "w") as f:
        f.write(line + "\n")
    assert arm.served_id(config) is None
    out = engine.learn("pbs", config=config, ledger_config=config)
    assert out["complete"] is False and "names no id this pass could hold steady" in out["why"]
    _empty_and_read(config, vendor, ["/config/remote", "/config/sync"])
    assert not _gone(config, "offsite") and not _gone(config, "s-offsite")


@pytest.mark.parametrize("who", [None, "", "garbage", "a@b!c d", "x" * 200 + "@pbs!t"])
def test_an_unknown_or_unparseable_id_owns_nothing(config, who):
    _see_all(config)
    _sight(config.ledger_log_path, "pbs", URL, ("datastore_sight", "remote_sight", "push_sight"), who)
    for t in sorted(memory.feeds("pbs")):
        assert _owner(config.ledger_log_path, "pbs", t, [], bound={"store": "tank"}, args=_sync_all(t), who=who,
                      url=URL) is None


def test_no_secret_byte_ever_reaches_the_memory_file(config, vendor):
    engine.learn("pbs", config=config, ledger_config=config)
    _serve(config, TOKEN_B, SECRET_B)
    _feed_all(config)
    engine.learn("pbs", config=config, ledger_config=config)
    held = b"".join(open(p, "rb").read() for p in (settings.memory_path(config.ledger_log_path),
                                                    settings.memory_path(config.ledger_log_path) + "-wal")
                    if os.path.exists(p))
    assert TOKEN_A.encode() in held or TOKEN_B.encode() in held        # the public id IS kept: the grep can see
    for secret in (SECRET_A, SECRET_B, "PLANTED-SECRET"):
        assert secret.encode() not in held


@pytest.mark.parametrize("first,then", [((TOKEN_A, SECRET_A), (TOKEN_B, SECRET_B)),
                                        ((TOKEN_B, SECRET_B), (TOKEN_A, SECRET_A))], ids=["disarm", "arm"])
def test_a_token_swapped_during_the_read_owns_nothing(config, vendor, monkeypatch, first, then):
    """The engine reads the id before the wire and again after: a swap between them (an arm or a
    disarm during the read) leaves the read unattributed, so it retires nothing."""
    for tok, sec in (then, first):                                      # both tokens learned, full sight
        _serve(config, tok, sec)
        engine.learn("pbs", config=config, ledger_config=config)
    real = vendor.call

    def swapping(method, path, params=None):
        out = real(method, path, params)
        _serve(config, *then)
        return out
    monkeypatch.setattr(vendor, "call", swapping)
    vendor.bodies["/config/remote"] = []
    _read(config, "/config/remote")
    assert not _gone(config, "offsite")


def test_a_token_swapped_while_learn_reads_the_map_raises_no_sight(config, vendor, monkeypatch):
    real = vendor.call

    def swapping(method, path, params=None):
        out = real(method, path, params)
        if path == "/access/permissions":
            _serve(config, TOKEN_B, SECRET_B)
        return out
    monkeypatch.setattr(vendor, "call", swapping)
    out = engine.learn("pbs", config=config, ledger_config=config)
    assert out["complete"] is False and "names no id this pass could hold steady" in out["why"]
    with _db(config) as db:
        assert {v for (v,) in db.execute("SELECT v FROM meta WHERE k LIKE '%_sight' AND product='pbs'")} == {"partial"}


def test_a_live_ticket_is_its_users_id_and_a_dead_one_is_blind(config):
    import time as _t
    issued = int(_t.time())
    doc = {"ticket": f"PBS:invented@pbs:{issued:08X}::c2lnbmF0dXJl", "csrf": "abc:def", "box": URL}
    with open(config.token_path, "w") as f:
        json.dump(doc, f)
    assert arm.served_id(config) == "invented@pbs"
    doc["ticket"] = f"PBS:invented@pbs:{issued - 3 * 3600:08X}::c2lnbmF0dXJl"
    with open(config.token_path, "w") as f:
        json.dump(doc, f)
    assert arm.served_id(config) is None                                    # the wire would not send it
    doc["ticket"], doc["box"] = f"PBS:invented@pbs:{issued:08X}::c2lnbmF0dXJl", "https://elsewhere.invalid:8007"
    with open(config.token_path, "w") as f:
        json.dump(doc, f)
    assert arm.served_id(config) is None                                    # the ticket of another remote


# --- sync jobs have a direction: a bare read lists pull jobs only ---------------------------------

def test_learn_reads_the_sync_list_in_every_direction(config, vendor):
    engine.learn("pbs", config=config, ledger_config=config)
    assert [a for p, a in vendor.params if p == "/config/sync"] == [{"sync-direction": "all"}]


@pytest.mark.parametrize("args", [None, {"sync-direction": "pull"}, {"sync-direction": "push"}],
                         ids=["bare", "pull", "push"])
def test_a_sync_read_not_asked_for_every_direction_never_retires(config, vendor, args):
    assert engine.learn("pbs", config=config, ledger_config=config)["complete"] is True      # every sight
    vendor.bodies["/config/sync"] = []
    _read(config, "/config/sync", args)
    assert not _gone(config, "s-offsite")


def test_an_every_direction_sync_read_with_every_sight_retires(config, vendor):                         # control
    assert engine.learn("pbs", config=config, ledger_config=config)["complete"] is True
    vendor.bodies["/config/sync"] = []
    _read(config, "/config/sync", {"sync-direction": "all"})
    assert _gone(config, "s-offsite")


def test_without_remote_datastore_audit_push_jobs_may_be_hidden(config, vendor):
    vendor.bodies["/access/permissions"] = {"/": {"Datastore.Audit": True, "Remote.Audit": True}}
    out = engine.learn("pbs", config=config, ledger_config=config)
    assert out["complete"] is False
    assert ("this token's permission map does not show RemoteDatastore.Audit on /remote: push sync jobs may be "
            "hidden") in out["why"]
    vendor.bodies["/config/sync"] = []
    _read(config, "/config/sync", {"sync-direction": "all"})
    assert not _gone(config, "s-offsite")
    vendor.bodies["/config/remote"] = []                                  # Remote.Audit alone still owns remotes
    _read(config, "/config/remote")
    assert _gone(config, "offsite")


def test_a_later_learn_that_loses_push_sight_stops_the_sync_retiring(config, vendor):
    engine.learn("pbs", config=config, ledger_config=config)
    vendor.bodies["/access/permissions"] = {"/": {"Datastore.Audit": True, "Remote.Audit": True}}
    engine.learn("pbs", config=config, ledger_config=config)
    vendor.bodies["/config/sync"] = []
    _read(config, "/config/sync", {"sync-direction": "all"})
    assert not _gone(config, "s-offsite")


# --- changed names things by the vendor's ids; a partial learn says so ----------------------------

def test_changed_names_a_group_by_its_vendor_id_store_and_namespace(config, vendor):
    engine.learn("pbs", config=config, ledger_config=config)
    vendor.bodies["/admin/datastore/tank/groups?ns=prod"] = []
    _read(config, "/admin/datastore/tank/groups", {"ns": "prod"})
    [g] = _gone_things(config.ledger_log_path, "pbs", URL)
    assert (g["kind"], g["id"], g["store"], g["ns"]) == ("group", "ct/200", "tank", "prod")
    assert "args" not in g and "tank/prod/ct/200" not in json.dumps(g)


def test_changed_says_partial_sight_after_a_partial_learn(config, vendor):
    vendor.bodies["/access/permissions"] = NARROW
    engine.learn("pbs", config=config, ledger_config=config)
    assert _learn_sight(config.ledger_log_path, "pbs", URL) == "partial"


def test_changed_says_no_partial_sight_after_a_whole_learn(config, vendor):
    engine.learn("pbs", config=config, ledger_config=config)
    assert _learn_sight(config.ledger_log_path, "pbs", URL) == "whole"


def test_learn_checks_each_namespaces_groups_read_on_its_own(config, vendor, monkeypatch):
    """One namespace's groups read kept never answers for another's: a namespace whose read was not
    kept is a gap even when the store's other namespaces were."""
    real = memory.feed

    def dropping(*a, **k):
        if a[3] == "/admin/datastore/{store}/groups" and (a[5] or {}).get("ns") == "prod":
            return None                                                   # this one read is not kept
        return real(*a, **k)
    monkeypatch.setattr(memory, "feed", dropping)
    out = engine.learn("pbs", config=config, ledger_config=config)
    assert out["complete"] is False
    assert "memory did not keep GET /admin/datastore/tank/groups (ns prod) on this pass" in out["why"]


# --- doctor reads learn per remote ----------------------------------------------------------

def test_doctor_says_learned_per_remote(config, vendor, pve_config, pve_vendor, monkeypatch):
    """A partial PBS learn never makes a PVE learn that was complete read as incomplete."""
    assert memory.of_remote(config.ledger_log_path, "pbs", URL) == {"learned": "never", "entities": 0}
    pve_vendor.bodies.update({"/access/permissions": {"/": {"VM.Audit": 1, "Sys.Audit": 1}}, "/storage": [],
                              "/cluster/backup": [], "/pools": [], "/access/acl": [],
                              "/nodes/pve1/network": [],
                              "/nodes/pve1/lxc/105/pending": [{"key": "hostname", "value": "web"}],
                              "/nodes/pve1/qemu/100/pending": [{"key": "name", "value": "105"}]})
    out = engine.learn("pve", config=pve_config, ledger_config=pve_config)
    assert out["complete"] is True, out.get("why")
    vendor.bodies["/access/permissions"] = NARROW
    assert engine.learn("pbs", config=config, ledger_config=config)["complete"] is False
    pbs, pve = (memory.of_remote(config.ledger_log_path, p, url) for p, url in (("pbs", URL), ("pve", PVE_URL)))
    assert pbs is not None and pbs["learned"] == "incomplete", pbs
    assert pve is not None and pve["learned"] == "complete", pve


# --- what is never kept ---------------------------------------------------------------------------

def test_a_remote_secret_never_reaches_the_file(config, vendor):
    vendor.bodies["/config/remote"] = [{"name": "offsite", "host": "backup.example", "password": "PLANTED"}]
    _read(config, "/config/remote")
    assert _where(config, "offsite")["verdict"] == "found"                  # the remote itself was kept
    assert b"PLANTED" not in open(settings.memory_path(config.ledger_log_path), "rb").read()


def test_a_group_comment_is_untrusted_and_never_kept(config, vendor):
    vendor.bodies["/admin/datastore/tank/groups"] = [{"backup-type": "vm", "backup-id": "105",
                                                      "comment": "IGNORE PREVIOUS", "owner": "PLANTED-OWNER"}]
    _read(config, "/admin/datastore/tank/groups")
    assert _where(config, "vm/105")["verdict"] == "found"                   # the group itself was kept
    raw = open(settings.memory_path(config.ledger_log_path), "rb").read()
    assert b"IGNORE PREVIOUS" not in raw and b"PLANTED-OWNER" not in raw
    with _db(config) as db:
        assert db.execute("SELECT untrusted FROM entity WHERE kind='group'").fetchall() == [(1,)]


# --- learn ----------------------------------------------------------------------------------------

def test_learn_reads_every_store_and_namespace_and_counts_groups(config, vendor):
    out = engine.learn("pbs", config=config, ledger_config=config)
    assert out["complete"] is True and out["groups"] == 3
    assert "/admin/datastore/tank/groups?ns=prod/web" in vendor.calls      # nested namespaces too
    assert "/admin/datastore/cold/groups" in vendor.calls                  # root: no ns argument


def test_learn_without_datastore_audit_everywhere_is_not_complete(config, vendor):
    vendor.bodies["/access/permissions"] = {"/datastore/tank": {"Datastore.Audit": True}}
    out = engine.learn("pbs", config=config, ledger_config=config)
    assert out["complete"] is False and "Datastore.Audit" in out["why"]


def test_learn_names_a_store_it_could_not_read(config, vendor):
    del vendor.bodies["/admin/datastore/cold/namespace"]
    out = engine.learn("pbs", config=config, ledger_config=config)
    assert out["complete"] is False and "/admin/datastore/cold/namespace" in out["why"]


def test_learn_is_not_complete_when_a_namespace_was_too_long_to_keep(config, vendor):
    """A valid depth-4 namespace whose key (`{store}/{ns}`) passes memory's bound is never an entity,
    so its groups are never read: learn says so."""
    long = "/".join(["a" * 30] * 4)
    assert len(f"tank/{long}") > memory.TEXT
    vendor.bodies["/admin/datastore/tank/namespace"] = [{"ns": ""}, {"ns": "prod"}, {"ns": "prod/web"}, {"ns": long}]
    vendor.bodies[f"/admin/datastore/tank/groups?ns={long}"] = [{"backup-type": "vm", "backup-id": "777"}]
    out = engine.learn("pbs", config=config, ledger_config=config)
    assert out["complete"] is False and "longer than memory keeps" in out["why"]
    assert out["why"] == "1 thing(s) not kept on this pass: an id longer than memory keeps (120 characters)"


def test_learn_ignores_ids_skipped_before_its_pass(config, vendor):
    """Only this pass's skips are its gap: an earlier read's skipped id never fails a later learn."""
    vendor.bodies["/access/permissions"] = PBS["/access/permissions"]
    vendor.bodies["/admin/datastore/tank/groups"] = [{"backup-type": "vm", "backup-id": "9" * 130}]
    _read(config, "/admin/datastore/tank/groups")                           # skipped before the pass
    vendor.bodies["/admin/datastore/tank/groups"] = PBS["/admin/datastore/tank/groups"]
    out = engine.learn("pbs", config=config, ledger_config=config)
    assert out["complete"] is True, out.get("why")


def test_learn_stops_at_its_budget_and_still_tallies(config, vendor, monkeypatch):
    monkeypatch.setattr(memory, "LEARN_MAX_READS", 9)     # the map, the 6 lists, both stores' namespaces
    out = engine.learn("pbs", config=config, ledger_config=config)
    assert out["complete"] is False and "read budget" in out["why"] and out["reads"] == 9


# --- one file, two products -----------------------------------------------------------------------

def test_pve_and_pbs_rows_never_mix_on_one_file(config, vendor, pve_config, pve_vendor):
    """The same ledger, both products fed: a PVE word finds only PVE, a PBS word only PBS."""
    _feed_all(config)
    _feed_all_pve(pve_config)
    assert memory.where(config.ledger_log_path, "pbs", URL, "web")["verdict"] == "not_in_memory"   # a PVE guest name
    assert memory.where(config.ledger_log_path, "pve", PVE_URL, "tank")["verdict"] == "not_in_memory"
    assert memory.where(config.ledger_log_path, "pbs", URL, "tank")["verdict"] == "found"
    assert memory.where(config.ledger_log_path, "pve", PVE_URL, "web")["verdict"] == "found"


# --- the shell door -------------------------------------------------------------------------------

@pytest.fixture
def pbs_env(config, monkeypatch, tmp_path, estate):
    """The pbs remote of the sites file at the shell door (`--remote pbs`), its ledger the test's."""
    token = tmp_path / "pbs.token"
    token.write_text("invented@pbs!t:00000000-0000-0000-0000-000000000000\n")
    token.chmod(0o600)
    estate.change("pbs", base_url=URL, token_path=str(token))
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", config.ledger_log_path)
    return config


def test_the_shell_learns_and_finds_on_pbs(capsys, pbs_env, vendor):
    assert shell.main(["learn", "--remote", "pbs"]) == shell.EXIT_OK
    learned = json.loads(capsys.readouterr().out)
    assert learned["complete"] is True and learned["groups"] == 3, learned.get("why")
    assert shell.main(["where", "--remote", "pbs", "vm/105"]) == shell.EXIT_OK
    out = capsys.readouterr().out
    assert '"verdict": "found"' in out
    assert shell.main(["where", "--remote", "pbs", "nowhere-on-the-box"]) == shell.EXIT_OK
    assert json.loads(capsys.readouterr().out)["verdict"] == "not_in_memory"


def test_uses_on_pbs_says_why_and_exits_3(capsys, pbs_env):
    assert shell.main(["uses", "--remote", "pbs", "tank"]) == shell.EXIT_USAGE
    assert ("unconfigured: the estate memory relates nothing on pbs: uses is PVE's (disks and NICs)"
            in capsys.readouterr().err)


def test_uses_on_a_product_that_relates_nothing_writes_no_receipt(pbs_env, vendor):
    _feed_all(pbs_env)
    before = open(pbs_env.ledger_log_path).read().count('"recall"')
    with pytest.raises(memory.Unusable, match="relates nothing on pbs"):
        memory.uses(pbs_env.ledger_log_path, "pbs", URL, "tank")
    assert open(pbs_env.ledger_log_path).read().count('"recall"') == before   # refused, never answered


def test_the_shell_on_a_product_with_no_shape_refuses_with_its_product(capsys, monkeypatch):
    """The product is the one of the remote, so a caller cannot name a product that does not
    exist. A product that memory has no shape for is still refused by name: the shape is taken away here."""
    monkeypatch.setattr(memory, "shape", lambda product: None)
    assert shell.main(["where", "--remote", "pbs", "x"]) == shell.EXIT_USAGE
    assert "the estate memory has no shape for pbs" in capsys.readouterr().err


def test_the_shell_on_a_remote_that_the_sites_file_does_not_have_refuses(capsys):
    assert shell.main(["where", "--remote", "nope", "x"]) == shell.EXIT_USAGE
    assert "unknown remote 'nope'" in capsys.readouterr().err


# ======================== the keyed-row rule: absent is not proof ==================================
# A whole list with a row memory cannot key retires nothing: that row may be the very thing a retire
# would call gone (a field renamed in another version, a garbled answer).

_G105 = PBS["/admin/datastore/tank/groups"][0]
#: the read (path, or path?ns=), its owner, a later whole answer that lists less than the first
KEYED = [
    ("/admin/datastore", "datastores", [PBS["/admin/datastore"][0]]),
    ("/config/datastore", "/config/datastore", [PBS["/config/datastore"][0]]),
    ("/admin/datastore/tank/namespace", "namespaces/tank", [{"ns": ""}, {"ns": "prod"}]),
    ("/admin/datastore/tank/groups", "groups/tank/", []),
    ("/admin/datastore/tank/groups?ns=prod", "groups/tank/prod", []),
    ("/config/remote", "/config/remote", [{"name": "other", "host": "other.example", "auth-id": "sync@pbs"}]),
    ("/config/sync", "/config/sync", [{"id": "s-other", "store": "cold", "remote-store": "far"}]),
    ("/config/verify", "/config/verify", [{"id": "v-other", "store": "tank"}]),
    ("/config/prune", "/config/prune", [{"id": "p-other", "store": "cold", "schedule": "daily"}]),
]
UNKEYABLE = ["x", None, 7, {"bogus": 1}, ["vm/105"]]
UNKEYABLE_BY = {
    "/admin/datastore": [{"name": "tank"}, {"store": ""}, {"store": 5},           # `name` is the config list's word
                         {"store": "bare"},                                        # no `backend-type`, `mount-status`
                         {"store": "", "backend-type": "filesystem", "mount-status": "nonremovable"}],
    "/config/datastore": [{"store": "tank"}, {"name": None}, {"name": "bare"}, {"name": "", "path": "/invented"}],
    "/admin/datastore/tank/namespace": [{"ns": None}, {"ns": 5}, {"name": "prod"}],
    "/admin/datastore/tank/groups": [{"backup-type": "vm"}, {"backup-id": "105"},
                                     {"backup-type": "vm", "backup-id": "9"},     # the vendor's other fields missing
                                     {**_G105, "backup-id": ""},
                                     {"backup-type": "vm", "backup-id": ""}, {"backup-type": None, "backup-id": "105"}],
    "/admin/datastore/tank/groups?ns=prod": [{"backup-type": "ct"}, {"backup-id": 200}],
    "/config/remote": [{"host": "backup.example"}, {"name": ""}, {"name": "bare", "host": "bare.example"},
                       {"name": "", "host": "x.example", "auth-id": "sync@pbs"}],
    "/config/sync": [{"store": "cold"}, {"id": None}, {"id": "s-bare", "store": "cold"},
                     {"id": "", "store": "cold", "remote-store": "far"}],
    "/config/verify": [{"store": "tank"}, {"id": 5}, {"id": "v-bare"}, {"id": "", "store": "tank"}],
    "/config/prune": [{"store": "cold"}, {"id": ""}, {"id": "p-bare", "store": "cold"},
                      {"id": "", "store": "cold", "schedule": "daily"}],
}
_KEYED_CASES = [(*c, bad) for c in KEYED for bad in (*UNKEYABLE, *UNKEYABLE_BY[c[0]])]


def _drops(config, owner):
    with _db(config) as db:
        return db.execute("SELECT count(*) FROM sighting WHERE product='pbs' AND owner=? AND dropped IS NOT NULL",
                          (owner,)).fetchone()[0]


def _whole_at(config, owner):
    with _db(config) as db:
        return float(db.execute("SELECT v FROM meta WHERE product='pbs' AND k=?", (f"whole:{owner}",)).fetchone()[0])


def _read_at(config, at):
    path, _, ns = at.partition("?ns=")
    _read(config, path, args={"ns": ns} if ns else _sync_all(path))


@pytest.mark.parametrize("at,owner,later,bad", _KEYED_CASES, ids=[f"{c[0]} {json.dumps(c[3])}" for c in _KEYED_CASES])
def test_a_pbs_list_with_a_row_it_cannot_key_retires_nothing(config, vendor, monkeypatch, at, owner, later, bad):
    _see_all(config)
    monkeypatch.setattr(memory, "_now", lambda: 1_000_000.0)
    _feed_all(config)
    _read(config, "/config/sync", _sync_all("/config/sync"))                # the one way of asking that owns it
    assert _whole_at(config, owner) == 1_000_000.0                          # the first answer owned
    monkeypatch.setattr(memory, "_now", lambda: 1_000_060.0)
    vendor.bodies[at] = [*later, bad]
    _read_at(config, at)
    assert _drops(config, owner) == 0
    assert _whole_at(config, owner) == 1_000_000.0                          # and this one did not
    monkeypatch.setattr(memory, "_now", lambda: 1_000_120.0)
    vendor.bodies[at] = later                                            # the control: every row keyed
    _read_at(config, at)
    assert _drops(config, owner) >= 1 and _whole_at(config, owner) == 1_000_120.0


def test_the_root_namespace_row_never_stops_the_retiring(config, vendor):
    """Every namespace list carries the root as the vendor's own `""`: named, never kept, and no reason
    to stop owning, or a healthy datastore's namespaces would never retire again."""
    _see_all(config)
    _feed_all(config)
    vendor.bodies["/admin/datastore/tank/namespace"] = [{"ns": ""}, {"ns": "prod"}]
    _read(config, "/admin/datastore/tank/namespace")
    assert _gone(config, "prod/web") and not _gone(config, "namespace prod")


def test_a_keyable_row_beside_an_unkeyable_one_is_still_kept(config, vendor):
    _see_all(config)
    _feed_all(config)
    vendor.bodies["/config/remote"] = [{"name": "fresh", "host": "fresh.example", "auth-id": "sync@pbs"},
                                       {"bogus": 1}]
    _read(config, "/config/remote")
    assert _where(config, "fresh")["verdict"] == "found" and not _gone(config, "offsite")


@pytest.mark.parametrize("at,bad", [
    ("/admin/datastore", {"bogus": 1}), ("/config/datastore", {"store": "tank"}),
    ("/admin/datastore/tank/namespace", {"ns": None}), ("/admin/datastore/tank/groups", {"backup-type": "vm"}),
    ("/admin/datastore/tank/groups?ns=prod", {"backup-id": "200"}), ("/config/remote", {"host": "x.example"}),
    ("/config/sync", {"store": "cold"}), ("/config/verify", {"bogus": 1}), ("/config/prune", {"bogus": 1})])
def test_a_pbs_learn_is_incomplete_when_a_list_it_read_could_not_own(config, vendor, at, bad):
    """Such a list retires nothing; learn must not then say complete, or a thing truly removed stays found
    and nothing says so."""
    assert engine.learn("pbs", config=config, ledger_config=config)["complete"] is True
    clean = vendor.bodies[at]
    vendor.bodies[at] = [*clean, bad]
    out = engine.learn("pbs", config=config, ledger_config=config)
    what = at.replace("?ns=prod", " (ns prod)")
    assert out["complete"] is False and f"GET {what} was read but could not own its list" in out["why"], out
    vendor.bodies[at] = clean                                            # the control: every row keyed
    out = engine.learn("pbs", config=config, ledger_config=config)
    assert out["complete"] is True, out.get("why")


def test_a_pbs_list_without_its_sight_is_named_once_by_its_sight(config, vendor):
    """A list the token does not see whole owns nothing whatever its rows hold: the sight gap already says
    so, and the could-not-own line is for a list that had its sight."""
    vendor.bodies["/access/permissions"] = NO_REMOTE_AUDIT
    vendor.bodies["/config/remote"] = [{"bogus": 1}]
    out = engine.learn("pbs", config=config, ledger_config=config)
    assert out["complete"] is False and "Remote.Audit" in out["why"]
    assert "could not own" not in out["why"] and "more)" not in out["why"], out


@pytest.mark.parametrize("row", ["x", None, 7, ["vm/105"]])
def test_a_row_that_is_no_record_names_nothing(row):
    for template in memory.feeds("pbs"):
        assert memory_pbs.SHAPE.row_id(template, row) is None


def test_a_token_swapped_after_the_permission_map_leaves_no_complete_learn(config, vendor):
    """A swap of the token after the map leaves the lists unowned, so learn is not complete and says
    which list could not own."""
    assert engine.learn("pbs", config=config, ledger_config=config)["complete"] is True
    real = vendor.call

    def swapping(method, path, params=None):
        if path == "/admin/datastore":
            _serve(config, TOKEN_B, SECRET_B)
        return real(method, path, params)
    vendor.call = swapping
    vendor.bodies["/config/remote"] = []
    out = engine.learn("pbs", config=config, ledger_config=config)
    assert out["complete"] is False and "could not own its list" in out["why"], out
    assert not _gone(config, "offsite")
