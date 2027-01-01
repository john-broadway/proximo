"""PDM's shape for the estate memory (vendor/pdm/memory.py).

The memory keeps these in the vendor's own words and answers them by the vendor's own ids:
- the remotes;
- the guests (qemu, lxc), the nodes and the storages of each remote;
- the datastores and the nodes of a PBS remote;
- PDM's own views.

Field names are the ones that PDM 1.1 answers: `id`, `type`, `nodes`, `authid`, `remote`, `resources`, `error`,
`vmid`, `name`, `node`, `storage`, `status`, `include-all`. Every value here is invented and the remote is
unreachable by construction.

What PDM 1.1 answers, which these tests hold:
- A remote that does not answer is a 400 on its own lists, so there is nothing to feed. In the combined
  list it is an `error` group, never its rows.
- The remotes list, the combined list and the views list FILTER by the token's privileges. The
  per-remote lists are whole or refused, never filtered. They own only with whole sight anyway.
- The vendor spells a one-string id for a guest, node, storage and datastore (`remote/<r>/guest/<vmid>`).
  That exact string answers `where` beside the vmid and the name.
- `/access/permissions` writes the propagate bit as a bool, as PVE does.
"""
from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass

import pytest

from estate_memory_remote import _gone_things, _owner, _sight, _whole_read
from proximo.core import engine
from proximo.doors import shell as shell
from proximo.estate import memory
from proximo.operator import settings
from proximo.vendor import arm, wire
from proximo.vendor.pdm import memory as memory_pdm

URL = "https://unreachable.invalid:8443/api2/json"
TOKEN_A, TOKEN_B = "invented@pdm!wide", "invented@pdm!other"
SECRET_A, SECRET_B = "PLANTED-SECRET-AAAA-0000", "PLANTED-SECRET-BBBB-1111"
WHOLE = {"Access.Audit": True, "Resource.Audit": True, "System.Audit": True}


def _gid(remote: str, *rest: str) -> str:
    return "/".join(("remote", remote, *rest))


ALPHA = [
    {"id": _gid("alpha", "guest", "105"), "type": "qemu", "vmid": 105, "name": "web", "node": "n1",
     "status": "running", "pool": "", "template": False},
    {"id": _gid("alpha", "node", "n1"), "type": "node", "node": "n1", "status": "online", "level": ""},
    {"id": _gid("alpha", "storage", "n1", "local"), "type": "storage", "storage": "local", "node": "n1",
     "status": "available", "shared": False},
]
BETA = [
    {"id": _gid("beta", "guest", "105"), "type": "lxc", "vmid": 105, "name": "db", "node": "m1",
     "status": "stopped", "pool": "", "template": False},
    {"id": _gid("beta", "node", "m1"), "type": "node", "node": "m1", "status": "online", "level": ""},
]
GAMMA = [
    {"id": _gid("gamma", "node", "localhost"), "type": "pbs-node", "name": "localhost"},
    {"id": _gid("gamma", "datastore", "tank"), "type": "pbs-datastore", "name": "tank"},
]


#: A row that PDM's combined list can carry and this shape does not keep (an SDN zone, `pve-network`).
NETWORK = {"id": _gid("alpha", "network", "n1", "zone", "z1"), "type": "pve-network", "network": "z1",
           "network_type": "zone", "node": "n1", "status": "available"}


def _combined(rows):
    """A per-remote row as the combined list spells it: the type word carries the remote's product."""
    return [{**r, "type": r["type"] if r["type"].startswith("pbs-") else f"pve-{r['type']}"} for r in rows]


PDM = {
    "/remotes/remote": [
        {"authid": "invented@pam!pdm", "id": "alpha", "type": "pve",
         "nodes": ["alpha.example.invalid,fingerprint=AA:BB:CC"]},
        {"authid": "invented@pam!pdm", "id": "beta", "type": "pve", "nodes": ["beta.example.invalid"]},
        {"authid": "invented@pam!pdm", "id": "gamma", "type": "pbs",
         "nodes": ["gamma.example.invalid,fingerprint=DD:EE:FF"]},
    ],
    "/pve/remotes/alpha/resources": ALPHA,
    "/pve/remotes/beta/resources": BETA,
    "/pbs/remotes/gamma/datastore": [{"name": "tank", "path": "/datastore/tank"}],      # the shape of PDM's row
    "/resources/list": [{"remote": "alpha", "resources": [*_combined(ALPHA), NETWORK]},
                        {"remote": "beta", "resources": _combined(BETA)},
                        {"remote": "gamma", "resources": GAMMA}],
    "/config/views": [{"id": "ops", "include-all": True}],
    "/access/permissions": {"/": WHOLE, "/access": WHOLE, "/resource": WHOLE, "/system": WHOLE},
}


class _Wire:
    """The vendor, by path. A path it does not hold answers a failure, as a remote that does not answer
    does on its own lists (PDM: a 400)."""

    def __init__(self, bodies):
        self.bodies, self.calls = json.loads(json.dumps(bodies)), []

    def call(self, method, path, params=None):
        self.calls.append(path)
        if path not in self.bodies:
            raise RuntimeError(f"vendor down for {path}")
        return self.bodies[path]


@dataclass(frozen=True)
class _Config(wire.Remote):
    ledger_log_path: str = ""
    ledger_key_path: str | None = None


def _serve(config, token_id, secret):
    """Swap the served token behind the one URL, as arm and disarm do."""
    with open(config.token_path, "w") as f:
        f.write(f"{token_id}:{secret}\n")


@pytest.fixture
def config(tmp_path):
    token = tmp_path / "pdm.served"
    token.write_text(f"{TOKEN_A}:{SECRET_A}\n")
    token.chmod(0o600)
    return _Config("pdm", URL, str(token), ledger_log_path=str(tmp_path / "audit.log"))


@pytest.fixture(autouse=True)
def _closed():
    """No learn pass is open when a test starts, and none outlives it (`_see` opens one)."""
    var = getattr(memory_pdm, "_learning", None)
    tok = var.set(None) if var is not None else None
    yield
    if var is not None and tok is not None:
        var.reset(tok)


@pytest.fixture
def vendor(monkeypatch):
    w = _Wire(PDM)
    monkeypatch.setattr(engine, "_client", lambda product, c: w)
    return w


def _remote(vendor, remote, rows):
    """A PVE remote lists `rows` in its own resources read and in its group in the combined list."""
    vendor.bodies[f"/pve/remotes/{remote}/resources"] = rows
    vendor.bodies["/resources/list"] = [{"remote": remote, "resources": _combined(rows)} if g["remote"] == remote
                                        else g for g in vendor.bodies["/resources/list"]]


def _read(config, path, args=None, **kw):
    return engine.execute(engine.resolve("pdm", "GET", path), dict(args or {}), config=config, ledger_config=config,
                          path=path, **kw)


def _learn(config):
    return engine.learn("pdm", config=config, ledger_config=config)


def _where(config, words, **kw):
    return memory.where(config.ledger_log_path, "pdm", URL, words, **kw)


def _db(config):
    return sqlite3.connect(settings.memory_path(config.ledger_log_path))


def _held(config) -> bytes:
    """Every byte the memory file and its sidecars hold."""
    p = settings.memory_path(config.ledger_log_path)
    return b"".join(open(f, "rb").read() for f in (p, p + "-wal", p + "-shm", p + "-journal") if os.path.exists(f))


def _status(config, words, remote=None):
    [m] = [m for m in _where(config, words)["matches"] if remote is None or m.get("remote") == remote]
    return m["status"]


def _see(config, who=None):
    """The state INSIDE a learn by a token that sees every remote and view, after its permission map. Both
    sights are there for the served token and the learn's pass is open, so the reads that follow own. The
    remotes and views lists own only while a pass is open. `_closed` closes it after each test. The id is the
    production reader's, never spelled here. A between-learn test never calls this."""
    memory_pdm._learning.set(URL)                              # a learn pass is open (closed after each test)
    _sight(config.ledger_log_path, "pdm", URL, ("resource_sight", "view_sight"), who or arm.served_id(config))


def _learn_sight(config):
    with _db(config) as db:
        return db.execute("SELECT v FROM meta WHERE product='pdm' AND k='learn_sight'").fetchone()[0]


# --- the seam -------------------------------------------------------------------------------------

def test_uses_refuses_on_pdm(config, vendor):
    _learn(config)
    with pytest.raises(memory.Unusable, match="relates nothing on pdm"):
        memory.uses(config.ledger_log_path, "pdm", URL, "local")


def test_a_miss_points_at_the_remotes_list(config, vendor):
    _read(config, "/config/views")
    assert _where(config, "nothing-here")["next"] == ["GET /remotes/remote"]
    assert memory.where(config.ledger_log_path, "pdm", "https://never.invalid:8443/api2/json", "x")["next"] == \
        ["GET /remotes/remote"]                                   # an empty memory too


def test_changed_begins_at_the_remotes_list(config, vendor):
    _see(config)
    _read(config, "/config/views")                                   # fed and owned, but not the remotes list
    assert _whole_read(config.ledger_log_path, "pdm", URL, "remotes") is None
    _read(config, "/remotes/remote")
    assert _whole_read(config.ledger_log_path, "pdm", URL, "remotes") is not None


# --- each kind, fed and found by its vendor id, alone and after its type word ----------------------

KINDS = [
    # (words alone, kind, remote, id, its read)
    ("alpha", "remote", None, "alpha", ["GET /remotes/remote/alpha/config"]),
    ("n1", "node", "alpha", "n1", ["GET /pve/remotes/alpha/nodes/n1/status"]),
    ("localhost", "node", "gamma", "localhost", ["GET /pbs/remotes/gamma/status"]),
    ("web", "qemu", "alpha", "105", ["GET /pve/remotes/alpha/qemu/105/status"]),
    ("db", "lxc", "beta", "105", ["GET /pve/remotes/beta/lxc/105/status"]),
    ("local", "storage", "alpha", "local", ["GET /pve/remotes/alpha/nodes/n1/storage/local/status"]),
    ("tank", "datastore", "gamma", "tank", ["GET /pbs/remotes/gamma/datastore"]),
    ("ops", "view", None, "ops", ["GET /config/views/ops"]),
]


@pytest.mark.parametrize("words,kind,remote,vid,paths", KINDS, ids=[k for _, k, _, _, _ in KINDS])
def test_each_kind_is_fed_and_found_by_its_vendor_id(config, vendor, words, kind, remote, vid, paths):
    assert _learn(config)["complete"] is True
    for asked in (words, f"{kind} {words}", vid, f"{kind} {vid}"):
        out = _where(config, asked)
        assert out["verdict"] == "found", asked
        [m] = [m for m in out["matches"] if m["kind"] == kind and m.get("remote") == remote]
        assert (m["id"], m["paths"]) == (vid, paths), asked
        assert ("remote" in m) is (remote is not None)


def test_every_path_handed_out_is_published():
    for *_, paths in KINDS:
        for p in paths:
            assert memory._published("pdm", p.removeprefix("GET ")), p


def test_a_guest_hands_out_its_status_read_only(config, vendor):
    """The guest's config read needs the vendor's required `state` argument: a bare path would be
    refused, so it is never handed out."""
    _learn(config)
    [m] = _where(config, "qemu web")["matches"]
    assert m["paths"] == ["GET /pve/remotes/alpha/qemu/105/status"]
    assert all("/config" not in p for p in m["paths"])


def test_a_type_word_of_another_kind_finds_nothing(config, vendor):
    _learn(config)
    assert _where(config, "lxc web")["verdict"] == "not_in_memory"
    assert _where(config, "guest 105")["verdict"] == "not_in_memory"         # `guest` is no type word here
    assert _where(config, "Web")["verdict"] == "not_in_memory"               # case is the vendor's
    assert _where(config, "we")["verdict"] == "not_in_memory"                # no prefix


# --- the same id on two remotes and two kinds; the vendor's one-string id --------------------------

def test_a_guest_answers_to_its_vmid_its_name_and_its_global_id(config, vendor):
    _learn(config)
    for words in ("105", "web", _gid("alpha", "guest", "105"), f"qemu {_gid('alpha', 'guest', '105')}"):
        found = [(m["kind"], m["remote"]) for m in _where(config, words)["matches"] if m["kind"] == "qemu"]
        assert found == [("qemu", "alpha")], words
    [m] = _where(config, _gid("alpha", "guest", "105"))["matches"]           # exactly one, never twice
    assert (m["id"], m["name"]) == ("105", "web")
    assert _where(config, _gid("alpha", "guest", "10"))["verdict"] == "not_in_memory"      # never a prefix
    assert _where(config, f"lxc {_gid('alpha', 'guest', '105')}")["verdict"] == "not_in_memory"


def test_the_same_vmid_on_two_remotes_returns_both_by_vmid_and_one_by_global_id(config, vendor):
    _remote(vendor, "beta", [{**BETA[0], "type": "qemu", "name": "web"}, BETA[1]])
    _learn(config)
    out = _where(config, "qemu 105")
    assert [(m["remote"], m["paths"]) for m in out["matches"]] == [
        ("alpha", ["GET /pve/remotes/alpha/qemu/105/status"]),
        ("beta", ["GET /pve/remotes/beta/qemu/105/status"])]
    assert [m["remote"] for m in _where(config, "web")["matches"]] == ["alpha", "beta"]
    [m] = _where(config, _gid("beta", "guest", "105"))["matches"]
    assert (m["remote"], m["paths"]) == ("beta", ["GET /pve/remotes/beta/qemu/105/status"])


def test_the_same_id_as_a_qemu_and_an_lxc_comes_back_in_this_shapes_kind_order(config, vendor):
    _learn(config)
    out = _where(config, "105")
    assert [(m["kind"], m["remote"]) for m in out["matches"]] == [("qemu", "alpha"), ("lxc", "beta")]
    assert [m["kind"] for m in _where(config, "lxc 105")["matches"]] == ["lxc"]


def test_retiring_a_guest_on_one_remote_leaves_the_same_id_on_another(config, vendor):
    _remote(vendor, "beta", [{**BETA[0], "type": "qemu"}, BETA[1]])
    assert _learn(config)["complete"] is True
    _remote(vendor, "alpha", ALPHA[1:])                                 # alpha's 105 is gone
    assert _learn(config)["complete"] is True
    assert _status(config, "qemu 105", "alpha") == "gone"
    assert _status(config, "qemu 105", "beta") == "stopped"


def test_a_node_named_like_its_remote_is_both_remote_first(config, vendor):
    _remote(vendor, "alpha", [
        *ALPHA, {"id": _gid("alpha", "node", "alpha"), "type": "node", "node": "alpha", "status": "online"}])
    _learn(config)
    assert [(m["kind"], m.get("remote")) for m in _where(config, "alpha")["matches"]] == [
        ("remote", None), ("node", "alpha")]


# --- a remote that does not answer ----------------------------------------------------------------

def test_a_remote_that_does_not_answer_retires_nothing_of_it_and_learn_names_it(config, vendor):
    assert _learn(config)["complete"] is True
    del vendor.bodies["/pve/remotes/alpha/resources"]                 # PDM answers a 400
    vendor.bodies["/resources/list"] = [
        {"remote": "alpha", "error": "error connecting to https://192.0.2.1:8006/ - no route to host"},
        *PDM["/resources/list"][1:]]
    out = _learn(config)
    assert out["complete"] is False
    assert "GET /pve/remotes/alpha/resources failed" in out["why"]
    assert "192.0.2.1" not in out["why"]                              # the vendor's error text is never echoed
    for words in ("web", "n1", "local"):
        assert _status(config, words, "alpha") != "gone", words
    assert _status(config, "db", "beta") == "stopped"                    # the other remote still answered
    assert b"192.0.2.1" not in _held(config)


def test_a_remote_left_out_of_the_combined_list_is_named(config, vendor):
    vendor.bodies["/resources/list"] = PDM["/resources/list"][:2]     # gamma left out
    out = _learn(config)
    assert out["complete"] is False and "remote gamma did not answer" in out["why"]


def test_an_error_group_in_the_combined_list_feeds_nothing_of_that_remote(config, vendor):
    _read(config,
          "/remotes/remote")                                       # a combined group feeds a remote memory holds
    _read(config, "/resources/list")
    vendor.bodies["/resources/list"] = [{"remote": "gamma", "error": "down", "resources": GAMMA[:1]}]
    with _db(config) as db:
        before = db.execute("SELECT last_seen FROM entity WHERE product='pdm' AND kind='node' AND key=?",
                            (_gid("gamma", "node", "localhost"),)).fetchone()
    assert before is not None                                         # the control: the first read fed it
    _read(config, "/resources/list")
    with _db(config) as db:
        after = db.execute("SELECT last_seen FROM entity WHERE product='pdm' AND kind='node' AND key=?",
                           (_gid("gamma", "node", "localhost"),)).fetchone()
    assert before == after                                            # an error group refreshes nothing


def test_the_combined_list_never_retires_even_with_whole_sight(config, vendor):
    _see(config)
    _read(config,
          "/remotes/remote")                                       # a combined group feeds a remote memory holds
    _read(config, "/resources/list")
    vendor.bodies["/resources/list"] = [{"remote": "gamma", "resources": []}]
    _read(config, "/resources/list")
    assert _status(config, "localhost", "gamma") != "gone"


def test_a_pbs_remotes_datastores_are_owned_by_its_own_list(config, vendor):
    assert _learn(config)["complete"] is True
    vendor.bodies["/pbs/remotes/gamma/datastore"] = [{"name": "cold", "path": "/datastore/cold"}]
    assert _learn(config)["complete"] is True
    assert _status(config, "tank", "gamma") == "gone" and _status(config, "cold", "gamma") is None


def test_a_datastore_list_retires_only_its_own_remotes_datastores(config, vendor):
    """Two PBS remotes, each with a datastore named `tank`: one remote's list without its tank
    retires that tank only (the owner is per remote, `pbs-datastores/<remote>`)."""
    vendor.bodies["/pbs/remotes/delta/datastore"] = [{"name": "tank", "path": "/datastore/tank"}]
    _see(config)
    _read(config, "/pbs/remotes/gamma/datastore")
    _read(config, "/pbs/remotes/delta/datastore")
    assert _status(config, "tank", "gamma") is None and _status(config, "tank", "delta") is None   # both held
    vendor.bodies["/pbs/remotes/gamma/datastore"] = [{"name": "cold", "path": "/datastore/cold"}]
    _read(config, "/pbs/remotes/gamma/datastore")
    assert _status(config, "tank", "gamma") == "gone"
    assert _status(config, "tank", "delta") is None                        # another remote's tank stays


def test_a_datastore_is_keyed_exactly_as_the_combined_list_spells_its_id(config, vendor):
    """The key is composed from the per-remote list's `name`. It is the vendor's own id only because the
    combined list spells the same datastore so, byte for byte. Pinned on the shapes that PDM answers."""
    _learn(config)
    with _db(config) as db:
        keys = [k for (k,) in db.execute("SELECT key FROM entity WHERE product='pdm' AND kind='datastore'")]
    assert keys == [GAMMA[1]["id"]] 
    [m] = _where(config, GAMMA[1]["id"])["matches"]
    assert (m["kind"], m["id"], m["remote"], m["paths"]) == ("datastore", "tank", "gamma",
                                                             ["GET /pbs/remotes/gamma/datastore"])


def test_a_pbs_node_is_added_from_the_combined_list_and_retires_with_its_remote(config, vendor):
    """A PBS node that its group does not carry is not retired, because the combined list only adds. The
    memory still shows it. So learn says incomplete, and says how many it shows that it did not list."""
    assert _learn(config)["complete"] is True
    vendor.bodies["/resources/list"] = [g if g["remote"] != "gamma" else {"remote": "gamma", "resources": GAMMA[1:]}
                                        for g in PDM["/resources/list"]]
    out = _learn(config)
    assert out["complete"] is False
    assert "1 thing(s) memory shows present were not listed on this pass" in out["why"], out["why"]
    assert _status(config, "localhost", "gamma") != "gone"                 # the combined list only adds
    vendor.bodies["/remotes/remote"] = PDM["/remotes/remote"][:2]       # gamma removed from PDM
    vendor.bodies["/resources/list"] = PDM["/resources/list"][:2]       # and from the combined list
    assert _learn(config)["complete"] is True
    assert _status(config, "localhost", "gamma") == "gone" and _status(config, "tank", "gamma") == "gone"


def test_a_removed_pbs_remotes_node_never_comes_back_from_a_stale_combined_list(config, vendor):
    """The remotes list does not list gamma; the combined list (which may answer from PDM's cache) still
    carries gamma's group. The node the cascade retired stays gone, and learn says the pass is not whole,
    naming the group's remote."""
    assert _learn(config)["complete"] is True
    vendor.bodies["/remotes/remote"] = PDM["/remotes/remote"][:2]       # gamma removed from PDM
    del vendor.bodies["/pbs/remotes/gamma/datastore"]
    out = _learn(config)
    assert _status(config, "remote gamma") == "gone"
    assert _status(config, "localhost", "gamma") == "gone"                 # the stale group fed nothing
    assert out["complete"] is False
    assert "GET /resources/list carried remote gamma, which this pass's remotes list does not" in out["why"]


def test_a_group_for_an_unlisted_remote_memory_still_holds_is_kept_and_learn_says_so(config, vendor):
    """A remotes read that cannot own (a row it cannot key) retires nothing, so gamma is still held. Its combined
    group then feeds its node. Learn's gap says so, never that nothing was kept."""
    assert _learn(config)["complete"] is True
    with _db(config) as db:
        (before,) = db.execute("SELECT last_seen FROM entity WHERE product='pdm' AND kind='node' AND key=?",
                               (_gid("gamma", "node", "localhost"),)).fetchone()
    vendor.bodies["/remotes/remote"] = [*PDM["/remotes/remote"][:2], {"type": "pve"}]   # a row with no id:
    #                                                                   the remotes list cannot own, so gamma is held
    out = _learn(config)
    assert _status(config, "remote gamma") != "gone"
    with _db(config) as db:
        (after,) = db.execute("SELECT last_seen FROM entity WHERE product='pdm' AND kind='node' AND key=?",
                              (_gid("gamma", "node", "localhost"),)).fetchone()
    assert after > before                                               # held, so its group fed the node
    assert out["complete"] is False
    assert ("GET /resources/list carried remote gamma, which this pass's remotes list does not: memory still "
            "holds that remote") in out["why"]
    assert "remote gamma, which this pass's remotes list does not: nothing of it was kept" not in out["why"]


@pytest.mark.parametrize("group", [{"remote": "gamma", "error": "down"},
                                   {"remote": "gamma", "resources": {"not": "a list"}}])
def test_a_group_for_an_unlisted_held_remote_that_fed_nothing_is_never_called_kept(config, vendor, group):   # R1
    """The held-and-unlisted case, but the group itself feeds nothing (an error group, or rows that are not a
    list): learn says nothing of it was kept, never that it was kept."""
    assert _learn(config)["complete"] is True
    with _db(config) as db:
        (before,) = db.execute("SELECT last_seen FROM entity WHERE product='pdm' AND kind='node' AND key=?",
                               (_gid("gamma", "node", "localhost"),)).fetchone()
    vendor.bodies["/remotes/remote"] = [*PDM["/remotes/remote"][:2], {"type": "pve"}]   # a row with no id:
    #                                                                   the remotes list cannot own, so gamma is held
    vendor.bodies["/resources/list"] = [*PDM["/resources/list"][:2], group]
    out = _learn(config)
    assert _status(config, "remote gamma") != "gone"                       # held
    with _db(config) as db:
        (after,) = db.execute("SELECT last_seen FROM entity WHERE product='pdm' AND kind='node' AND key=?",
                              (_gid("gamma", "node", "localhost"),)).fetchone()
    assert after == before                                              # the group fed nothing
    assert out["complete"] is False
    assert "remote gamma, which this pass's remotes list does not: nothing of it was kept" in out["why"], out
    assert "its group was kept" not in out["why"]


def test_a_group_for_a_held_remote_whose_id_no_path_may_carry_feeds_nothing(config, vendor):          # Ra
    """A remote whose id fails the path check is still kept by the remotes list (its id is a non-empty
    string), so it is held. Its combined group still feeds nothing, and learn's gap says that."""
    odd = "a b"
    vendor.bodies["/remotes/remote"] = [*PDM["/remotes/remote"], {"id": odd, "type": "pbs", "nodes": ["h"]}]
    vendor.bodies["/resources/list"] = [*PDM["/resources/list"], {"remote": odd, "resources": [
        {"id": f"remote/{odd}/node/localhost", "type": "pbs-node", "name": "localhost"}]}]
    out = _learn(config)
    with _db(config) as db:
        assert db.execute("SELECT gone_at FROM entity WHERE product='pdm' AND kind='remote' AND key=?",
                          (odd,)).fetchone() == (None,)                 # held (`where` cannot take a spaced id)
        assert db.execute("SELECT count(*) FROM entity WHERE product='pdm' AND key=?",
                          (f"remote/{odd}/node/localhost",)).fetchone() == (0,)
    assert "GET /resources/list carried a remote whose id no path may carry: nothing of it was kept" in out["why"]
    assert odd not in out["why"].replace("a remote whose id", "")


def test_a_combined_group_feeds_only_a_remote_memory_holds(config, vendor):
    """Outside learn too: a combined list read before any remotes read feeds nothing; once the remotes
    list has put gamma in memory, the same read feeds gamma's node."""
    _see(config)
    _read(config, "/resources/list")
    assert _where(config, "localhost")["verdict"] == "not_in_memory"
    _read(config, "/remotes/remote")
    _read(config, "/resources/list")
    assert _status(config, "localhost", "gamma") is None                   # found: a PBS node carries no status


def test_a_combined_group_for_a_remote_no_path_may_carry_is_named_without_its_id(config, vendor):
    vendor.bodies["/resources/list"] = [*PDM["/resources/list"], {"remote": "a b/../x", "resources": GAMMA}]
    out = _learn(config)
    assert out["complete"] is False and "a b/../x" not in out["why"]
    assert "GET /resources/list carried a remote whose id no path may carry" in out["why"]


def test_the_combined_list_feeds_no_kind_a_per_remote_read_owns(config, vendor):
    _read(config,
          "/remotes/remote")                                       # a combined group feeds a remote memory holds
    _read(config, "/resources/list")
    for words in ("web", "n1", "local", "db", "tank", "z1"):
        assert _where(config, words)["verdict"] == "not_in_memory", words
    assert _where(config, "localhost")["verdict"] == "found"               # nothing else reads a PBS node


def test_the_node_of_a_pve_remote_is_not_added_from_the_combined_list_even_with_a_name(config, vendor):
    """PDM gives the row of a PVE node no `name`, and a row with no name is left out. The type decides, not the
    name: a row that has one is left out too. The planted name is not an answer of PDM."""
    row = {"id": _gid("alpha", "node", "n1"), "type": "pve-node", "node": "n1", "name": "n1", "status": "online"}
    vendor.bodies["/resources/list"] = [{"remote": "alpha", "resources": [row]},
                                        {"remote": "gamma", "resources": GAMMA}]
    _read(config, "/remotes/remote")
    _read(config, "/resources/list")
    assert _where(config, "n1")["verdict"] == "not_in_memory"
    assert _where(config, "localhost")["verdict"] == "found"               # the control: the node of a PBS remote


def test_a_retired_guest_never_comes_back_from_a_stale_combined_list(config, vendor):
    """The two lists DISAGREE: the per-remote read does not list alpha's 105, the combined list (which
    may answer from PDM's cache) still does."""
    assert _learn(config)["complete"] is True
    vendor.bodies["/pve/remotes/alpha/resources"] = ALPHA[1:]           # the combined list is stale
    _learn(config)
    assert _status(config, "web", "alpha") == "gone"
    vendor.bodies["/resources/list"] = [{"remote": "alpha", "resources": _combined(ALPHA[1:])},
                                        *PDM["/resources/list"][1:]]     # caught up
    _learn(config)
    _learn(config)
    assert _status(config, "web", "alpha") == "gone"


def test_a_removed_remote_takes_its_things_with_it(config, vendor):
    assert _learn(config)["complete"] is True
    vendor.bodies["/remotes/remote"] = PDM["/remotes/remote"][1:]       # alpha removed from PDM
    del vendor.bodies["/pve/remotes/alpha/resources"]
    vendor.bodies["/resources/list"] = PDM["/resources/list"][1:]
    out = _learn(config)
    assert out["complete"] is True, out.get("why")
    assert _status(config, "remote alpha") == "gone"
    for words in ("web", "n1", "local"):
        [m] = [m for m in _where(config, words)["matches"] if m.get("remote") == "alpha"]
        assert m["status"] == "gone" and m["paths"] == [], words
    assert _status(config, "db", "beta") == "stopped"                      # another remote's things stay
    gone = _gone_things(config.ledger_log_path, "pdm", URL)
    assert {(g["kind"], g.get("remote")) for g in gone} >= {("remote", None), ("qemu", "alpha"), ("node", "alpha")}


def test_a_remotes_read_that_does_not_own_retires_nothing_of_a_removed_remote(config, vendor):
    assert _learn(config)["complete"] is True
    vendor.bodies["/access/permissions"] = {"/resource/beta": WHOLE}     # no whole sight
    vendor.bodies["/remotes/remote"] = PDM["/remotes/remote"][1:]
    assert _learn(config)["complete"] is False
    assert _status(config, "remote alpha") != "gone" and _status(config, "web", "alpha") != "gone"


def test_a_remote_back_in_the_list_brings_its_things_back_with_its_own_read(config, vendor):
    _learn(config)
    vendor.bodies["/remotes/remote"] = PDM["/remotes/remote"][1:]
    _learn(config)
    vendor.bodies["/remotes/remote"] = PDM["/remotes/remote"]
    assert _learn(config)["complete"] is True
    assert _status(config, "remote alpha") != "gone" and _status(config, "web", "alpha") == "running"


def test_an_empty_answer_retires_nothing(config, vendor):
    _see(config)
    _read(config, "/remotes/remote")
    _read(config, "/pve/remotes/alpha/resources")
    vendor.bodies["/remotes/remote"] = []
    vendor.bodies["/pve/remotes/alpha/resources"] = []
    _read(config, "/remotes/remote")
    _read(config, "/pve/remotes/alpha/resources")
    assert _status(config, "remote alpha") != "gone" and _status(config, "web", "alpha") != "gone"


# --- the token's sight ----------------------------------------------------------------------------

def test_without_whole_sight_a_whole_read_adds_and_refreshes_only(config, vendor):
    _read(config, "/pve/remotes/alpha/resources")
    _read(config, "/remotes/remote")
    vendor.bodies["/pve/remotes/alpha/resources"] = ALPHA[1:]
    vendor.bodies["/remotes/remote"] = PDM["/remotes/remote"][1:]
    _read(config, "/pve/remotes/alpha/resources")
    _read(config, "/remotes/remote")
    assert _status(config, "web", "alpha") != "gone" and _status(config, "remote alpha") != "gone"


@pytest.mark.parametrize("template,changed,words,remote", [
    ("/pve/remotes/alpha/resources", ALPHA[1:], "web", "alpha"),
    ("/remotes/remote", PDM["/remotes/remote"][1:], "remote alpha", None),
    ("/config/views", [{"id": "other"}], "ops", None),
])
def test_with_the_same_tokens_sight_a_whole_read_owns_and_another_tokens_does_not(
        config, vendor, template, changed, words, remote):
    _see(config)
    _read(config, template)                                               # owned: listed by its owner
    _see(config, who=TOKEN_B)                                             # another token's sight
    vendor.bodies[template] = changed
    _read(config, template)
    assert _status(config, words, remote) != "gone"
    _see(config)                                                          # the served token's own sight
    _read(config, template)
    assert _status(config, words, remote) == "gone"


@pytest.mark.parametrize("swap", [False, True])
def test_a_sight_learned_by_one_token_never_owns_for_another(config, vendor, monkeypatch, swap):
    """Inside one learn: the map was read under token A, then the served token becomes B before alpha's
    own list is read. B's read owns nothing; the control (no swap) retires."""
    assert _learn(config)["complete"] is True
    _remote(vendor, "alpha", ALPHA[1:])
    real = vendor.call

    def call(method, path, params=None):
        out = real(method, path, params)
        if swap and path == "/remotes/remote":
            _serve(config, TOKEN_B, SECRET_B)
        return out
    monkeypatch.setattr(vendor, "call", call)
    _learn(config)
    assert (_status(config, "web", "alpha") == "gone") is (not swap)


@pytest.mark.parametrize("perms", [
    {"/resource/alpha": WHOLE},                                        # one remote only (a narrow token)
    {"/resource": {**WHOLE, "Resource.Audit": False}},                 # held, not propagating
    {"/": WHOLE, "/resource/beta": {"System.Audit": True}},            # one remote without the privilege
    {"/": WHOLE, "/view": {"System.Audit": True}},                     # every remote, no view
])
def test_a_learn_without_whole_sight_owns_nothing_and_says_partial(config, vendor, perms):
    vendor.bodies["/access/permissions"] = perms
    out = _learn(config)
    assert out["complete"] is False and "Resource.Audit" in out["why"]
    assert _learn_sight(config) == "partial"
    assert _learn_sight(config) == "partial"


def test_a_learn_with_whole_sight_owns_and_retires(config, vendor):
    assert _learn(config)["complete"] is True
    assert _learn_sight(config) == "whole"
    _remote(vendor, "alpha", ALPHA[1:])
    vendor.bodies["/config/views"] = []
    vendor.bodies["/remotes/remote"] = PDM["/remotes/remote"][:2]
    vendor.bodies["/resources/list"] = [g for g in vendor.bodies["/resources/list"] if g["remote"] != "gamma"]
    assert _learn(config)["complete"] is True
    assert _status(config, "web", "alpha") == "gone" and _status(config, "ops") == "gone"
    assert _status(config, "remote gamma") == "gone"


def test_a_later_learn_without_sight_stops_the_retiring(config, vendor):
    assert _learn(config)["complete"] is True
    vendor.bodies["/access/permissions"] = {"/resource/alpha": WHOLE}
    _remote(vendor, "alpha", ALPHA[1:])
    assert _learn(config)["complete"] is False
    assert _status(config, "web", "alpha") != "gone"


def test_between_learns_a_plain_remotes_read_retires_nothing(config, vendor):
    """Learn complete under a token that sees everything; the admin then narrows the SAME token, so PDM
    filters the remotes list down to beta. One plain read, no learn: nothing is retired and nothing
    cascades, since the remotes list (which the vendor filters by the token) owns only inside a learn."""
    assert _learn(config)["complete"] is True
    vendor.bodies["/access/permissions"] = {"/resource/beta": WHOLE}
    vendor.bodies["/remotes/remote"] = PDM["/remotes/remote"][1:2]
    _read(config, "/remotes/remote")
    for words, remote in (("remote alpha", None), ("remote gamma", None), ("web", "alpha"), ("n1", "alpha"),
                          ("tank", "gamma"), ("localhost", "gamma"), ("db", "beta"), ("ops", None)):
        assert _status(config, words, remote) != "gone", words
    assert _gone_things(config.ledger_log_path, "pdm", URL) == []


@pytest.mark.parametrize("template,changed,words,remote", [
    ("/remotes/remote", PDM["/remotes/remote"][1:], "remote alpha", None),
    ("/config/views", [{"id": "other"}], "ops", None),
])
def test_between_learns_the_lists_the_vendor_filters_retire_nothing(config, vendor, template, changed, words,
                                                                    remote):
    assert _learn(config)["complete"] is True
    vendor.bodies[template] = changed
    _read(config, template)
    assert _status(config, words, remote) != "gone"
    _learn(config)                                                         # the next learn's own read retires it
    assert _status(config, words, remote) == "gone"


@pytest.mark.parametrize("template,changed,words,remote", [
    ("/pve/remotes/alpha/resources", ALPHA[1:], "web", "alpha"),
    ("/pbs/remotes/gamma/datastore", [{"name": "cold", "path": "/datastore/cold"}], "tank", "gamma"),
])
def test_between_learns_a_remotes_own_list_retires_under_the_last_learns_sight(config, vendor, template, changed,
                                                                               words, remote):
    """A remote's own list is never filtered within the remote: it is whole or a 403. So it owns between
    learns when the remote's last learn read a whole map under the same token."""
    assert _learn(config)["complete"] is True
    vendor.bodies[template] = changed
    _read(config, template)
    assert _status(config, words, remote) == "gone"


@pytest.mark.parametrize("how", ["a-narrowed-learn", "another-token"])
def test_between_learns_a_remotes_own_list_without_this_tokens_whole_sight_adds_only(config, vendor, how):
    if how == "a-narrowed-learn":
        vendor.bodies["/access/permissions"] = {"/resource/alpha": WHOLE}
        assert _learn(config)["complete"] is False                         # sight partial
    else:
        assert _learn(config)["complete"] is True
        _serve(config, TOKEN_B, SECRET_B)                                  # the sight is token A's
    vendor.bodies["/pve/remotes/alpha/resources"] = ALPHA[1:]
    _read(config, "/pve/remotes/alpha/resources")
    assert _status(config, "web", "alpha") != "gone"


def _sights(config):
    with _db(config) as db:
        return {k: v for k, v in db.execute("SELECT k, v FROM meta WHERE product='pdm' AND k IN "
                                            "('resource_sight', 'view_sight')")}


def test_a_whole_learn_keeps_its_sight_for_a_remotes_own_list_and_says_whole(config, vendor):
    """After a whole learn:
    - learn says complete, and `changed` says no `partial_sight` (the frame's `learn_sight`);
    - both sights stay raised for this token, so a remote's own list owns between learns;
    - the pass is closed, so a plain remotes read retires nothing."""
    assert _learn(config)["complete"] is True
    _remote(vendor, "alpha", ALPHA[1:])
    out = _learn(config)
    assert out["complete"] is True and _status(config, "web", "alpha") == "gone"
    assert _learn_sight(config) == "whole"
    assert _learn_sight(config) == "whole"
    assert _sights(config) == {"resource_sight": f"whole:{TOKEN_A}", "view_sight": f"whole:{TOKEN_A}"}
    assert memory_pdm._learning.get() is None


def _remotes_read_after(config, vendor):
    """A plain remotes read with alpha removed: retires alpha only if a learn pass is still open."""
    vendor.bodies["/remotes/remote"] = PDM["/remotes/remote"][1:]
    _read(config, "/remotes/remote")
    return _status(config, "remote alpha")


def test_learn_closes_its_pass_when_it_stops_at_its_budget(config, vendor, monkeypatch):
    monkeypatch.setattr(memory, "LEARN_MAX_READS", 2)       # the map (sight raised), the remotes list
    assert _learn(config)["complete"] is False
    monkeypatch.setattr(memory, "LEARN_MAX_READS", 256)
    assert _remotes_read_after(config, vendor) != "gone"


def test_learn_closes_its_pass_when_it_dies(config, vendor, monkeypatch):
    real = vendor.call

    def die(method, path, params=None):
        if path == "/pve/remotes/alpha/resources":          # after the map raised the sight and the remotes read
            raise KeyboardInterrupt
        return real(method, path, params)
    monkeypatch.setattr(vendor, "call", die)
    with pytest.raises(KeyboardInterrupt):
        _learn(config)
    monkeypatch.setattr(vendor, "call", real)
    assert _remotes_read_after(config, vendor) != "gone"


def test_inside_a_learn_a_removed_remote_takes_only_its_own_things(config, vendor, monkeypatch):
    """The cascade is scoped to the removed remote. This learn stops right after the remotes read, so nothing
    re-reads beta or gamma after the cascade. It leaves every other remote's things and the view."""
    assert _learn(config)["complete"] is True
    vendor.bodies["/remotes/remote"] = PDM["/remotes/remote"][1:]       # alpha removed from PDM
    monkeypatch.setattr(memory, "LEARN_MAX_READS", 2)                   # the map, the remotes list
    _learn(config)
    assert _status(config, "remote alpha") == "gone" and _status(config, "web", "alpha") == "gone"
    assert _status(config, "db", "beta") == "stopped" and _status(config, "m1", "beta") == "online"
    assert _status(config, "tank", "gamma") is None and _status(config, "localhost", "gamma") is None
    assert _status(config, "ops") is None                                  # a view has no remote


def test_learn_reads_the_permission_map_before_any_list(config, vendor):
    _learn(config)
    assert vendor.calls[0] == "/access/permissions" and vendor.calls[1] == "/remotes/remote"


@pytest.mark.parametrize("swap", [False, True])
def test_a_token_swapped_while_learn_reads_the_map_raises_no_sight(config, vendor, monkeypatch, swap):
    """The sights as they stand DURING the pass, when the first list is read: raised for the token that
    read the map (the control), never when the token changed while the map was read."""
    real = vendor.call
    during: list[dict[str, str]] = []

    def call(method, path, params=None):
        if path == "/remotes/remote":
            during.append(_sights(config))
        out = real(method, path, params)
        if swap and path == "/access/permissions":
            _serve(config, TOKEN_B, SECRET_B)
        return out
    monkeypatch.setattr(vendor, "call", call)
    out = _learn(config)
    if swap:
        assert out["complete"] is False and "could hold steady" in out["why"]
        assert during == [{"resource_sight": "partial", "view_sight": "partial"}]
    else:
        assert out["complete"] is True
        assert during == [{"resource_sight": f"whole:{TOKEN_A}", "view_sight": f"whole:{TOKEN_A}"}]


@pytest.mark.parametrize("template,bound,args,fields,url,evaluating,owner", [
    ("/pve/remotes/{remote}/resources", {"remote": "alpha"}, {}, None, URL, False, "pve-resources/alpha"),
    ("/pve/remotes/{remote}/resources", {"remote": "alpha"}, {"kind": "vm"}, None, URL, False, None),
    ("/pve/remotes/{remote}/resources", {"remote": "alpha"}, {}, "id,type", URL, False, None),
    ("/pve/remotes/{remote}/resources", {"remote": "alpha"}, {}, None, "", False, None),
    ("/pve/remotes/{remote}/resources", {"remote": "alpha"}, {}, None, URL, True, None),
    ("/remotes/remote", {}, {}, None, URL, False, "remotes"),
    ("/config/views", {}, {}, None, URL, False, "views"),
    ("/resources/list", {}, {}, None, URL, False, None),          # the combined list never owns
])
def test_only_a_whole_read_with_sight_owns_its_list(config, template, bound, args, fields, url, evaluating, owner):
    _see(config)
    data = {"/pve/remotes/{remote}/resources": ALPHA, "/remotes/remote": PDM["/remotes/remote"],
            "/config/views": PDM["/config/views"], "/resources/list": PDM["/resources/list"]}[template]
    assert _owner(config.ledger_log_path, "pdm", template, data, bound=bound, args=args, url=url, fields=fields,
                  evaluating=evaluating, who=arm.served_id(config)) == owner


def test_with_no_learn_no_list_owns(config):
    for template, bound in (("/remotes/remote", {}), ("/pve/remotes/{remote}/resources", {"remote": "alpha"}),
                            ("/config/views", {}), ("/resources/list", {})):
        assert _owner(config.ledger_log_path, "pdm", template, [{"id": "x", "type": "qemu", "vmid": 1}], bound=bound,
                      who=TOKEN_A, url=URL) is None


def test_the_combined_list_is_never_whole_not_even_in_a_learn(config):
    """The remotes list is whole in a learn, and the combined list is not, whatever its rows have."""
    _see(config)
    for template, whole in (("/remotes/remote", "remotes"), ("/resources/list", None)):
        rows = [{**r, "id": f"r{i}"} for i, r in enumerate(PDM[template])]
        assert _owner(config.ledger_log_path, "pdm", template, rows, url=URL, who=arm.served_id(config)) == whole


# --- a list owns only when every row yields its id ------------------------------------------------

@pytest.mark.parametrize("template,body,words,remote", [
    ("/remotes/remote", [*PDM["/remotes/remote"][1:], {"type": "pve"}], "remote alpha", None),
    ("/pve/remotes/alpha/resources", [*ALPHA[1:], {"type": "qemu", "vmid": 7}], "web", "alpha"),          # no id
    ("/pve/remotes/alpha/resources", [*ALPHA[1:], {"id": _gid("alpha", "guest", "7"), "type": "qemu"}],
     "web", "alpha"),                                                                                     # no vmid
    ("/pve/remotes/alpha/resources", [*ALPHA[1:], {"id": _gid("alpha", "guest", "7"), "vmid": 7}],
     "web", "alpha"),                                                                                     # no type
    ("/pve/remotes/alpha/resources", [*ALPHA[1:], "garbled"], "web", "alpha"),
    # An id the vendor SENT, empty: the vendor's own row holds (the field is there and not null), so only
    # this shape's own need stands between the read and a retire. An id sent empty names nothing.
    ("/remotes/remote", [*PDM["/remotes/remote"][1:], {**PDM["/remotes/remote"][0], "id": ""}], "remote alpha", None),
    ("/pve/remotes/alpha/resources", [*ALPHA[1:], {**ALPHA[0], "id": ""}], "web", "alpha"),
    ("/pbs/remotes/gamma/datastore", [{"name": "", "path": "/datastore/tank"}], "tank", "gamma"),
    ("/config/views", [{"id": "", "include-all": True}], "ops", None),
    ("/config/views", [{"include-all": True}], "ops", None),
    ("/config/views", [{"id": 7}], "ops", None),                                         # no string id
    ("/pbs/remotes/gamma/datastore", [{"path": "/datastore/cold"}], "tank", "gamma"),                       # no name
])
def test_a_list_with_a_row_that_yields_no_id_owns_nothing_and_learn_names_it(config, vendor, template, body,
                                                                            words, remote):
    assert _learn(config)["complete"] is True
    vendor.bodies[template] = body
    out = _learn(config)
    assert out["complete"] is False
    assert f"GET {template} was read but could not own its list" in out["why"]
    assert _status(config, words, remote) != "gone"


def test_a_type_this_shape_does_not_keep_is_not_kept_and_learn_names_it(config, vendor):
    """A per-remote row of a type this shape does not keep (the type is made up here) is not kept. The row
    carries what the vendor publishes on every row there (id, node, status). So it does not stop the list
    owning what it does keep. Learn says incomplete and names the type."""
    assert _learn(config)["complete"] is True
    vendor.bodies["/pve/remotes/alpha/resources"] = [
        *ALPHA[1:], {"id": _gid("alpha", "sdn", "z9"), "type": "sdn", "node": "pve1", "status": "ok"}]
    out = _learn(config)
    assert out["complete"] is False and "type sdn" in out["why"] and "/pve/remotes/alpha/resources" in out["why"]
    assert _status(config, "web", "alpha") == "gone"
    assert _where(config, "z9")["verdict"] == "not_in_memory"
    vendor.bodies["/pve/remotes/alpha/resources"] = [*ALPHA[1:], {"id": "x", "type": "a b\nc"}]
    assert "a type this shape does not keep" in _learn(config)["why"]           # never the vendor's odd word


def test_the_combined_lists_network_row_is_not_kept(config, vendor):
    """The combined list can carry an SDN zone (`pve-network`): not kept, and no reason to doubt a pass."""
    assert _learn(config)["complete"] is True
    assert _where(config, "z1")["verdict"] == "not_in_memory"


def test_a_global_id_longer_than_memory_keeps_is_never_kept_cut_and_learn_says_so(config, vendor):
    long = _gid("alpha", "guest", "1" + "0" * 130)
    _remote(vendor, "alpha", [*ALPHA, {**ALPHA[0], "id": long, "vmid": 106}])
    out = _learn(config)
    assert out["complete"] is False and "longer than memory keeps" in out["why"]
    with _db(config) as db:
        keys = [k for (k,) in db.execute("SELECT key FROM entity WHERE product='pdm' AND kind='qemu'")]
    assert keys == [ALPHA[0]["id"]]                                      # the long one is not there at all
    assert _where(config, "106")["verdict"] == "not_in_memory"


# --- secrets --------------------------------------------------------------------------------------

PLANTED = {"token": "PLANTED-TOKEN-SECRET", "password": "PLANTED-PASSWORD",
           "fingerprint": "PLANTED-FINGERPRINT"}


def test_no_planted_secret_reaches_the_file_an_answer_or_a_recall_row(config, vendor):
    remotes = [{**r, **PLANTED, "nodes": [f"{r['id']}.example.invalid,fingerprint=PLANTED-NODE-FP"]}
               for r in PDM["/remotes/remote"]]
    _see(config)
    memory.feed(config.ledger_log_path, "pdm", URL, "/remotes/remote", {}, {}, remotes, source="pdm:test",
                untrusted=False, who=arm.served_id(config))      # straight to the feed: the allow-list is what holds
    answer = json.dumps(_where(config, "alpha"))
    held = _held(config)
    ledger = open(config.ledger_log_path, "rb").read()
    assert b"alpha" in held                                              # the control: the public id IS kept
    for planted in ("PLANTED", "invented@pam!pdm", "fingerprint", "example.invalid"):
        assert planted.encode() not in held, planted
        assert planted not in answer, planted
        assert planted.encode() not in ledger, planted


def test_a_remote_keeps_its_type_and_nothing_more(config, vendor):
    _read(config, "/remotes/remote")
    with _db(config) as db:
        rows = {k: json.loads(d) for k, d in db.execute(
            "SELECT key, detail FROM entity WHERE product='pdm' AND kind='remote'")}
    assert rows == {"alpha": {"type": "pve"}, "beta": {"type": "pve"}, "gamma": {"type": "pbs"}}


def test_learn_through_the_engine_keeps_no_secret(config, vendor):
    vendor.bodies["/remotes/remote"] = [{**r, **PLANTED} for r in PDM["/remotes/remote"]]
    assert _learn(config)["complete"] is True
    held = _held(config)
    assert SECRET_A.encode() not in held and b"PLANTED" not in held
    assert TOKEN_A.encode() in held                                        # the token's public id, as sight


# --- a path is built only from ids a path may carry ------------------------------------------------

BAD = ["a/b", "..", "a%2fb", "a b", "a\nb", "_x"]


@pytest.mark.parametrize("bad", BAD)
def test_a_path_with_an_id_the_check_refuses_is_not_handed_out(config, bad):
    def row(kind, **d):
        return {"kind": kind, "key": "k", "ident": bad if kind != "storage" else "local", "node": d.pop("node", "n1"),
                "detail": d, "gone_at": None}
    for r in (row("qemu", remote=bad), row("node", remote=bad, on="pve"), row("storage", remote=bad),
              row("datastore", remote=bad), row("node", remote="alpha", on="pve"), row("remote"), row("view"),
              row("storage", remote="alpha", node=bad), row("qemu", remote="alpha")):
        assert memory._paths("pdm", r) == [], (r["kind"], r["detail"])


#: Ids `_ID` refuses that the published table would still serve inside a path: only the id check stops them.
SERVED_BAD = ["a%2fb", "_x", ".", "-x"]


def _row(kind, ident, node="n1", **d):
    return {"kind": kind, "key": "k", "ident": ident, "node": node, "detail": d, "gone_at": None}


#: (kind, a row whose one id is `bad`, the same row with a clean id, the path the clean one hands out)
ONE_ID = [
    ("storage", lambda b: _row("storage", b, remote="alpha"), lambda: _row("storage", "local", remote="alpha"),
     ["GET /pve/remotes/alpha/nodes/n1/storage/local/status"]),
    ("node", lambda b: _row("node", b, remote="alpha", on="pve"), lambda: _row("node", "n1", remote="alpha", on="pve"),
     ["GET /pve/remotes/alpha/nodes/n1/status"]),
    ("datastore", lambda b: _row("datastore", "tank", remote=b), lambda: _row("datastore", "tank", remote="gamma"),
     ["GET /pbs/remotes/gamma/datastore"]),               # its path carries its remote, not its name
    ("remote", lambda b: _row("remote", b), lambda: _row("remote", "alpha"), ["GET /remotes/remote/alpha/config"]),
    ("view", lambda b: _row("view", b), lambda: _row("view", "ops"), ["GET /config/views/ops"]),
]


@pytest.mark.parametrize("bad", SERVED_BAD)
@pytest.mark.parametrize("kind,bad_row,clean_row,clean_paths", ONE_ID, ids=[k for k, *_ in ONE_ID])
def test_an_id_the_check_refuses_hands_out_no_path_though_the_table_would_serve_it(kind, bad_row, clean_row,
                                                                                  clean_paths, bad):
    assert memory._paths("pdm", clean_row()) == clean_paths                 # the control
    assert memory._paths("pdm", bad_row(bad)) == [], (kind, bad)


def test_the_bad_ids_are_ones_the_table_would_serve():
    """Why the cases above test the id check and not the table: each bad id passes `_published`.

    Except `.`: the path's spelling refuses a lone dot segment too, so
    for that id the table is a second check."""
    for bad in SERVED_BAD:
        assert not memory.in_path(bad)
        for p in (f"/pve/remotes/alpha/nodes/n1/storage/{bad}/status", f"/pve/remotes/alpha/nodes/{bad}/status",
                  f"/pbs/remotes/{bad}/datastore", f"/remotes/remote/{bad}/config", f"/config/views/{bad}"):
            assert bool(memory._published("pdm", p)) is (bad != "."), p


def test_the_control_paths_are_handed_out(config):
    r = {"kind": "qemu", "key": "k", "ident": "105", "node": "n1", "detail": {"remote": "alpha"}, "gone_at": None}
    assert memory._paths("pdm", r) == ["GET /pve/remotes/alpha/qemu/105/status"]


# --- learn honesty --------------------------------------------------------------------------------

def test_learn_reads_every_list_and_counts_the_guests(config, vendor):
    out = _learn(config)
    assert out["complete"] is True and out["guests"] == 2, out.get("why")
    assert vendor.calls == ["/access/permissions", "/remotes/remote", "/pve/remotes/alpha/resources",
                            "/pve/remotes/beta/resources", "/pbs/remotes/gamma/datastore", "/resources/list",
                            "/config/views"]
    assert _learn_sight(config) == "whole"


def test_learn_names_a_list_it_could_not_read(config, vendor):
    del vendor.bodies["/config/views"]
    out = _learn(config)
    assert out["complete"] is False and "/config/views" in out["why"]


def test_learn_stops_at_its_budget_and_still_tallies(config, vendor, monkeypatch):
    monkeypatch.setattr(memory, "LEARN_MAX_READS", 3)      # the map, the remotes, alpha's resources
    out = _learn(config)
    assert out["complete"] is False and "read budget" in out["why"] and out["reads"] == 3
    assert out["guests"] == 1


@pytest.mark.parametrize("how", ["an-argument", "another-token"])
def test_a_thing_a_read_that_cannot_own_brought_back_is_retired_by_its_owners_next_learn(config, vendor, how):
    """The owner retires guest 105. The guest comes back, and a read that may not own (the vendor's own `kind`
    argument, or another token's read) lists it. Then the guest leaves again. The revival opened the owner's
    dropped sighting, so the owner's next whole read (the learn's) drops it again. The guest is gone, and
    learn says complete, twice."""
    assert _learn(config)["complete"] is True
    _remote(vendor, "alpha", ALPHA[1:])
    assert _learn(config)["complete"] is True
    assert _status(config, "web", "alpha") == "gone"                       # the owner retired it
    _remote(vendor, "alpha", ALPHA)
    if how == "another-token":
        _serve(config, TOKEN_B, SECRET_B)
    _read(config, "/pve/remotes/alpha/resources", {"kind": "vm"} if how == "an-argument" else {})
    _serve(config, TOKEN_A, SECRET_A)                                      # a read that could not own, then A again
    assert _status(config, "web", "alpha") == "running"
    _remote(vendor, "alpha", ALPHA[1:])                                 # gone at the vendor again
    for _ in range(2):
        out = _learn(config)
        assert out["complete"] is True, out.get("why")
    [m] = [m for m in _where(config, "web")["matches"] if m["remote"] == "alpha"]
    assert (m["status"], m["paths"]) == ("gone", [])


def test_a_guest_seen_again_between_learns_then_removed_again_retires(config, vendor):                # 12b
    """The ordinary lifecycle is not stuck. The owner retired guest 105. A plain read of alpha's own list by
    the same token sees the guest again, and that read owns under the last learn's sight. When the guest is
    removed again, the next owning read retires it, and learn says complete."""
    assert _learn(config)["complete"] is True
    _remote(vendor, "alpha", ALPHA[1:])
    assert _learn(config)["complete"] is True
    _remote(vendor, "alpha", ALPHA)
    _read(config, "/pve/remotes/alpha/resources")
    assert _status(config, "web", "alpha") == "running"
    _remote(vendor, "alpha", ALPHA[1:])
    out = _learn(config)
    assert out["complete"] is True, out.get("why")
    assert _status(config, "web", "alpha") == "gone"


def test_the_unseen_count_is_shown_with_each_other_gap(config, vendor):                                # 12b
    """`why` has every gap, and the count of things shown and not listed is one of them."""
    assert _learn(config)["complete"] is True
    for path in ("/pve/remotes/beta/resources", "/pbs/remotes/gamma/datastore", "/config/views"):
        del vendor.bodies[path]                                         # three failed reads first
    out = _learn(config)
    assert "thing(s) memory shows present were not listed on this pass" in out["why"], out["why"]


def test_a_whole_learn_lists_everything_it_shows_present(config, vendor):
    """The control: a pass that lists everything says complete, twice."""
    assert _learn(config)["complete"] is True
    assert _learn(config)["complete"] is True


def test_a_remote_id_that_returns_as_another_product_is_named(config, vendor):
    """Remote alpha (PVE) is replaced by a PBS remote with the same id. Nothing reads its PVE things
    then: learn names the remote and says how many, and says incomplete. They stay shown (the limit)."""
    assert _learn(config)["complete"] is True
    vendor.bodies["/remotes/remote"] = [{**PDM["/remotes/remote"][0], "type": "pbs"}, *PDM["/remotes/remote"][1:]]
    vendor.bodies["/pbs/remotes/alpha/datastore"] = [{"name": "x", "path": "/datastore/x"}]
    del vendor.bodies["/pve/remotes/alpha/resources"]
    vendor.bodies["/resources/list"] = [
        {"remote": "alpha", "resources": [{"id": _gid("alpha", "node", "localhost"), "type": "pbs-node",
                                           "name": "localhost"}]}, *PDM["/resources/list"][1:]]
    calls = len(vendor.calls)
    out = _learn(config)
    assert out["complete"] is False
    assert ("remote alpha is listed as pbs now, and memory still shows 3 thing(s) it kept of it as pve: "
            "this pass did not read them") in out["why"], out["why"]
    assert "/pve/remotes/alpha/resources" not in vendor.calls[calls:]
    for words in ("web", "n1", "local"):
        assert _status(config, words, "alpha") != "gone", words


@pytest.mark.parametrize("typ,said", [
    (None, "remote alpha names no type this shape reads (pve or pbs): its resources were not read"),
    (7, "remote alpha names no type this shape reads (pve or pbs): its resources were not read"),
    ("pmg", "remote alpha is of type pmg, which this shape does not read: its resources were not read"),
    ("A b", "remote alpha is of a type this shape does not read: its resources were not read"),
])
def test_a_remote_with_no_type_or_one_this_shape_does_not_read_is_named(config, vendor, typ, said):
    assert _learn(config)["complete"] is True
    row = {k: v for k, v in PDM["/remotes/remote"][0].items() if k != "type"}
    if typ is not None:
        row["type"] = typ
    vendor.bodies["/remotes/remote"] = [row, *PDM["/remotes/remote"][1:]]
    _remote(vendor, "alpha", ALPHA[1:])                                 # 105 gone at the vendor
    calls = len(vendor.calls)
    out = _learn(config)
    assert out["complete"] is False and said in out["why"], out["why"]
    assert "/pve/remotes/alpha/resources" not in vendor.calls[calls:]
    assert _status(config, "web", "alpha") == "running"                    # not read, so not retired


def test_a_remote_whose_id_no_path_may_carry_and_whose_type_is_not_read_is_named_without_its_id(config, vendor):
    vendor.bodies["/remotes/remote"] = [*PDM["/remotes/remote"], {"id": "a b", "type": "pmg"}]
    out = _learn(config)
    assert out["complete"] is False
    assert "a remote is of type pmg, which this shape does not read" in out["why"], out["why"]
    assert "a b" not in out["why"]


def test_learn_with_a_token_that_names_no_id_is_not_complete(config, vendor):
    _serve(config, "no-realm", SECRET_A)
    out = _learn(config)
    assert out["complete"] is False and "names no id" in out["why"]


def test_a_remote_id_no_path_may_carry_is_named_and_not_read(config, vendor):
    vendor.bodies["/remotes/remote"] = [*PDM["/remotes/remote"], {"id": "a b", "type": "pve"}]
    out = _learn(config)
    assert out["complete"] is False and "not one a path may carry" in out["why"]


# --- one file, four products ----------------------------------------------------------------------

def test_pdm_rows_never_answer_another_product(config, vendor):
    _learn(config)
    for product in ("pve", "pbs", "pmg"):
        assert memory.where(config.ledger_log_path, product, URL, "web")["verdict"] == "not_in_memory"


# --- the shell door -------------------------------------------------------------------------------

@pytest.fixture
def pdm_env(config, monkeypatch, estate):
    """The remote `lab/pdm` of the default estate has the URL and the token file of `config`."""
    estate.change("pdm", base_url=URL, token_path=config.token_path)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", config.ledger_log_path)
    return config


def test_the_shell_learns_and_finds_on_pdm(capsys, pdm_env, vendor):
    assert shell.main(["learn", "--remote", "pdm"]) == shell.EXIT_OK
    learned = json.loads(capsys.readouterr().out)
    assert learned["complete"] is True and learned["guests"] == 2, learned.get("why")
    assert shell.main(["where", "--remote", "pdm", "105"]) == shell.EXIT_OK
    assert [(m["kind"], m["remote"]) for m in json.loads(capsys.readouterr().out)["matches"]] == [
        ("qemu", "alpha"), ("lxc", "beta")]
    assert shell.main(["where", "--remote", "pdm", "nowhere-on-the-box"]) == shell.EXIT_OK
    assert json.loads(capsys.readouterr().out)["verdict"] == "not_in_memory"


def test_uses_on_pdm_exits_3_and_says_why(capsys, pdm_env):
    assert shell.main(["uses", "--remote", "pdm", "x"]) == shell.EXIT_USAGE
    assert "relates nothing on pdm" in capsys.readouterr().err


def _help(capsys, verb):
    assert shell.main([verb, "--help"]) == shell.EXIT_OK
    return " ".join(capsys.readouterr().out.split())


@pytest.mark.parametrize("verb", shell.MEMORY_VERBS)
def test_the_help_names_the_site_and_the_remote_and_no_product(capsys, verb):
    """The product is that of the remote. A memory verb takes `--site` and `--remote`."""
    out = _help(capsys, verb)
    assert "--site SITE" in out and "--remote REMOTE" in out, out
    assert "--plane" not in out and "--product" not in out, out


def test_the_shell_with_no_sites_file_names_the_variable_to_set(capsys, estate):                     # Rc
    estate.none()
    assert shell.main(["where", "x"]) == shell.EXIT_USAGE
    assert capsys.readouterr().err == "unconfigured: this Proximo has no sites file (set PROXIMO_SITES)\n"


def test_the_shell_refuses_a_remote_that_the_sites_file_does_not_have(capsys, pdm_env):
    assert shell.main(["where", "--remote", "nope", "x"]) == shell.EXIT_USAGE
    assert capsys.readouterr().err == "unconfigured: unknown remote 'nope' at site lab\n"


def test_the_where_words_help_says_the_type_words_are_each_products_own(capsys):
    """PVE's type words are named as PVE's, never as if every product had them (PDM's are its own)."""
    words = _help(capsys, "where").split("positional arguments: words", 1)[1].split("options:", 1)[0]
    assert "the type words of that product" in words, words
    assert "on pve: qemu|lxc" in words, words
    assert "after qemu|lxc" not in words, words
