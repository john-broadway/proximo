"""The read before a change is the read of the record that the change names.

Proxmox publishes some reads with a required parameter that is not in the path: the `backup-id` of the notes
of a PBS snapshot, the `folder` of the notes of a PDM folder. The read before a change (UNDO) and the read of a
plan send such a parameter from the arguments of the change. A read that the change cannot name is not sent.
"""
from __future__ import annotations

import json
import os

import pytest

from proximo.core import arguments, engine, governance, planner, target_state, undo
from proximo.errors import ProximoError
from proximo.vendor import wire

SNAPSHOT = {"backup-type": "vm", "backup-id": "100", "backup-time": 1700000000}


class Strict:
    """A wire that refuses a GET without each parameter that Proxmox publishes as required, as Proxmox does: PDM
    refuses a read without `state`, which has a published default. A GET answers `record`. With `digest`, the
    answer has that digest beside a value that is not a record, as `wire.call` gives it (PDM does so for the notes
    of a folder)."""

    def __init__(self, product: str, record, digest: str | None = None):
        self.product, self.record, self.digest, self.calls = product, record, digest, []

    def call(self, method, path, params=None):
        params = dict(params or {})
        self.calls.append((method, path, params))
        wire.ANSWER_DIGEST.set(None)
        if method != "GET":
            return None
        row = engine.resolve(self.product, "GET", path)
        for name, spec in row.params.items():
            needs = not spec.get("optional") and name not in arguments.placeholders(row.path)
            if needs and name not in params:
                raise RuntimeError(f"400 Parameter verification failed: {name}: property is missing")
        if self.digest and not isinstance(self.record, dict):
            wire.ANSWER_DIGEST.set(self.digest)
        return self.record

    def reads(self):
        return [(path, params) for method, path, params in self.calls if method == "GET"]

    def mutations(self):
        return [c for c in self.calls if c[0] != "GET"]


def _remote(armed_remote, product, port):
    return wire.Remote(product, f"https://{product}.invalid:{port}/api2/json", armed_remote.token_path)


def _wire(monkeypatch, product, record, digest=None):
    api = Strict(product, record, digest)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: api)
    return api


def _rows(action):
    with open(os.environ["PROXIMO_LEDGER_LOG"], encoding="utf-8") as f:
        return [row for row in map(json.loads, f) if row["action"] == action]


@pytest.mark.parametrize("path, change", [
    ("/admin/datastore/{store}/notes", {**SNAPSHOT, "notes": "new"}),
    ("/admin/datastore/{store}/protected", {**SNAPSHOT, "protected": True}),
    ("/admin/datastore/{store}/group-notes", {"backup-type": "vm", "backup-id": "100", "notes": "new"}),
])
def test_a_change_of_a_pbs_snapshot_reads_that_snapshot_first(armed_remote, monkeypatch, path, change):
    api = _wire(monkeypatch, "pbs", "old")
    called = path.replace("{store}", "main")
    out = engine.execute(governance.table()[("pbs", "PUT", path)], dict(change),
                         config=_remote(armed_remote, "pbs", 8007), path=called)
    names = {name: value for name, value in change.items() if name.startswith("backup-")}
    assert api.reads() == [(called, names)]                    # the read named the snapshot
    assert len(api.mutations()) == 1 and out["undo"]["captured"] is True
    point = _rows("undo_point")[-1]["detail"]
    assert point["before"] == "old" and point["query"] == names


def test_the_namespace_of_a_pbs_snapshot_goes_on_the_read_and_on_the_restore(armed_remote, monkeypatch):
    """`ns` is optional on the read and on the change. Without it, the read is of the snapshot with the same ids
    in the root namespace: a different record."""
    api = _wire(monkeypatch, "pbs", "old")
    names = {**SNAPSHOT, "ns": "team/a"}
    engine.execute(governance.table()[("pbs", "PUT", "/admin/datastore/{store}/protected")],
                   {**names, "protected": True}, config=_remote(armed_remote, "pbs", 8007),
                   path="/admin/datastore/main/protected")
    assert api.reads() == [("/admin/datastore/main/protected", names)]
    assert _rows("undo_point")[-1]["detail"]["query"] == names


@pytest.mark.parametrize("product, port, method, path, called, args, name", [
    ("pdm", 8443, "PUT", "/pve/remotes/{remote}/lxc/{vmid}/config", "/pve/remotes/r1/lxc/100/config",
     {"memory": 1024, "node": "n2"}, "node"),
    ("pmg", 8006, "POST", "/quarantine/blocklist", "/quarantine/blocklist",
     {"address": "a@b.invalid", "pmail": "user@b.invalid"}, "pmail"),
])
def test_an_optional_parameter_that_names_the_record_goes_on_the_read(armed_remote, monkeypatch, product, port,
                                                                      method, path, called, args, name):
    api = _wire(monkeypatch, product, {"digest": "d" * 40})
    engine.execute(governance.table()[(product, method, path)], dict(args),
                   config=_remote(armed_remote, product, port), path=called)
    assert [params[name] for _, params in api.reads()] == [args[name]]


def test_a_change_of_the_notes_of_a_pdm_folder_reads_that_folder_first(armed_remote, monkeypatch):
    api = _wire(monkeypatch, "pdm", "old notes")
    out = engine.execute(governance.table()[("pdm", "PUT", "/config/folders/notes")],
                         {"folder": "a", "notes": "new", "digest": "d" * 64},
                         config=_remote(armed_remote, "pdm", 8443), path="/config/folders/notes")
    assert api.reads() == [("/config/folders/notes", {"folder": "a"})]
    assert out["undo"]["captured"] is True and _rows("undo_point")[-1]["detail"]["query"] == {"folder": "a"}


def test_a_required_parameter_with_a_default_goes_on_the_read_with_the_default(armed_remote, monkeypatch):
    """`state` of the config of a remote guest is not optional and has the default `pending`. PDM refuses a read
    without it, so the read sends the default that PDM publishes."""
    api = _wire(monkeypatch, "pdm", {"memory": 512, "digest": "d" * 40})
    path = "/pve/remotes/{remote}/lxc/{vmid}/config"
    assert "default" in governance.table()[("pdm", "GET", path)].params["state"]
    out = engine.execute(governance.table()[("pdm", "PUT", path)], {"memory": 1024},
                         config=_remote(armed_remote, "pdm", 8443), path="/pve/remotes/r1/lxc/100/config")
    assert api.reads() == [("/pve/remotes/r1/lxc/100/config", {"state": "pending"})]
    assert out["undo"]["captured"] is True and _rows("undo_point")[-1]["detail"]["query"] == {"state": "pending"}


def test_a_read_that_the_change_cannot_name_is_not_sent_and_the_answer_says_why(armed_remote, monkeypatch):
    """The `id` of a PMG quarantine action is a list of ids, and the `id` of the read is one id: Proxmox describes
    them with different words. So there is no read and no capture, and the change runs."""
    api = _wire(monkeypatch, "pmg", {"content": "a mail"})
    table = governance.table()
    path = "/quarantine/content"
    assert table[("pmg", "POST", path)].params["id"] != table[("pmg", "GET", path)].params["id"]
    out = engine.execute(table[("pmg", "POST", path)], {"action": "delete", "id": "C1R1T1;C1R2T2"},
                         config=_remote(armed_remote, "pmg", 8006), path=path)
    assert api.reads() == [] and len(api.mutations()) == 1
    assert out["undo"]["captured"] is False and "needs id" in out["undo"]["why"]
    assert _rows("undo_point") == []


def test_a_plan_reads_the_record_that_the_change_names(armed_remote, monkeypatch):
    api = _wire(monkeypatch, "pdm", "old notes")
    row = governance.table()[("pdm", "PUT", "/config/folders/notes")]
    planner.plan(row, {"folder": "a", "notes": "new", "digest": "d" * 64}, "/config/folders/notes",
                 config=_remote(armed_remote, "pdm", 8443))
    assert api.reads() == [("/config/folders/notes", {"folder": "a"})] and api.mutations() == []


@pytest.mark.parametrize("path, name, old, new", [
    ("/admin/datastore/{store}/notes", "notes", "old", "new"),
    ("/admin/datastore/{store}/protected", "protected", False, True),
])
def test_a_capture_that_is_one_value_goes_back_in_the_one_parameter_of_the_write(armed_remote, monkeypatch, path,
                                                                                 name, old, new):
    """The notes of a snapshot are one text and its protection is true or false: not a record. The write has one
    parameter that is not a name of the snapshot, and the value goes back in it, to the same snapshot."""
    remote = _remote(armed_remote, "pbs", 8007)
    called = path.replace("{store}", "main")
    names = {**SNAPSHOT, "ns": "team/a"}
    _wire(monkeypatch, "pbs", old)
    out = engine.execute(governance.table()[("pbs", "PUT", path)], {**names, name: new}, config=remote, path=called)
    api = _wire(monkeypatch, "pbs", new)
    assert undo.restore(out["undo"]["id"], config=remote)["status"] == "plan" and api.mutations() == []
    done = undo.restore(out["undo"]["id"], config=remote, confirm=True)
    assert done["restored"] == [name]
    assert api.mutations() == [("PUT", called, {**names, name: old})]
    assert all(params == names for _, params in api.reads())
    _wire(monkeypatch, "pbs", old)                                          # the value is the captured one again
    assert undo.restore(out["undo"]["id"], config=remote)["status"] == "noop"


def test_a_write_with_more_than_one_parameter_takes_no_bare_value():
    assert target_state.one_value("pve", "/nodes/{node}/qemu/{vmid}/config", "text") is None
    assert target_state.one_value("pbs", "/admin/datastore/{store}/notes", {"notes": "a record"}) is None


def test_a_change_that_leaves_out_a_name_of_the_record_is_refused_before_the_spend(armed_remote, monkeypatch):
    """The change publishes `backup-id` and the caller did not give it. No read and no change go out."""
    api = _wire(monkeypatch, "pbs", "old")
    with pytest.raises(ProximoError, match="needs backup-id, backup-time, and the call does not give it"):
        engine.execute(governance.table()[("pbs", "PUT", "/admin/datastore/{store}/notes")],
                       {"backup-type": "vm", "notes": "new"}, config=_remote(armed_remote, "pbs", 8007),
                       path="/admin/datastore/main/notes")
    assert api.calls == [] and _rows("refuse")[-1]["detail"]["needs"] == "undo"
    assert _rows("consent_spent") == [] and _rows("undo_point") == []


def test_a_name_that_the_receipt_hides_restores_nothing(armed_remote, monkeypatch):
    """A folder with a credential in the form of an address is kept as a mark on the row. The mark is not the
    name of the folder, so the restore sends nothing."""
    remote = _remote(armed_remote, "pdm", 8443)
    path = "/config/folders/notes"
    _wire(monkeypatch, "pdm", "old")
    out = engine.execute(governance.table()[("pdm", "PUT", path)],
                         {"folder": "ops:eu@dc1", "notes": "new", "digest": "1" * 64}, config=remote, path=path)
    assert "ops:eu" not in json.dumps(_rows("undo_point")[-1]["detail"]["query"])
    api = _wire(monkeypatch, "pdm", "new")
    with pytest.raises(ProximoError, match="holds folder hidden"):
        undo.restore(out["undo"]["id"], config=remote, confirm=True)
    assert api.calls == []


def test_the_query_of_a_capture_wins_over_a_field_of_the_record(armed_remote, monkeypatch):
    """A record that has a field with the name of the query cannot send the write to a different record."""
    remote = _remote(armed_remote, "pdm", 8443)
    path = "/config/folders/notes"
    _wire(monkeypatch, "pdm", {"notes": "old", "folder": "OTHER", "digest": "1" * 64})
    out = engine.execute(governance.table()[("pdm", "PUT", path)], {"folder": "a", "notes": "new", "digest": "1" * 64},
                         config=remote, path=path)
    api = _wire(monkeypatch, "pdm", {"notes": "new", "folder": "a", "digest": "2" * 64})
    undo.restore(out["undo"]["id"], config=remote, confirm=True)
    assert [params["folder"] for _, _, params in api.calls] == ["a"] * len(api.calls) and api.mutations()


def test_a_query_that_the_read_does_not_publish_restores_nothing():
    with pytest.raises(ProximoError, match="does not publish"):
        undo._query("ab12cd34", {"folder": "a", "other": "x"}, "pdm", "/config/folders/notes")
    assert undo._query("ab12cd34", None, "pdm", "/config/folders/notes") == {}


def test_a_name_that_went_on_the_read_is_not_shown_as_a_change(armed_remote, monkeypatch):
    """The name of the folder went on the read. It is not state, so the plan does not show it as a change."""
    _wire(monkeypatch, "pdm", "same", digest="1" * 64)
    row = governance.table()[("pdm", "PUT", "/config/folders/notes")]
    plan = planner.plan(row, {"folder": "a", "notes": "same"}, "/config/folders/notes",
                        config=_remote(armed_remote, "pdm", 8443))
    assert "folder" not in plan["change"] and plan["current"]["data"] == "same"


def test_each_read_before_a_change_has_what_proxmox_requires():
    """Over the whole table: a read before a change has each required parameter from its path, from the default of
    Proxmox or from the change. If not, no read is sent. The controls are the names that go on a read, each
    judged to say which record it is (or, for the prune of PVE, what the dry run is of), and the one change with
    no read."""
    table = governance.table()
    sent, without_a_read = set(), []
    for row in table.values():
        if row.access != "mutate" or row.excluded or not row.twin:
            continue
        twin = table[(row.product, "GET", row.twin)]
        query, missing = target_state.read_query(twin, row, {name: "x" for name in row.params})
        for name, spec in twin.params.items():
            in_path = name in arguments.placeholders(twin.path)
            assert spec.get("optional") or in_path or "default" in spec or name in query or name in missing, row.key
        assert all(row.params.get(name) == twin.params[name] or query[name] == twin.params[name]["default"]
                   for name in query), row.key
        sent |= {(row.product, name) for name in query}
        if missing:
            without_a_read.append(f"{row.product}:{row.method} {row.path}")
    assert sorted(sent) == [
        ("pbs", "backup-id"), ("pbs", "backup-time"), ("pbs", "backup-type"), ("pbs", "ns"), ("pbs", "parent"),
        ("pdm", "folder"), ("pdm", "node"), ("pdm", "state"), ("pmg", "pmail"),
        ("pve", "prune-backups"), ("pve", "type")]
    assert without_a_read == ["pmg:POST /quarantine/content"]


def test_the_digest_beside_the_notes_of_a_pdm_folder_goes_on_the_change_and_on_the_restore(armed_remote, monkeypatch):
    """PDM answers the notes of a folder as one text with a digest beside it, and requires that digest on the
    write (seen on PDM 1.2, 2026-12-31). The caller gives none: Proximo carries the digest of the read. The
    restore reads with the query of the capture and sends the digest of the notes as they are then."""
    remote = _remote(armed_remote, "pdm", 8443)
    path = "/config/folders/notes"
    row = governance.table()[("pdm", "PUT", path)]
    api = _wire(monkeypatch, "pdm", "old", digest="1" * 64)
    assert planner.plan(row, {"folder": "a", "notes": "new"}, path, config=remote)["arguments"]["digest"] == "1" * 64
    out = engine.execute(row, {"folder": "a", "notes": "new"}, config=remote, path=path)
    assert api.mutations() == [("PUT", path, {"folder": "a", "notes": "new", "digest": "1" * 64})]
    point = _rows("undo_point")[-1]["detail"]
    assert point["before"] == "old" and set(point) & {"digest", "_lock_beside"} == set()   # the lock is no capture
    api = _wire(monkeypatch, "pdm", "new", digest="2" * 64)
    plan = undo.restore(out["undo"]["id"], config=remote)
    assert plan["status"] == "plan" and api.mutations() == []
    assert all(params == {"folder": "a"} for _, params in api.reads()) and api.reads()
    done = undo.restore(out["undo"]["id"], config=remote, confirm=True)
    assert done["restored"] == ["notes"]
    assert api.mutations() == [("PUT", path, {"notes": "old", "folder": "a", "digest": "2" * 64})]


def test_the_digest_of_the_caller_wins_and_a_write_with_no_digest_gets_none(armed_remote, monkeypatch):
    api = _wire(monkeypatch, "pdm", "old", digest="1" * 64)
    path = "/config/folders/notes"
    engine.execute(governance.table()[("pdm", "PUT", path)], {"folder": "a", "notes": "new", "digest": "9" * 64},
                   config=_remote(armed_remote, "pdm", 8443), path=path)
    assert api.mutations()[0][2]["digest"] == "9" * 64
    api = _wire(monkeypatch, "pbs", "old", digest="1" * 64)       # the write of PBS notes publishes no digest
    engine.execute(governance.table()[("pbs", "PUT", "/admin/datastore/{store}/notes")], {**SNAPSHOT, "notes": "n"},
                   config=_remote(armed_remote, "pbs", 8007), path="/admin/datastore/main/notes")
    assert "digest" not in api.mutations()[0][2]


def test_a_collection_with_a_digest_beside_it_gives_no_lock():
    wire.ANSWER_DIGEST.set("1" * 64)
    assert wire.beside([{"a": 1}]) is None and wire.beside({"a": 1}) is None and wire.beside(None) is None
    assert wire.beside("") == {"digest": "1" * 64} and wire.beside(False) == {"digest": "1" * 64}
    wire.ANSWER_DIGEST.set(None)
    assert wire.beside("text") is None
