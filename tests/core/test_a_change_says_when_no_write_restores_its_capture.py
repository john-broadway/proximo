"""A change says, beside its capture, when no write of Proxmox restores that capture.

The capture is real and stays on the receipt. But `undo` writes back a record through the PUT of Proxmox at the
same path, and for a delete, for a read that answers a list and for a POST that is not the write of the PUT there
is no such write. `target_state.no_write_back` is the one rule: the answer of the change gives its sentence under
`undo.cannot_restore`, and `undo` refuses with the same sentence. Seen on a PMG, 2026-12-31: a create of a custom
score answered `captured: true`, and `undo` then refused it.
"""
from __future__ import annotations

import importlib
import json
import os
import pathlib
import sys

import pytest

from proximo.core import engine, governance, target_state, undo
from proximo.core.row import MUTATE
from proximo.errors import ProximoError
from proximo.vendor import wire

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "scripts"))
arena = importlib.import_module("arena")       # the script that makes docs/arena.md


class Api:
    """A wire that answers each GET with `record` and each change with nothing."""

    def __init__(self, product, record):
        self.product, self.record, self.calls = product, record, []

    def call(self, method, path, params=None):
        self.calls.append((method, path, dict(params or {})))
        wire.ANSWER_DIGEST.set(None)
        return self.record if method == "GET" else None

    def close(self):
        pass


def _remote(armed_remote, product, port):
    return wire.Remote(product, f"https://{product}.invalid:{port}", armed_remote.token_path, site="lab",
                       name=product, arm_source=armed_remote.arm_source)


def _run(monkeypatch, armed_remote, product, port, method, published, path, args, record):
    api = Api(product, record)
    monkeypatch.setattr(engine, "_built_client", lambda call: api)
    remote = _remote(armed_remote, product, port)
    out = engine.execute(governance.table()[(product, method, published)], args, config=remote, path=path)
    return out, remote


def _refusal(ref, remote):
    with pytest.raises(ProximoError) as refused:
        undo.restore(ref, config=remote)
    return str(refused.value)


def test_a_create_whose_read_is_a_list_says_that_undo_cannot_restore_it(armed_remote, monkeypatch):
    out, remote = _run(monkeypatch, armed_remote, "pmg", 8006, "POST", "/config/customscores", "/config/customscores",
                       {"name": "KAM_X", "score": "6"}, [{"digest": "d"}])
    said = out["undo"]
    assert said["captured"] is True and said["id"]                # the capture is real and on the receipt
    assert said["cannot_restore"] == f"capture {said['id']} is a collection, not a record; no write restores it"
    assert _refusal(said["id"], remote) == said["cannot_restore"]  # the same sentence, from the same rule


def test_a_delete_says_that_no_write_restores_the_record(armed_remote, monkeypatch):
    out, remote = _run(monkeypatch, armed_remote, "pmg", 8006, "DELETE", "/config/customscores/{name}",
                       "/config/customscores/KAM_X", {}, {"name": "KAM_X", "score": "6.000"})
    said = out["undo"]
    assert said["captured"] is True
    assert said["cannot_restore"].startswith("pmg publishes no write that restores a deleted record")
    assert _refusal(said["id"], remote) == said["cannot_restore"]


def test_a_change_that_undo_can_write_back_says_nothing_more(armed_remote, monkeypatch):
    out, _ = _run(monkeypatch, armed_remote, "pve", 8006, "PUT", "/nodes/{node}/qemu/{vmid}/config",
                  "/nodes/n1/qemu/100/config", {"description": "new"}, {"description": "old", "digest": "d"})
    assert out["undo"]["captured"] is True and "cannot_restore" not in out["undo"]
    out, _ = _run(monkeypatch, armed_remote, "pdm", 8443, "PUT", "/config/folders/notes", "/config/folders/notes",
                  {"folder": "a", "notes": "new"}, "old")
    assert "cannot_restore" not in out["undo"]                     # a capture of one value goes back in a record


def test_for_each_change_the_rule_and_the_arena_page_agree():
    """`scripts/arena.py` counts, for the public page, the changes that undo puts back. It asks the same rule, so
    the page and the answer of a change cannot differ. A list read gives a list; each other read gives a record."""
    table, differ, seen = governance.table(), [], {"put": 0, "kept": 0}
    for row in table.values():
        if row.access != MUTATE or row.excluded or row.creates:
            continue
        twin = target_state._read_back_twin(row, None, False)
        if twin is None:
            continue
        before = [] if twin.row is not None else {"a": 1}
        was = target_state.in_a_record(row.product, row.path, before)
        why = target_state.no_write_back("0" * 12, None, was, row.product, row.method, row.path, row.path)
        kind = arena.put_back(row)
        seen[kind] += 1
        if (why is None) != (kind == "put"):
            differ.append((row.product, row.method, row.path, kind, why))
    assert differ == []
    assert seen["put"] > 100 and seen["kept"] > 100               # the control: both kinds are in the table


def test_the_control_the_refusal_is_written_once(armed_remote, monkeypatch):
    """The capture row does not hold the sentence: it is derived, and a new rule must not change an old receipt."""
    out, _ = _run(monkeypatch, armed_remote, "pmg", 8006, "POST", "/config/customscores", "/config/customscores",
                  {"name": "KAM_X", "score": "6"}, [{"digest": "d"}])
    rows = [json.loads(line) for line in pathlib.Path(os.environ["PROXIMO_LEDGER_LOG"]).read_text().splitlines()]
    points = [r for r in rows if r.get("action") == "undo_point"]
    assert points and "cannot_restore" not in json.dumps(points[-1])
    assert out["undo"]["cannot_restore"]


SNAPSHOT = "/nodes/{node}/lxc/{vmid}/snapshot/{snapname}/config"


def test_a_change_that_adds_a_name_says_that_undo_cannot_take_it_away(armed_remote, monkeypatch):
    """The PUT of a snapshot config publishes no delete list. Seen on PVE with the sweep of 0.60.0: the snapshot
    had no description, the change set one, and `undo` skipped it with "the write publishes no delete list"."""
    out, _ = _run(monkeypatch, armed_remote, "pve", 8006, "PUT", SNAPSHOT,
                  "/nodes/n1/lxc/100/snapshot/s1/config", {"description": "new"}, {"arch": "amd64", "memory": 128})
    said = out["undo"]
    assert said["captured"] is True and "cannot_restore" not in said
    assert said["cannot_remove"] == ("if this change adds a name to the record (of: description), undo cannot "
                                     "take it away: the write of Proxmox publishes no delete list")


def test_a_change_of_a_name_that_the_record_has_says_no_such_thing(armed_remote, monkeypatch):
    out, _ = _run(monkeypatch, armed_remote, "pve", 8006, "PUT", SNAPSHOT,
                  "/nodes/n1/lxc/100/snapshot/s1/config", {"description": "new"}, {"description": "old"})
    assert "cannot_remove" not in out["undo"] and "cannot_restore" not in out["undo"]


def test_a_write_with_a_delete_list_says_no_such_thing(armed_remote, monkeypatch):
    """The PUT of a guest config publishes `delete`: `undo` takes an added name away there."""
    out, _ = _run(monkeypatch, armed_remote, "pve", 8006, "PUT", "/nodes/{node}/lxc/{vmid}/config",
                  "/nodes/n1/lxc/100/config", {"description": "new"}, {"arch": "amd64", "digest": "d"})
    assert "cannot_remove" not in out["undo"]


def test_a_name_that_says_which_record_it_is_is_not_named(armed_remote, monkeypatch):
    """The lens of 86937b3a: the notes of a PBS snapshot answered `cannot_remove` with `backup-id, backup-time,
    backup-type`, and `undo` of that capture restored the notes whole. Those names go on the read; they are no
    part of the record."""
    out, _ = _run(monkeypatch, armed_remote, "pbs", 8007, "PUT", "/admin/datastore/{store}/notes",
                  "/admin/datastore/ds/notes",
                  {"backup-type": "ct", "backup-id": "105", "backup-time": 1794233477, "notes": "new"}, "old")
    assert out["undo"]["captured"] is True and "cannot_remove" not in out["undo"]


def test_no_change_names_a_name_of_the_read_as_added():
    """The whole table: for each PUT with no delete list, `cannot_remove` never gives a name that goes on the read
    of the record."""
    seen = 0
    for (product, method, published), put in governance.table().items():
        if method != "PUT" or target_state.delete_shape(put) is not None:
            continue
        twin = governance.table().get((product, "GET", published))
        args = dict.fromkeys(put.params, "x")
        named = set(target_state.cannot_remove(product, published, {}, args))
        on_the_read = set(target_state.read_query(twin, put, args)[0]) if twin is not None else set()
        assert not named & on_the_read, (put.key, named & on_the_read)
        seen += bool(named)
    assert seen > 100                                     # the rule reaches many rows; it is not empty
