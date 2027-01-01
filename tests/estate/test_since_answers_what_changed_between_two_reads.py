"""A list read leaves a snapshot on disk, and `since=` answers from the snapshots.

"What changed since yesterday" is not a call; the vendor keeps no yesterday. Every list read the
door serves leaves a snapshot on disk. `since=` answers added / gone / changed from disk, with
no vendor call. The answer is stamped with the snapshots' times.
"""
from __future__ import annotations

import dataclasses
import json
import os
import stat
from dataclasses import dataclass

import pytest

from proximo.core import engine, gates, governance, ledger_row
from proximo.errors import ProximoError
from proximo.estate import store
from proximo.vendor import wire


class _Wire:
    def __init__(self, body):
        self.body = body
        self.calls = 0

    def call(self, method, path, params=None):
        self.calls += 1
        return self.body


@dataclass(frozen=True)
class _Config(wire.Remote):
    ledger_log_path: str = ""
    ledger_key_path: str | None = None


@pytest.fixture
def config(tmp_path):
    return _Config("pve", "https://unreachable.invalid:8006/api2/json", "/dev/null",
                ledger_log_path=str(tmp_path / "audit.log"))


def _guests(n, stopped=(), locked=()):
    return [{"id": f"lxc/{100 + i}", "vmid": 100 + i, "name": f"ct{i}", "type": "lxc", "node": "n1",
             "status": "stopped" if i in stopped else "running",
             **({"lock": "backup"} if i in locked else {}),
             "mem": 1000 + i * 7, "uptime": 5000 + i} for i in range(n)]


def _read(monkeypatch, config, body, **kw):
    w = _Wire(body)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    out = engine.execute(engine.resolve("pve", "GET", "/cluster/resources"), {}, config=config,
                         ledger_config=config, path="/cluster/resources", **kw)
    return out, w


def _store_dir(config):
    return os.path.join(os.path.dirname(config.ledger_log_path), "store")


# --- the snapshot the door keeps -----------------------------------------------------------------

def test_a_list_read_leaves_a_snapshot_that_only_the_owner_reads(monkeypatch, config):
    _read(monkeypatch, config, _guests(3))
    d = _store_dir(config)
    assert stat.S_IMODE(os.stat(d).st_mode) == 0o700
    files = [os.path.join(r, f) for r, _, fs in os.walk(d) for f in fs]
    assert files and all(stat.S_IMODE(os.stat(f).st_mode) == 0o600 for f in files)
    snap = store.latest(d, "pve", config.base_url, "/cluster/resources", {})
    assert snap["rows"][0] == {"id": "lxc/100", "vmid": 100, "name": "ct0", "type": "lxc",
                               "node": "n1", "status": "running"}   # lean: no counters kept


def test_the_store_off_switch_writes_nothing(monkeypatch, config):
    monkeypatch.setenv("PROXIMO_STORE", "off")
    _read(monkeypatch, config, _guests(3))
    assert not os.path.exists(_store_dir(config))


def test_an_untrusted_answer_from_the_store_marks_the_session_like_the_read(monkeypatch, config, tmp_path):
    """Cluster resources is in the taint record (guest names ride every row). Keeping it is the
    point; answering from it must mark and fence exactly as the live read does."""
    row = engine.resolve("pve", "GET", "/cluster/resources")
    assert row.untrusted, "the premise: the estate read is classified untrusted"
    _read(monkeypatch, config, _guests(3))
    marks = []
    monkeypatch.setattr(governance, "_taint_before_the_wire", lambda *a, **k: marks.append(a[0].key))
    monkeypatch.setattr(gates, "fence_on", lambda: True)
    out, w = _read(monkeypatch, config, None, since="1m")
    assert w.calls == 0 and marks == [row.key] and out["untrusted"] is True
    assert out["changes"] == gates.fence(row.key, [])           # fenced as the live read is, whole


# --- since: what changed, from disk ---------------------------------------------------------------

def test_since_answers_added_gone_and_changed_with_no_vendor_call(monkeypatch, config):
    clock = [1_000_000.0]
    monkeypatch.setattr(store, "_now", lambda: clock[0])
    _read(monkeypatch, config, _guests(4))                              # yesterday
    clock[0] += 26 * 3600
    today = [g for g in _guests(5, stopped={1}) if g["vmid"] != 102]  # 102 gone, 104 new, 101 stopped
    _read(monkeypatch, config, today)
    clock[0] += 60
    out, w = _read(monkeypatch, config, None, since="24h")
    assert w.calls == 0, "a since answer is read from disk, never the vendor"
    assert out["source"] == "store" and out["counts"] == {"added": 1, "gone": 1, "changed": 1}
    by = {c["change"]: c for c in out["changes"]}
    assert by["added"]["id"] == "lxc/104" and by["gone"]["id"] == "lxc/102"
    assert by["changed"] == {"change": "changed", "id": "lxc/101", "status": ["running", "stopped"]}
    assert out["to_age_s"] == 60 and out["window_s"] == 26 * 3600
    assert "receipt" not in out                                      # its row is written
    # A `since=` answer whose row could not be written says so, as a read by path does.
    monkeypatch.setattr(ledger_row, "write", lambda *a, **k: None)
    lost, _ = _read(monkeypatch, config, None, since="24h")
    assert lost["receipt"] == "not recorded: the ledger could not be written; this read has no row"
    assert lost["counts"] == out["counts"]


def test_since_with_nothing_kept_refuses_and_says_how_to_fix_it(monkeypatch, config):
    with pytest.raises(ProximoError, match="read it once"):
        _read(monkeypatch, config, None, since="24h")


def test_since_says_when_it_cannot_reach_back_as_far_as_asked(monkeypatch, config):
    clock = [1_000_000.0]
    monkeypatch.setattr(store, "_now", lambda: clock[0])
    _read(monkeypatch, config, _guests(2))
    clock[0] += 3600
    _read(monkeypatch, config, _guests(3))
    out, _ = _read(monkeypatch, config, None, since="24h")
    assert out["window_s"] == 3600 and "only" in out["note"]
    assert out["counts"]["added"] == 1


def test_since_says_when_the_newest_snapshot_is_old(monkeypatch, config):
    """`to_age_s` is a number that a caller can miss. A snapshot that is 9.4 h old answers "0 changes",
    so the note gives its age and says to read live. The note about the window stays."""
    clock = [1_000_000.0]
    monkeypatch.setattr(store, "_now", lambda: clock[0])
    _read(monkeypatch, config, _guests(2))
    clock[0] += 34000                                                  # 9.44 h, nothing read since
    out, w = _read(monkeypatch, config, None, since="24h")
    assert w.calls == 0 and out["to_age_s"] == 34000
    assert "9.4 h old" in out["note"] and "read it live" in out["note"], out["note"]
    assert "only 0s" in out["note"], "the window's own sentence stays"
    clock[0] += 1                                                       # a fresh one says nothing of age
    _read(monkeypatch, config, _guests(2))
    clock[0] += 60
    fresh, _ = _read(monkeypatch, config, None, since="24h")
    assert "h old" not in fresh.get("note", ""), fresh.get("note")


def test_since_is_refused_on_a_bad_spelling_and_a_store_that_is_off(monkeypatch, config):
    with pytest.raises(ProximoError, match="30m, 24h or 7d"):
        _read(monkeypatch, config, None, since="yesterday")
    monkeypatch.setenv("PROXIMO_STORE", "off")
    with pytest.raises(ProximoError, match="store is off"):
        _read(monkeypatch, config, None, since="24h")


def test_a_day_file_is_kept_per_utc_day_and_old_days_are_pruned(monkeypatch, config):
    clock = [1_000_000.0]
    monkeypatch.setattr(store, "_now", lambda: clock[0])
    for _ in range(12):
        _read(monkeypatch, config, _guests(2))
        clock[0] += 86400
    d = os.path.join(_store_dir(config), store.key("pve", config.base_url, "/cluster/resources", {}))
    days = sorted(f for f in os.listdir(d) if f != "latest.json.gz")
    assert len(days) == store.KEEP_DAYS


def test_two_remotes_behind_one_ledger_are_never_diffed_against_each_other(monkeypatch, config):
    """Two remotes share one ledger, so they share the store directory. The URL of the
    remote is in the key; without it the guests of one read as added and gone on the other."""
    other = dataclasses.replace(config, base_url="https://other.invalid:8006/api2/json")
    _read(monkeypatch, config, _guests(2))
    w = _Wire(_guests(5))
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    engine.execute(engine.resolve("pve", "GET", "/cluster/resources"), {}, config=other, ledger_config=config,
                   path="/cluster/resources")
    out, _ = _read(monkeypatch, config, None, since="1m")
    assert out["counts"] == {"added": 0, "gone": 0, "changed": 0}
    assert len(store.latest(_store_dir(config), "pve", config.base_url, "/cluster/resources", {})["rows"]) == 2


def test_a_comma_list_in_another_order_is_not_a_change(monkeypatch, config):
    """PVE can answer storage `content` as "rootdir,images" in one read and "images,rootdir" in the
    next. `since=` does not call that a change."""
    clock = [1_000_000.0]
    monkeypatch.setattr(store, "_now", lambda: clock[0])
    _read(monkeypatch, config, [{"id": "storage/n1/lvm", "content": "rootdir,images"}])
    clock[0] += 60
    _read(monkeypatch, config, [{"id": "storage/n1/lvm", "content": "images,rootdir"}])
    out, _ = _read(monkeypatch, config, None, since="1m")
    assert out["counts"] == {"added": 0, "gone": 0, "changed": 0}
    clock[0] += 60                                           # the control: a real change still is one
    _read(monkeypatch, config, [{"id": "storage/n1/lvm", "content": "images"}])
    out, _ = _read(monkeypatch, config, None, since="1m")
    assert out["counts"]["changed"] == 1


# --- a log, a bad snapshot, a planted link, a withheld field ---------------------------------------


def test_a_log_with_a_level_keeps_its_lines(monkeypatch, config):
    """A `level` field is a state, but every row also carries its own message: the rows are the
    content, and a tally of levels would erase every line. The cut keeps them."""
    monkeypatch.setenv("PROXIMO_RAW_MAX_BYTES", "2048")
    rows = [{"id": f"l{i}", "level": "ERROR" if i % 20 == 0 else "INFO", "line": f"message {i} " + "x" * 20}
            for i in range(300)]
    out, _ = _read(monkeypatch, config, rows)
    assert "summarized" not in out and all("line" in r for r in out["data"])


def test_a_corrupt_snapshot_is_a_refusal_and_a_bad_day_file_is_skipped(monkeypatch, config):
    clock = [1_000_000.0]
    monkeypatch.setattr(store, "_now", lambda: clock[0])
    _read(monkeypatch, config, _guests(2))
    clock[0] += 90000
    _read(monkeypatch, config, _guests(3))
    d = os.path.join(_store_dir(config), store.key("pve", config.base_url, "/cluster/resources", {}))
    days = sorted(f for f in os.listdir(d) if f != "latest.json.gz")
    with open(os.path.join(d, days[0]), "wb") as f:
        f.write(b"garbage, not a gzip file")
    out, _ = _read(monkeypatch, config, None, since="1h")          # the bad day is skipped, not fatal
    assert out["source"] == "store"
    with open(os.path.join(d, "latest.json.gz"), "wb") as f:
        f.write(b"garbage")
    with pytest.raises(ProximoError, match="unreadable"):
        _read(monkeypatch, config, None, since="1h")


def test_a_symlink_planted_at_the_key_is_never_written_through(monkeypatch, config, tmp_path):
    """The key is computable from public facts. A symlink planted there must not carry estate
    inventory into a directory the door did not make owner-only."""
    elsewhere = tmp_path / "open"
    elsewhere.mkdir(mode=0o755)
    base = _store_dir(config)
    os.makedirs(base, mode=0o700)
    os.symlink(elsewhere, os.path.join(base, store.key("pve", config.base_url, "/cluster/resources", {})))
    out, _ = _read(monkeypatch, config, _guests(3))
    assert out["total"] == 3                     # the read is served; the convenience is skipped
    assert os.listdir(elsewhere) == []


def test_a_kept_read_withholds_what_the_rows_own_line_drops(monkeypatch, config):
    """The engine snapshots a list read for `since=`, withholding by the row's
    rule, so the store does not keep `keys` raw. The control first:
    the record lands (a keep that swallows everything would pass an absence check)."""
    import gzip
    row = engine.resolve("pve", "GET", "/access/users")
    assert "keys" in row.secret[0]
    w = _Wire([{"userid": "root@pam", "keys": "a-second-factor-secret", "enable": True}])
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    engine.execute(row, {}, config=config, ledger_config=config, path="/access/users")
    kept = [os.path.join(d, "latest.json.gz") for d, _, fs in os.walk(_store_dir(config)) if "latest.json.gz" in fs]
    assert len(kept) == 1
    with gzip.open(kept[0]) as f:
        assert json.load(f)["rows"] == [{"userid": "root@pam", "enable": True}]


@pytest.mark.parametrize("age, old", [(3599, False), (3600, True)])
def test_since_calls_a_snapshot_old_at_exactly_an_hour(monkeypatch, config, age, old):
    clock = [1_000_000.0]
    monkeypatch.setattr(store, "_now", lambda: clock[0])
    _read(monkeypatch, config, _guests(2))
    clock[0] += age
    out, _ = _read(monkeypatch, config, None, since="24h")
    assert ("h old" in out.get("note", "")) is old, out.get("note")
