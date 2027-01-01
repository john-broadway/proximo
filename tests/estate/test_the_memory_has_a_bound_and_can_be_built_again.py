"""The file and each answer have a bound, two remotes never mix, and the file is derived: it can go."""
from __future__ import annotations

import contextlib
import json
import os
import pathlib
import sqlite3

import pytest

from estate_memory_remote import LISTS, OTHER_URL, URL, _Config, _db, _feed, _feed_all, _read, _where, _Wire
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


# --- bounded, per remote, derived -----------------------------------------------------------

def test_the_file_is_bounded_and_says_what_it_dropped(config, monkeypatch):
    monkeypatch.setattr(memory, "MAX_ENTITIES", 50)
    clock = iter(range(1, 10_000))
    monkeypatch.setattr(memory, "_now", lambda: float(next(clock)))
    for i in range(80):
        memory.feed(config.ledger_log_path, "pve", URL, "/cluster/resources", {"type": "vm"}, {},
                    [{"type": "lxc", "vmid": 2000 + i, "node": "pve1", "name": "n" * 500, "status": "running"}],
                    source="pve:GET /cluster/resources", untrusted=True)
    with sqlite3.connect(_db(config)) as db:
        (n,) = db.execute("SELECT count(*) FROM entity").fetchone()
        (longest,) = db.execute("SELECT max(length(name)) FROM entity").fetchone()
    assert n == 50 and longest <= memory.TEXT
    assert memory.status(config.ledger_log_path)["evicted"] == 30
    assert _where(config, "2079")["found"] is True and _where(config, "2000")["found"] is False   # oldest go first


def test_a_read_over_the_row_cap_is_not_kept(config, monkeypatch):
    monkeypatch.setattr(memory, "MAX_ROWS", 10)
    rows = [{"type": "lxc", "vmid": 3000 + i, "node": "pve1", "status": "running"} for i in range(11)]
    memory.feed(config.ledger_log_path, "pve", URL, "/cluster/resources", {}, {}, rows,
                source="pve:GET /cluster/resources", untrusted=True)
    assert _where(config, "3000")["found"] is False
    assert memory.status(config.ledger_log_path)["skipped"] == 1


def test_two_remotes_behind_one_ledger_never_mix(config, vendor):
    """Both remotes FED, then each asked for the other's guest. With the second one never fed,
    `where` answers empty before any entity query runs, and the test cannot see a filter that is not there."""
    _read(config, "/cluster/resources")
    memory.feed(config.ledger_log_path, "pve", OTHER_URL, "/cluster/resources", {}, {},
                [{"type": "lxc", "vmid": 777, "node": "pve9", "status": "running"}], source="s", untrusted=False)
    assert _where(config, "105")["found"] is True and _where(config, "777")["found"] is False
    assert memory.where(config.ledger_log_path, "pve", OTHER_URL, "777")["found"] is True
    assert memory.where(config.ledger_log_path, "pve", OTHER_URL, "105")["found"] is False


def test_deleting_the_file_loses_convenience_never_proof(config, vendor):
    _feed_all(config)
    os.unlink(_db(config))
    from proximo.core.ledger_open import open_ledger
    assert open_ledger(config).verify().ok
    assert _where(config, "105")["found"] is False
    _read(config, "/cluster/resources")
    assert _where(config, "105")["found"] is True


#: What Proximo 0.59.0 made (its format is 3): one guest, one relation, and one thing that was gone.
OLD_FILE = pathlib.Path(__file__).parents[1] / "data" / "memory_0_59_0.sql"


def _put_old_file(config, more=""):
    os.close(os.open(_db(config), os.O_CREAT | os.O_EXCL, 0o600))
    with contextlib.closing(sqlite3.connect(_db(config))) as db:
        db.executescript(OLD_FILE.read_text() + more)


def _tables(config):
    with contextlib.closing(sqlite3.connect(_db(config))) as db:
        return {n for (n,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}


@pytest.mark.parametrize("more", ["", "PRAGMA user_version=2; CREATE TABLE words_content (x);"])
def test_a_file_of_an_older_proximo_is_emptied_and_used(config, vendor, more):
    _put_old_file(config, more)
    assert _where(config, "old-guest", receipt=False)["codes"] == ["memory_empty", "absent_is_not_proof"]
    assert _tables(config) == {"entity", "sighting", "meta"}
    _feed_all(config)
    assert _where(config, "web", receipt=False)["found"] is True and _where(config, "old-guest")["found"] is False
    flags = []
    assert memory.station(config, flags)["file"] == "present" and flags == []


@pytest.mark.parametrize("make", ["CREATE TABLE accounts (x); INSERT INTO accounts VALUES (1)",
                                  "PRAGMA user_version=1; CREATE TABLE accounts (x); INSERT INTO accounts VALUES (1)"])
def test_a_database_that_the_memory_did_not_make_is_refused_and_keeps_its_data(config, vendor, make):
    os.close(os.open(_db(config), os.O_CREAT | os.O_EXCL, 0o600))
    with contextlib.closing(sqlite3.connect(_db(config))) as db:
        db.executescript(make)
    with pytest.raises(memory.Unusable, match="did not make"):
        _where(config, "105")
    with contextlib.closing(sqlite3.connect(_db(config))) as db:
        assert db.execute("SELECT x FROM accounts").fetchall() == [(1,)]
    assert memory.status(config.ledger_log_path)["file"] == "refused"


def test_doctor_reports_memory_state_and_never_a_path(config, vendor):
    _feed_all(config)
    flags = []
    section = memory.station(config, flags)
    assert section["on"] is True and section["entities"] >= 8 and flags == []
    assert os.path.dirname(config.ledger_log_path) not in json.dumps(section)


# --- latency: from the file, a few statements and a bounded scan on a 100-guest file -------------------------------

def test_each_verb_answers_a_hundred_guest_file_fast(config, monkeypatch):
    rows = [{"type": "node", "node": "pve1", "status": "online"},
            {"type": "storage", "storage": "local", "node": "pve1", "status": "available"}]
    rows += [{"type": "lxc" if i % 2 else "qemu", "vmid": 100 + i, "node": "pve1", "name": f"g{i}",
              "status": "running", "tags": "prod"} for i in range(100)]
    memory.feed(config.ledger_log_path, "pve", URL, "/cluster/resources", {}, {}, rows,
                source="pve:GET /cluster/resources", untrusted=False)
    for i in range(100):
        kind = "lxc" if i % 2 else "qemu"
        memory.feed(config.ledger_log_path, "pve", URL, f"/nodes/{{node}}/{kind}/{{vmid}}/pending",
                    {"node": "pve1", "vmid": str(100 + i)}, {},
                    [{"key": "rootfs" if kind == "lxc" else "scsi0", "value": f"local:{100 + i}/vm-{100 + i}-disk-0"},
                     {"key": "net0", "value": "bridge=vmbr0"}],
                    source="pve:GET /nodes/{node}/lxc/{vmid}/pending", untrusted=False)
    # Not the time: a slow computer changes a clock and no count. A question for each guest is more statements, and
    # a read of each thing for each guest is more steps of SQLite. The limits are two times a measured count,
    # so only a different way to answer passes them.
    steps, statements = [0], []

    def step() -> int:
        steps[0] += 1
        return 0

    class Counted(sqlite3.Connection):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self.set_progress_handler(step, 1)
            self.set_trace_callback(statements.append)
    real = sqlite3.connect
    monkeypatch.setattr(sqlite3, "connect", lambda *a, **k: real(*a, factory=Counted, **k))
    for verb, most_steps, most_statements, answer in (
            ("where", 2_100, 8, lambda: _where(config, "150")),
            ("uses", 7_600, 14, lambda: memory.uses(config.ledger_log_path, "pve", URL, "local"))):
        steps[0] = 0
        statements.clear()
        answer()
        assert steps[0] <= most_steps and len(statements) <= most_statements, (verb, steps[0], len(statements))


def test_memory_holds_the_vendors_whole_answer(config, vendor, monkeypatch):
    """The hook gets the whole answer of the vendor, and so does the caller, with `PROXIMO_RAW_MAX_BYTES` set."""
    monkeypatch.setenv("PROXIMO_RAW_MAX_BYTES", "2048")
    vendor.bodies["/cluster/resources"] = [{"type": "lxc", "vmid": 1000 + i, "node": "pve1", "status": "running"}
                                           for i in range(300)]
    out = _read(config, "/cluster/resources")
    assert out["data"] == vendor.bodies["/cluster/resources"]  # the caller got the rows, whole
    assert _where(config, "1299")["found"] is True


# --- bounded, measured on the final bytes -----------------------------------------------------------


def test_a_storage_listed_on_300_nodes_is_one_match(config, monkeypatch):
    """A storage that is listed on 300 nodes answers as one match with a path, and what memory keeps of it is
    within its bound. A guest with a long name and long tags is one match, with its name whole."""
    rows = [{"type": "storage", "storage": "wide", "node": f"n{k:03d}", "status": "available" if k else "unknown"}
            for k in range(300)]
    _feed(config, "/cluster/resources", rows)
    with sqlite3.connect(_db(config)) as db:
        (st, node) = db.execute("SELECT length(status), length(node) FROM entity WHERE key='wide'").fetchone()
    assert st <= memory.TEXT and node <= memory.TEXT
    out = _where(config, "wide")
    assert out["found"] is True and len(out["matches"]) == 1 and out["paths"]
    _feed(config, "/cluster/resources", [{"type": "lxc", "vmid": 909, "node": "pve1", "name": "x" * 119,
                                      "status": "running", "tags": "y" * 119}])
    out = _where(config, "909")
    assert out["found"] is True and len(out["matches"]) == 1 and out["matches"][0]["name"] == "x" * 119


def test_the_answer_never_grows_with_the_callers_words(config, vendor):
    _read(config, "/cluster/resources")
    small, big = _where(config, "nope"), _where(config, "nope" * 2000)
    assert len(json.dumps(big)) == len(json.dumps(small))


def test_a_wildcard_is_a_letter_and_a_prefix_is_no_name(config, vendor):
    _feed_all(config)
    for words in ("%", "_", "we", "w%", "WEB", "container web", "prod"):
        out = _where(config, words, receipt=False)
        assert out["found"] is False and out["next"] == ["GET /cluster/resources"], words


def test_a_read_of_exactly_the_row_cap_is_kept(config, monkeypatch):
    monkeypatch.setattr(memory, "MAX_ROWS", 3)
    _feed(config, "/cluster/resources", [{"type": "lxc", "vmid": 1 + i, "node": "pve1"} for i in range(3)])
    assert _where(config, "3")["found"] is True


def test_a_remote_never_fed_answers_with_no_age_beside_one_that_was(config, vendor):
    _read(config, "/cluster/resources")
    out = memory.where(config.ledger_log_path, "pve", OTHER_URL, "105")
    assert out["as_of"] is None and "memory_empty" in out["codes"]


def test_a_vendor_id_longer_than_text_is_not_kept(config):
    """Bounded means the key too: a 5,000-character volid is not kept, and status counts it. Two cut ids can be
    one, so the row is left out and not made shorter."""
    volid = "nas:backup/" + "v" * 5000
    _feed(config, "/nodes/{node}/storage/{storage}/content",
          [{"volid": volid, "content": "backup", "vmid": 105},
           {"volid": "nas:backup/vzdump-lxc-105-2026_10_27-01_00_00.tar.zst", "content": "backup", "vmid": 105}],
          bound={"node": "pve1", "storage": "nas"})
    with sqlite3.connect(_db(config)) as db:
        (longest,) = db.execute("SELECT max(length(key)) FROM entity").fetchone()
        (kept,) = db.execute("SELECT count(*) FROM entity WHERE kind='backup'").fetchone()
    assert longest <= memory.TEXT and kept == 1
    assert memory.status(config.ledger_log_path)["skipped_ids"] == 1
    assert _where(config, "nas:backup/vzdump-lxc-105-2026_10_27-01_00_00.tar.zst")["found"] is True


def test_a_schema_rebuild_leaves_no_old_guest_text_in_the_file(config, vendor):
    _feed_all(config)
    db = sqlite3.connect(_db(config))
    db.execute("PRAGMA secure_delete=OFF")        # a v2 written by a build without SECURE_DELETE (this one has it)
    db.execute("CREATE TABLE old_words (t)")
    db.executemany("INSERT INTO old_words VALUES (?)", [("ZZSECRETNAMEZZ" * 40,)] * 50)
    db.commit()
    db.execute("DELETE FROM old_words")           # freed pages that still hold the text: only VACUUM clears them
    db.executemany("INSERT INTO old_words VALUES (?)", [("x",)])
    db.execute("PRAGMA user_version = 2")
    db.commit()
    db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()
    db.close()
    with open(_db(config), "rb") as fh:
        assert b"ZZSECRET" in fh.read(), "the plant must be on disk before the rebuild"
    _where(config, "web", receipt=False)                         # the open rebuilds it
    raw = b""
    for suffix in ("", "-wal"):
        try:
            with open(_db(config) + suffix, "rb") as fh:
                raw += fh.read()
        except FileNotFoundError:
            pass
    assert b"ZZSECRET" not in raw


def test_a_file_from_a_newer_proximo_is_refused_never_wiped(config, vendor):
    _feed_all(config)
    with sqlite3.connect(_db(config)) as db:
        db.execute("PRAGMA user_version = 99")
    with pytest.raises(memory.Unusable, match="newer"):
        _where(config, "web", receipt=False)
    with sqlite3.connect(_db(config)) as db:
        (n,) = db.execute("SELECT count(*) FROM entity").fetchone()
        (v,) = db.execute("PRAGMA user_version").fetchone()
    assert n > 0 and v == 99
