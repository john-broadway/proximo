"""Memory is on by default, off creates nothing, and the file is judged before sqlite opens it."""
from __future__ import annotations

import os
import sqlite3
import stat

import pytest

from estate_memory_remote import LISTS, RESOURCES, URL, _Config, _db, _feed, _feed_all, _read, _where, _Wire
from proximo.core import engine, safety_net
from proximo.doctor import doctor
from proximo.errors import ProximoError
from proximo.estate import memory, memory_file
from proximo.operator import settings


@pytest.fixture
def config(tmp_path):
    return _Config("pve", URL, "/dev/null", ledger_log_path=str(tmp_path / "audit.log"))


@pytest.fixture
def vendor(monkeypatch):
    w = _Wire(LISTS)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    return w


def _plain(p):
    """The file a `sqlite3.connect` argument names: memory opens by URI (`file:<path>?mode=rw&nofollow=1`),
    so a hook that matches the bare path never fires."""
    from urllib.parse import unquote
    name = str(p)
    return unquote(name[5:].split("?")[0]) if name.startswith("file:") else name


# --- on by default, off creates nothing, owner-only before sqlite opens it ------------------------

def test_memory_is_on_by_default_and_a_read_feeds_it(config, vendor):
    assert memory.enabled()
    _read(config, "/cluster/resources")
    assert os.path.isfile(_db(config))
    assert os.path.dirname(_db(config)) == os.path.dirname(config.ledger_log_path)   # beside the ledger


@pytest.mark.parametrize("off", ["off", "0", "false", "no", "OFF"])
def test_memory_off_creates_nothing(config, vendor, monkeypatch, off):
    monkeypatch.setenv("PROXIMO_MEMORY", off)
    assert not memory.enabled()
    _read(config, "/cluster/resources")
    assert not any(f.startswith("memory") for f in os.listdir(os.path.dirname(config.ledger_log_path)))
    with pytest.raises(ProximoError, match="PROXIMO_MEMORY"):
        _where(config, "105")


def test_the_file_is_owner_only_before_sqlite_opens_it(config, vendor, monkeypatch):
    seen = []
    real = sqlite3.connect

    def connect(p, *a, **k):
        if _plain(p).endswith("memory.db"):
            st = os.lstat(_plain(p))
            seen.append((stat.S_ISREG(st.st_mode), stat.S_IMODE(st.st_mode)))
        return real(p, *a, **k)
    monkeypatch.setattr(sqlite3, "connect", connect)
    _feed_all(config)
    assert seen and all(s == (True, 0o600) for s in seen)
    d = os.path.dirname(_db(config))
    files = [f for f in os.listdir(d) if f.startswith("memory.db")]
    assert files and all(stat.S_IMODE(os.stat(os.path.join(d, f)).st_mode) == 0o600 for f in files)


def test_a_symlink_at_the_file_is_refused_and_the_read_still_answers(config, vendor, tmp_path):
    aim = tmp_path / "elsewhere.db"
    os.symlink(aim, _db(config))
    out = _read(config, "/cluster/resources")
    assert out["total"] == len(RESOURCES)            # the read is served
    assert not aim.exists()                          # nothing was created where the link points
    with pytest.raises(ProximoError, match="symlink"):
        _where(config, "105")


def test_a_file_another_user_can_read_is_refused(config, vendor):
    _read(config, "/cluster/resources")
    os.chmod(_db(config), 0o644)
    with pytest.raises(ProximoError, match="group/other"):
        _where(config, "105")
    assert stat.S_IMODE(os.stat(_db(config)).st_mode) == 0o644   # refused, never quietly tightened


def test_a_file_another_owner_holds_is_refused(config, vendor, monkeypatch):
    _read(config, "/cluster/resources")
    monkeypatch.setattr(memory_file, "_euid", lambda: os.stat(_db(config)).st_uid + 1)
    with pytest.raises(ProximoError, match="owned by another user"):
        _where(config, "105")


def test_a_memory_failure_never_fails_the_read_that_fed_it(config, vendor, monkeypatch):
    def boom(*a, **k):
        raise sqlite3.OperationalError("disk I/O error")
    monkeypatch.setattr(memory, "feed", boom)
    out = _read(config, "/cluster/resources")
    assert out["total"] == len(RESOURCES)


def test_a_read_of_the_core_for_a_safety_snapshot_keeps_nothing(config, vendor):
    """The same read with no `judging` is the control: it is kept."""
    row = engine.resolve("pve", "GET", "/cluster/resources")
    engine.execute(row, {}, config=config, ledger_config=config, judging=safety_net.JUDGING)
    assert not os.path.exists(_db(config))
    engine.execute(row, {}, config=config, ledger_config=config)
    assert _where(config, "105")["found"] is True


def test_the_store_off_does_not_switch_memory_off(config, vendor, monkeypatch):
    monkeypatch.setenv("PROXIMO_STORE", "off")
    _read(config, "/cluster/resources")
    assert _where(config, "105")["found"] is True


@pytest.mark.parametrize("side", ["-wal", "-shm", "-journal"])
def test_a_symlinked_sidecar_is_refused(config, vendor, tmp_path, side):
    _read(config, "/cluster/resources")
    for s in ("-wal", "-shm"):
        if os.path.exists(_db(config) + s):
            os.unlink(_db(config) + s)
    os.symlink(tmp_path / "aim", _db(config) + side)
    with pytest.raises(memory.Unusable, match="symlink"):
        _where(config, "105")


def test_a_group_readable_file_is_refused(config, vendor):
    _read(config, "/cluster/resources")
    os.chmod(_db(config), 0o640)
    with pytest.raises(memory.Unusable, match="group/other"):
        _where(config, "105")


def test_the_create_follows_no_link_planted_after_the_check(config, monkeypatch, tmp_path):
    aim = tmp_path / "aim.db"
    os.symlink(aim, _db(config))
    monkeypatch.setattr(memory_file, "_is_link", lambda p: False)       # the link lands after the check
    with pytest.raises(memory.Unusable):
        _feed(config, "/storage", [{"storage": "local"}])
    assert not aim.exists()


def test_a_replaced_file_is_reopened(config, vendor, tmp_path):
    _read(config, "/cluster/resources")
    assert _where(config, "105")["found"] is True
    other = tmp_path / "other"
    other.mkdir()
    memory.feed(str(other / "audit.log"), "pve", URL, "/storage", {}, {}, [{"storage": "only-here", "type": "dir"}],
                source="s", untrusted=False)
    _read(config, "/cluster/resources")
    os.replace(other / "memory.db", _db(config))
    for s in ("-wal", "-shm"):
        if os.path.exists(_db(config) + s):
            os.unlink(_db(config) + s)
    assert _where(config, "only-here")["found"] is True and _where(config, "105")["found"] is False


# --- the file sqlite opened is the file that was judged -----------------------------------------

def test_a_swap_between_the_check_and_the_open_is_refused(config, vendor, monkeypatch, tmp_path):
    _read(config, "/cluster/resources")
    aim = tmp_path / "attacker.db"
    real = sqlite3.connect

    def racing(p, *a, **k):
        if _plain(p).endswith("memory.db") and not aim.exists():
            os.rename(_plain(p), str(aim))
            os.symlink(aim, _plain(p))
        return real(p, *a, **k)
    monkeypatch.setattr(sqlite3, "connect", racing)
    with pytest.raises(memory.Unusable, match="changed|could not be opened"):   # nofollow refuses it first
        _where(config, "105")


def test_a_hard_link_at_the_file_is_refused(config, vendor, tmp_path):
    _read(config, "/cluster/resources")
    os.link(_db(config), tmp_path / "second-name.db")
    with pytest.raises(memory.Unusable, match="hard link"):
        _where(config, "105")


# --- defaults, the path, receipts ----------------------------------------------------------------

@pytest.mark.parametrize("word", ["disable", "maybe", "2"])
def test_an_unrecognised_memory_setting_reads_as_off_and_doctor_names_it(config, vendor, monkeypatch, word):
    monkeypatch.setenv("PROXIMO_MEMORY", word)
    assert not memory.enabled()
    _read(config, "/cluster/resources")
    assert not os.path.exists(_db(config))
    flags = []
    memory.station(config, flags)
    assert any(f.startswith("PROXIMO_MEMORY is set to a word") for f in flags)
    assert not any(f.startswith(doctor._ADVISORY) for f in flags)


def test_memory_path_moves_the_file_under_the_same_rules(config, vendor, monkeypatch, tmp_path):
    there = tmp_path / "elsewhere" / "estate.db"
    monkeypatch.setenv("PROXIMO_MEMORY_PATH", str(there))
    _read(config, "/cluster/resources")
    beside_the_ledger = os.path.join(os.path.dirname(config.ledger_log_path),
                                     settings.MEMORY_FILE)   # the default, spelled out:
    assert there.is_file() and stat.S_IMODE(there.stat().st_mode) == 0o600
    assert not os.path.exists(beside_the_ledger)       # `_db(config)` reads the env too, so it IS `there` here
    assert _where(config, "105")["found"] is True
    there.unlink()
    os.symlink(tmp_path / "aim", there)
    with pytest.raises(memory.Unusable, match="symlink"):
        _where(config, "105")


def test_a_swap_to_a_dangling_link_creates_nothing_at_its_target(config, vendor, monkeypatch, tmp_path):
    """The open never creates. `_guard` made the file with O_EXCL, so a connect that could create would
    only ever create at an attacker's target. It would leave an empty 0644 file there, before the refusal."""
    _read(config, "/cluster/resources")
    aim = tmp_path / "nowhere.db"
    real = sqlite3.connect

    def racing(p, *a, **k):
        name = _plain(p)
        if name.endswith("memory.db") and not os.path.islink(name):
            os.unlink(name)
            os.symlink(aim, name)
        return real(p, *a, **k)
    monkeypatch.setattr(sqlite3, "connect", racing)
    with pytest.raises(memory.Unusable):
        _where(config, "105")
    assert not aim.exists()


def test_a_zero_byte_file_memory_did_not_make_is_refused(config, vendor, monkeypatch, tmp_path):
    """PROXIMO_MEMORY_PATH at an empty 0600 file memory did not create (a ledger not yet written, a
    mistake): sqlite would silently make it a database. Refused, named by doctor, never written."""
    f = tmp_path / "empty.log"
    f.touch(mode=0o600)
    monkeypatch.setenv("PROXIMO_MEMORY_PATH", str(f))
    out = _read(config, "/cluster/resources")
    assert out["total"] == len(RESOURCES)
    assert f.stat().st_size == 0 and not (tmp_path / "empty.log-wal").exists()
    with pytest.raises(memory.Unusable, match="did not create"):
        _where(config, "105")
    assert memory.status(config.ledger_log_path)["file"] == "refused"
