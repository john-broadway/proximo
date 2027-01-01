"""An answer built from guest text marks the session, stands in the fence and has its receipt."""
from __future__ import annotations

import json
import os
import sqlite3

import pytest

from estate_memory_remote import LISTS, PENDING, URL, _Config, _db, _feed_all, _read, _where, _Wire
from proximo.core import engine, gates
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


# --- taint survives storage -----------------------------------------------------------------------

def test_an_answer_built_from_guest_text_marks_the_session(config, vendor, monkeypatch):
    _read(config, "/cluster/resources")                      # tracking off: fed, nothing marked
    ledger_dir = os.path.dirname(config.ledger_log_path)
    monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")
    assert not gates.is_tainted(ledger_dir)
    out = _where(config, "web")
    assert out["untrusted"] is True
    assert gates.is_tainted(ledger_dir)


def test_an_answer_from_trusted_reads_alone_marks_nothing(config, vendor, monkeypatch):
    """The control: `/storage` is not an untrusted path, so its rows carry no mark."""
    _read(config, "/storage")
    ledger_dir = os.path.dirname(config.ledger_log_path)
    monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")
    out = _where(config, "nas")
    assert out["found"] is True and "untrusted" not in out
    assert not gates.is_tainted(ledger_dir)


def test_the_untrusted_mark_is_in_the_file(config, vendor):
    _read(config, "/cluster/resources")
    with sqlite3.connect(_db(config)) as db:
        marks = dict(db.execute("SELECT key, untrusted FROM entity WHERE kind='lxc'"))
    assert marks == {"105": 1}


def test_a_marker_that_cannot_be_written_refuses_the_answer(config, vendor, monkeypatch):
    _read(config, "/cluster/resources")
    monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")

    def cannot(*a, **k):
        raise OSError("read-only")
    monkeypatch.setattr(gates, "mark_tainted", cannot)
    with pytest.raises(ProximoError, match="taint marker"):
        _where(config, "web")


def test_a_fenced_answer_wraps_the_guest_text(config, vendor, monkeypatch):
    _read(config, "/cluster/resources")
    monkeypatch.setenv("PROXIMO_TAINT_FENCE", "1")
    out = _where(config, "web")
    assert out["matches"]["proximo_untrusted"] is True and "web" in out["matches"]["data"]


def test_the_seam_keeps_its_paths_outside_the_fence(config, vendor, monkeypatch):
    """Find runs with the fence on; the paths carry vendor ids only, so they stay readable."""
    _read(config, "/cluster/resources")
    monkeypatch.setenv("PROXIMO_TAINT_FENCE", "1")
    out = memory.resolve("lxc web", product="pve", url=URL, ledger_path=config.ledger_log_path)
    assert out["paths"][0] == "GET /nodes/pve1/lxc/105/status/current"
    assert out["matches"]["proximo_untrusted"] is True


# --- the mark stays, and each verb carries it --------------------------------------------------------

def test_a_trusted_read_never_clears_the_untrusted_mark_or_its_source(config, vendor):
    _read(config, "/cluster/resources")                    # untrusted: storage rows ride it
    _read(config, "/storage")                               # trusted, the same storage
    with sqlite3.connect(_db(config)) as db:
        assert db.execute("SELECT untrusted, source FROM entity WHERE kind='storage' AND key='local'").fetchone() \
            == (1, "pve:GET /cluster/resources")


def test_uses_marks_the_session(config, vendor, monkeypatch):
    from proximo.core import gates as sp
    monkeypatch.setattr(memory, "_now", lambda: 1_000_000.0)
    _feed_all(config)
    ledger_dir = os.path.dirname(config.ledger_log_path)
    monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")
    assert memory.uses(config.ledger_log_path, "pve", URL, "local")["untrusted"] is True and sp.is_tainted(ledger_dir)


def test_memory_is_fed_the_withheld_answer(config, vendor, monkeypatch):
    vendor.bodies["/nodes/pve1/qemu/100/pending"] = PENDING["/nodes/pve1/qemu/100/pending"] + [
        {"key": "cipassword", "value": "hunter2-secret"}]
    got = []
    monkeypatch.setattr(memory, "feed", lambda *a, **k: got.append(a[6]))
    _read(config, "/nodes/pve1/qemu/100/pending")
    assert "hunter2-secret" not in json.dumps(got) and "[withheld]" in json.dumps(got)


def test_a_memory_answer_is_a_receipted_recall(config, vendor):
    from proximo.core.ledger_open import open_ledger
    _read(config, "/cluster/resources")
    _where(config, "105")
    memory.uses(config.ledger_log_path, "pve", URL, "local")
    rows = [json.loads(x) for x in open(config.ledger_log_path, encoding="utf-8") if x.strip()]
    recalls = [r for r in rows if r.get("action") == "recall"]
    assert [r["detail"]["verb"] for r in recalls] == ["where", "uses"]
    assert all(r["detail"]["source"] == "memory" for r in recalls)
    assert recalls[0]["detail"]["verdict"] == "found" and recalls[0]["detail"]["untrusted"] is True
    assert open_ledger(config).verify().ok
