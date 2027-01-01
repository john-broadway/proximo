"""THE OFF-HOST ANCHOR: the ledger's head is published where this host cannot rewrite it, and read back.

The hash chain catches an edited, inserted, reordered or removed interior row. A cut or wiped TAIL
leaves a chain that verifies clean on its own; only a head pinned somewhere the writer cannot reach
sees it. The anchor makes that pin without a person (`expected_head` is the manual one). The rules here:

- The anchor is opt-in by env.
- A publish never fails the write.
- A read-back refuses when it cannot prove.
- No answer holds a path or a secret.
- A pin only ever moves FORWARD along a chain that still holds it. A cut tail followed by one honest
  write must not re-pin the anchor to the cut chain.
"""
from __future__ import annotations

import json
import os
import time
import tracemalloc

import pytest

from proximo.core import anchor
from proximo.core import tools as door
from proximo.core.ledger import LedgerConfig
from proximo.core.ledger_open import open_ledger
from proximo.doctor import doctor

MARK = "zq9x-anchor-marker"          # rides in every path and secret an answer must never print


@pytest.fixture
def folder(monkeypatch, tmp_path, estate):
    """No sites file: the doctor of these tests reads the ledger and the anchor. It reads no
    remote, because a read of one is a ledger row, and a row moves the pin."""
    estate.none()
    for var in list(os.environ):
        if var.startswith("PROXIMO_LEDGER_ANCHOR"):
            monkeypatch.delenv(var)
    monkeypatch.delenv("PROXIMO_LEDGER_EXPECTED_HEAD", raising=False)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    return tmp_path


@pytest.fixture
def pin_file(folder, monkeypatch):
    out = folder / f"{MARK}-offbox"
    out.mkdir()
    path = out / "head.json"
    monkeypatch.setenv("PROXIMO_LEDGER_ANCHOR_SINK", "file")
    monkeypatch.setenv("PROXIMO_LEDGER_ANCHOR_FILE_PATH", str(path))
    monkeypatch.setenv("PROXIMO_LEDGER_ANCHOR_INTERVAL", "0")           # every write, unless a test says
    return path


def _ledger():
    return open_ledger(LedgerConfig.from_environment())


def _row(led, n=0):
    return led.record("row", path=f"/x/{n}", change=False, outcome="ok", detail={})


def _pinned(path):
    return json.loads(path.read_text())


def _log():
    return open(os.environ["PROXIMO_LEDGER_LOG"], encoding="utf-8").read()


def _cut(rows_kept):
    lines = _log().splitlines(keepends=True)
    open(os.environ["PROXIMO_LEDGER_LOG"], "w", encoding="utf-8").writelines(lines[:rows_kept])


# --- inert unless asked --------------------------------------------------------------------------

def test_unset_is_inert_nothing_published_nothing_read(folder, monkeypatch, tmp_path):
    """No sink, no anchor: other anchor variables alone switch nothing on, and a sink that would
    explode if touched is never touched."""
    stray = tmp_path / "stray.json"
    monkeypatch.setenv("PROXIMO_LEDGER_ANCHOR_FILE_PATH", str(stray))
    monkeypatch.setenv("PROXIMO_LEDGER_ANCHOR_INTERVAL", "0")
    assert anchor.from_environment() is None
    led = _ledger()
    _row(led)
    assert not stray.exists()
    out = door.ledger_verify()
    assert out["ok"] is True and "anchor" not in out
    assert doctor.run()["pillars"]["PROVE"]["anchor"]["state"] == "absent"
    monkeypatch.setenv("PROXIMO_LEDGER_ANCHOR_SINK", "none")
    assert anchor.from_environment() is None


# --- publish -------------------------------------------------------------------------------------

def test_a_write_publishes_the_head_and_no_path(pin_file):
    led = _ledger()
    _row(led)
    pin = _pinned(pin_file)
    assert pin["head"] == led.head()
    assert pin["entries"] >= 1 and isinstance(pin["at"], int)
    assert MARK not in pin_file.read_text() and os.environ["PROXIMO_LEDGER_LOG"] not in pin_file.read_text()
    _row(led, 1)
    assert _pinned(pin_file)["head"] == led.head()


def test_publishing_is_rate_limited_and_shared_between_processes(pin_file, monkeypatch):
    """Two things limit the rate. One is a small state file beside the ledger, so a new process knows
    the last attempt with no network round trip. The other is the age of the pin itself, which shows
    another host's publish."""
    monkeypatch.setenv("PROXIMO_LEDGER_ANCHOR_INTERVAL", "300")
    clock = [1_000_000.0]
    monkeypatch.setattr(anchor, "_clock", lambda: clock[0])
    fetches = []
    real = anchor.FileSink.fetch
    monkeypatch.setattr(anchor.FileSink, "fetch", lambda self: fetches.append(1) or real(self))
    led = _ledger()
    _row(led)
    first = _pinned(pin_file)
    n = len(fetches)
    _row(led, 1)
    _row(open_ledger(LedgerConfig.from_environment()), 2)               # "another process": a fresh ledger object
    assert _pinned(pin_file) == first and len(fetches) == n     # inside the window: no publish, NO fetch
    clock[0] += 301
    _row(led, 3)
    assert _pinned(pin_file)["head"] == led.head()              # the window passed: published
    second = _pinned(pin_file)
    os.unlink(anchor._state_path(os.environ["PROXIMO_LEDGER_LOG"]))   # state lost: the pin's own age speaks
    _row(led, 4)
    assert _pinned(pin_file) == second
    clock[0] += 301
    os.unlink(anchor._state_path(os.environ["PROXIMO_LEDGER_LOG"]))
    _row(led, 5)
    assert _pinned(pin_file)["head"] == led.head()
    assert _pinned(pin_file)["at"] == int(clock[0])


def test_a_publish_failure_never_fails_the_write_and_is_visible(pin_file):
    os.rmdir(pin_file.parent)                                  # the off-box mount is gone
    led = _ledger()
    entry = _row(led)                                          # the write that triggered the publish
    assert entry["entry_hash"] == led.head()                   # lands; the call that wrote the row is whole
    out = door.ledger_verify()
    assert out["ok"] is False and out["anchor"]["state"] == "unreachable"
    assert doctor.run()["pillars"]["PROVE"]["anchor"]["state"] == "unreachable"


def test_a_pin_that_is_not_moving_reads_stale_in_both_voices(pin_file, monkeypatch):
    clock = [1_000_000.0]
    monkeypatch.setattr(anchor, "_clock", lambda: clock[0])
    led = _ledger()
    _row(led)
    assert door.ledger_verify()["anchor"]["state"] == "present"
    monkeypatch.setenv("PROXIMO_LEDGER_ANCHOR_SINK", "file")
    saved = pin_file.read_text()
    _row(led, 1)                                               # publish works now ...
    pin_file.write_text(saved)                                 # ... but pretend it stopped: the pin lags
    clock[0] += 100_000
    out = door.ledger_verify()
    assert out["anchor"]["state"] == "stale" and out["anchor"]["behind"] >= 1
    assert out["ok"] is True and out["tail_verified"] is False  # held, but the tail past it is unwatched
    station = doctor.run()["pillars"]["PROVE"]["anchor"]
    assert station["state"] == "stale" and station["standing"] is False


# --- proximo_ledger_verify reads it back ------------------------------------------------------------------

def test_the_anchored_head_is_a_row_the_chain_must_still_hold(pin_file, monkeypatch):
    """The same semantics as the env pin (test_the_env_pin_is_a_row_the_chain_must_still_hold):
    later rows are fine; a cut below the pin, a wipe and a replaced file are not."""
    led = _ledger()
    _row(led, 100)
    _row(led)
    anchored = led.head()
    out = door.ledger_verify()
    assert out["ok"] is True and out["anchor"]["state"] == "present"
    assert out["tail_verified"] is True and out["anchor"]["head_is_chain_head"] is True
    assert "pinned" in out and out["pinned"] is None
    pin_file_text = pin_file.read_text()
    monkeypatch.setenv("PROXIMO_LEDGER_ANCHOR_INTERVAL", "99999")   # ordinary activity the pin does not follow
    _row(led, 1)
    _row(led, 2)
    out = door.ledger_verify()
    assert out["ok"] is True and out["anchor"]["state"] == "present"
    assert out["tail_verified"] is False                       # a held row says nothing of a row forged after it
    assert out["anchor"]["behind"] == 2 and pin_file.read_text() == pin_file_text
    _cut(1)                                                    # cut BELOW the pin
    out = door.ledger_verify()
    assert out["ok"] is False and out["anchor"]["state"] == "diverged" and "anchor" in out["reason"]
    assert out["tail_verified"] is False
    assert _pinned(pin_file)["head"] == anchored                # reading it back never moves it


def test_a_wiped_or_deleted_ledger_fails_against_the_anchor(pin_file):
    led = _ledger()
    _row(led)
    log = os.environ["PROXIMO_LEDGER_LOG"]
    open(log, "w").close()                                     # wiped
    assert door.ledger_verify()["ok"] is False
    os.unlink(log)                                             # deleted: not "nothing has been recorded"
    out = door.ledger_verify()
    assert out["ok"] is False and out["anchor"]["state"] == "diverged"


def test_a_replaced_file_fails(pin_file, tmp_path, monkeypatch):
    led = _ledger()
    _row(led)
    other = tmp_path / "other"
    other.mkdir()
    fresh = open_ledger(LedgerConfig(ledger_log_path=str(other / "audit.log")))
    _row(fresh)
    open(os.environ["PROXIMO_LEDGER_LOG"], "w").write((other / "audit.log").read_text())
    (tmp_path / "audit.key").write_bytes((other / "audit.key").read_bytes())
    assert door.ledger_verify()["ok"] is False


def test_an_unreadable_or_empty_anchor_is_refused_not_passed(pin_file):
    """Once set, anything that prevents PROVING reads as refused: a sink that cannot be read, one
    holding garbage, and one holding nothing after rows exist are all ok: False."""
    led = _ledger()
    _row(led)
    pin_file.write_text("not json at all")
    out = door.ledger_verify()
    assert out["ok"] is False and out["anchor"]["state"] == "unreachable"
    pin_file.write_text(json.dumps({"head": "nope", "at": 1, "entries": 1}))
    assert door.ledger_verify()["ok"] is False
    pin_file.write_text(json.dumps({"head": "0" * 64, "at": "x", "entries": 1}))
    assert door.ledger_verify()["ok"] is False                  # a field of the wrong shape is corruption
    pin_file.unlink()                                          # the pin was removed: nothing proves the tail
    out = door.ledger_verify()
    assert out["ok"] is False and out["anchor"]["state"] == "empty"
    assert doctor.run()["pillars"]["PROVE"]["anchor"]["state"] == "empty"


def test_the_argument_and_env_pins_still_work_beside_it(pin_file, monkeypatch):
    led = _ledger()
    _row(led)
    old = led.head()
    _row(led, 1)
    monkeypatch.setenv("PROXIMO_LEDGER_EXPECTED_HEAD", old)
    out = door.ledger_verify()
    assert out["ok"] is True and out["pinned"] == "env" and out["anchor"]["state"] == "present"
    out = door.ledger_verify(expected_head=old)                 # an exact old head is a head mismatch
    assert out["ok"] is False and "head mismatch" in out["reason"]


# --- anti-poisoning ------------------------------------------------------------------------------

def test_a_cut_chain_followed_by_an_honest_write_does_not_repin_the_anchor(pin_file):
    """If each write published the head, an attacker who cuts the tail could wait for the next
    legitimate row. The anchor would then vouch for the cut chain, for good. A pin moves only along
    a chain that still holds it."""
    led = _ledger()
    for i in range(3):
        _row(led, i)
    anchored = _pinned(pin_file)
    _cut(1)
    for i in range(10, 16):                                    # honest writes on the cut chain, outgrowing the pin
        _row(_ledger(), i)
    assert _pinned(pin_file) == anchored                       # NOT re-pinned
    out = door.ledger_verify()
    assert out["ok"] is False and out["anchor"]["state"] == "diverged"


def test_a_pin_never_moves_backward(pin_file):
    led = _ledger()
    for i in range(3):
        _row(led, i)
    newer = pin_file.read_text()
    pin_file.write_text(json.dumps({**json.loads(newer), "entries": 99}))   # a pin ahead of the chain
    bumped = pin_file.read_text()
    _row(led, 5)
    assert pin_file.read_text() == bumped


def test_a_corrupt_chain_is_never_published(pin_file):
    led = _ledger()
    _row(led)
    good = pin_file.read_text()
    lines = _log().splitlines(keepends=True)
    lines[0] = lines[0].replace('"outcome":"ok"', '"outcome":"OK"', 1)
    open(os.environ["PROXIMO_LEDGER_LOG"], "w", encoding="utf-8").writelines(lines)
    _row(led, 2)
    assert pin_file.read_text() == good


def test_a_torn_last_row_then_a_new_row_publishes_nothing_past_the_damage(pin_file, monkeypatch):
    """`_publish_if_due` never publishes the head of a damaged file. It reads the whole
    file through `verify_lines` and returns on not-ok. The ledger is torn BEFORE the anchor ever
    published (no pin yet). So the `held.ok` check is the only thing between the damage and the sink:
    the pin-not-behind check cannot stand in for it. The anchor then reads `empty` (never published), not ok."""
    path = os.environ["PROXIMO_LEDGER_LOG"]
    monkeypatch.delenv("PROXIMO_LEDGER_ANCHOR_SINK")            # the rows are written with no anchor set
    led = _ledger()
    for i in range(3):
        _row(led, i)
    data = open(path, "rb").read()
    open(path, "wb").write(data[:-40])                         # the last row cut short, no newline
    monkeypatch.setenv("PROXIMO_LEDGER_ANCHOR_SINK", "file")    # the anchor is on from here
    published: list[dict] = []
    real = anchor.FileSink.publish
    monkeypatch.setattr(anchor.FileSink, "publish", lambda self, pin: (published.append(pin), real(self, pin))[1])
    _row(_ledger(), 9)
    _row(_ledger(), 10)
    assert published == []                                     # nothing went to the sink
    assert not pin_file.exists()
    a = anchor.inspect_ledger(path, _ledger().key)
    assert a is not None and a["ok"] is False
    assert a["state"] == "empty"                               # nothing proven: the code's own word for it
    assert door.ledger_verify()["ok"] is False


@pytest.mark.timing
def test_the_rearm_row_waits_the_short_bound_for_a_held_lock_not_the_long_one(pin_file, monkeypatch):
    """The row that says "the anchor was (re)armed" is a publish's bookkeeping: a lock held forever must cost it
    the best-effort wait, not a minute on the write that triggered it."""
    import subprocess
    import sys

    from proximo.core import ledger as ledger_mod
    from proximo.errors import ProximoError
    led = _ledger()
    _row(led)
    pin_file.unlink()                                          # anchored before, the pin gone
    monkeypatch.setenv(anchor.ENV_REARM, "1")                  # the operator re-arms: the row-writing path
    monkeypatch.setattr(ledger_mod, "BEST_EFFORT_WAIT_SECONDS", 0.5)
    a = anchor.from_environment()
    assert a is not None and a.sink is not None
    holder = subprocess.Popen(  # noqa: S603 -- the test's own interpreter and a fixed script
        [sys.executable, "-I", "-c",
         "import fcntl,os,sys,time\n"
         "fd=os.open(sys.argv[1],os.O_RDWR|os.O_CREAT,0o600)\n"
         "fcntl.flock(fd,fcntl.LOCK_EX)\n"
         "print('held',flush=True)\n"
         "time.sleep(60)\n", os.environ["PROXIMO_LEDGER_LOG"] + ".lock"],
        stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout is not None and holder.stdout.readline().strip() == "held"
        t0 = time.monotonic()
        with pytest.raises(ProximoError):                      # the write path swallows it (after_write)
            a._publish_if_due(a.sink, led)
        assert time.monotonic() - t0 < 10
    finally:
        holder.kill()
        holder.wait()


# --- configuration -------------------------------------------------------------------------------

def test_misconfiguration_is_refused_and_never_fails_a_write(folder, monkeypatch):
    cases = [
        ({"PROXIMO_LEDGER_ANCHOR_SINK": "file"}, "PROXIMO_LEDGER_ANCHOR_FILE_PATH"),
        ({"PROXIMO_LEDGER_ANCHOR_SINK": "file", "PROXIMO_LEDGER_ANCHOR_FILE_PATH": "head.json"}, "absolute"),
        ({"PROXIMO_LEDGER_ANCHOR_SINK": "syslog"}, "(file)"),
        ({"PROXIMO_LEDGER_ANCHOR_SINK": "journal"}, "(file)"),
        ({"PROXIMO_LEDGER_ANCHOR_SINK": "file", "PROXIMO_LEDGER_ANCHOR_FILE_PATH": "/x",
          "PROXIMO_LEDGER_ANCHOR_INTERVAL": "soon"}, "PROXIMO_LEDGER_ANCHOR_INTERVAL"),
        ({"PROXIMO_LEDGER_ANCHOR_SINK": "http"}, "(file)"),
    ]
    for env, names in cases:
        for k in [k for k in os.environ if k.startswith("PROXIMO_LEDGER_ANCHOR")]:
            monkeypatch.delenv(k)
        for k, v in env.items():
            monkeypatch.setenv(k, v)
        a = anchor.from_environment()
        assert a is not None and a.problem and names in a.problem, (env, a and a.problem)
        assert "/nonexistent" not in a.problem
        led = _ledger()
        _row(led)                                              # the write goes through
        out = door.ledger_verify()
        assert out["ok"] is False and out["anchor"]["state"] == "misconfigured", env
        assert doctor.run()["pillars"]["PROVE"]["anchor"]["state"] == "misconfigured"
        os.unlink(os.environ["PROXIMO_LEDGER_LOG"])
        os.unlink(os.path.join(os.path.dirname(os.environ["PROXIMO_LEDGER_LOG"]), "audit.key"))


# --- doctor's station ----------------------------------------------------------------------------

def test_doctors_station_names_the_state_and_never_where(pin_file):
    led = _ledger()
    for i in range(3):
        _row(led, i)
    r = doctor.run()
    st = r["pillars"]["PROVE"]["anchor"]
    assert st["state"] == "present" and st["standing"] is True and r["anchor"] == st
    assert not any("anchor" in f for f in r["flags"])
    _cut(1)
    r = doctor.run()
    assert r["pillars"]["PROVE"]["anchor"]["state"] == "diverged"
    assert r["pillars"]["PROVE"]["standing"] is False                # a chain that lost its pin is not whole
    assert any("is diverged" in f for f in r["flags"]) and r["complete"] is False
    assert MARK not in json.dumps(r) and str(pin_file.parent) not in json.dumps(r)


def test_doctor_names_an_absent_anchor_as_advice_with_the_line_that_raises_it(folder):
    r = doctor.run()
    st = r["pillars"]["PROVE"]["anchor"]
    assert st["state"] == "absent" and "PROXIMO_LEDGER_ANCHOR_SINK=" in st["raise"]
    assert any(f.startswith("PROVE has no off-box anchor") for f in r["flags"])
    assert "PROVE has no off-box anchor" in doctor._ADVISORY      # advice, not incompleteness


# --- pins the sink must refuse -------------------------------------------------------------------

_H = "ab" * 32


@pytest.mark.parametrize("pin", [
    {"head": "0" * 64, "at": 1, "entries": 1},                 # the genesis head names no row
    {"head": _H, "at": -1, "entries": 1},
    {"head": _H, "at": True, "entries": 1},
    {"head": _H, "at": 1, "entries": True},
    {"head": _H, "at": 1, "entries": 0},
    {"head": _H, "at": 1.5, "entries": 1},
    {"head": _H.upper(), "at": 1, "entries": 1},
    {"head": _H, "at": 1},
])
def test_a_malformed_pin_is_refused(pin_file, pin):
    _row(_ledger())
    pin_file.write_text(json.dumps(pin))
    out = door.ledger_verify()
    assert out["ok"] is False and out["anchor"]["state"] == "unreachable"


def test_a_valid_but_oversized_pin_file_is_refused(pin_file):
    led = _ledger()
    _row(led)
    pin_file.write_text(json.dumps({**_pinned(pin_file), "pad": "x" * 100_000}))
    assert door.ledger_verify()["anchor"]["state"] == "unreachable"


# --- the file sink writes atomically and tidily ---------------------------------------------------

def test_the_file_sink_replaces_atomically_and_leaves_no_temp_file(pin_file, monkeypatch):
    led = _ledger()
    _row(led)
    before = pin_file.read_text()
    assert sorted(os.listdir(pin_file.parent)) == ["head.json"]
    monkeypatch.setattr(os, "replace", lambda *a: (_ for _ in ()).throw(OSError("boom")))
    monkeypatch.setenv("PROXIMO_LEDGER_ANCHOR_INTERVAL", "0")
    _row(led, 1)                                               # the publish fails; the write stands
    assert pin_file.read_text() == before                      # the old pin is whole, never half-written
    assert sorted(os.listdir(pin_file.parent)) == ["head.json"]   # and the temp file is gone


def test_the_directory_is_synced_after_the_replace(pin_file, monkeypatch):
    synced = []
    real = os.fsync
    monkeypatch.setattr(os, "fsync", lambda fd: synced.append(os.fstat(fd).st_mode) or real(fd))
    _row(_ledger())
    import stat
    assert any(stat.S_ISDIR(m) for m in synced)
    assert stat.S_IMODE(pin_file.stat().st_mode) == 0o600


# --- once anchored, an empty sink is not silently re-armed ----------------------------------------

def test_a_vanished_pin_is_not_republished_by_an_honest_write(pin_file, monkeypatch):
    """A pin that was removed after the ledger was anchored must not let the next
    honest write re-anchor a chain that may have been cut. The state is `empty` until the operator
    re-arms."""
    led = _ledger()
    _row(led)
    assert pin_file.exists()
    pin_file.unlink()
    for i in range(3):
        _row(led, i)
    assert not pin_file.exists()
    out = door.ledger_verify()
    assert out["ok"] is False and out["anchor"]["state"] == "empty"
    assert door.ledger_verify()["anchor"]["rearm"] == "PROXIMO_LEDGER_ANCHOR_REARM"
    monkeypatch.setenv("PROXIMO_LEDGER_ANCHOR_REARM", "1")      # the operator's act
    _row(led, 9)
    assert pin_file.exists()
    monkeypatch.delenv("PROXIMO_LEDGER_ANCHOR_REARM")
    assert door.ledger_verify()["ok"] is True


def test_the_first_ever_publish_is_not_blocked_and_records_that_the_ledger_was_anchored(pin_file):
    led = _ledger()
    _row(led)
    rows = [json.loads(x) for x in _log().splitlines()]
    assert [r["action"] for r in rows].count("ledger_anchor") == 1
    assert "path" not in json.dumps(rows[-1]) and str(pin_file) not in _log()
    _row(led, 1)
    assert [json.loads(x)["action"] for x in _log().splitlines()].count("ledger_anchor") == 1


# --- plain words about what is unwatched ---------------------------------------------------------

def test_rows_after_the_pin_are_said_to_be_unwatched(pin_file, monkeypatch):
    led = _ledger()
    _row(led)
    out = door.ledger_verify()
    assert out["anchor"]["unwatched_rows"] == 0 and "note" not in out["anchor"]
    monkeypatch.setenv("PROXIMO_LEDGER_ANCHOR_INTERVAL", "99999")
    _row(led, 1)
    _row(led, 2)
    out = door.ledger_verify()
    assert out["ok"] is True
    assert out["anchor"]["unwatched_rows"] == 2
    assert "2 row(s)" in out["anchor"]["note"] and "not verified" in out["anchor"]["note"]
    _cut(len(_log().splitlines()) - 1)                         # a cut that stays above the pinned row reads ok ...
    out = door.ledger_verify()
    assert out["ok"] is True and out["tail_verified"] is False   # ... and says the tail is not verified
    assert out["anchor"]["unwatched_rows"] == 1


def test_doctor_with_the_ledger_missing_is_diverged_not_absent(pin_file):
    _row(_ledger())
    os.unlink(os.environ["PROXIMO_LEDGER_LOG"])
    st = doctor.run()["pillars"]["PROVE"]["anchor"]
    assert st["state"] == "diverged"


def test_a_whitespace_padded_pin_file_is_refused_and_a_huge_one_is_not_read_whole(pin_file):
    _row(_ledger())
    pin_file.write_text(pin_file.read_text() + " " * 5000)        # valid JSON, over the cap
    assert door.ledger_verify()["anchor"]["state"] == "unreachable"
    with open(pin_file, "r+") as f:                                # a 300 MB sparse file
        f.truncate(300_000_000)
    tracemalloc.start()
    out = door.ledger_verify()
    peak = tracemalloc.get_traced_memory()[1]
    tracemalloc.stop()
    assert out["anchor"]["state"] == "unreachable" and peak < 5_000_000
