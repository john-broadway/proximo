"""A receipt costs the same on a fresh ledger and a full one.

Every receipt runs `open_ledger`, which needs the mode of the ledger (keyed / unkeyed / mixed), and
`record`, which needs the last hash. An operator's ledger only grows, so a receipt that reads all of it
makes every call slower than the last. The last entry is read from the end, and the mode from the bytes
appended since this process last looked. Neither may change an answer. The backward read is held to the
forward walk on every shape a file can take. The mode is that of THE WHOLE FILE, NOT THE LAST ROW,
under the cache too. Counted, never timed.
"""
from __future__ import annotations

import json
import os
import random

import pytest

from proximo.core import ledger as L
from proximo.core import ledger_row
from proximo.core.ledger import GENESIS_HASH, Ledger, LedgerConfig
from proximo.core.ledger_open import open_ledger


def _forward(path: str) -> tuple[str, str | None]:
    """The forward walk, the reference: a text-mode read, every line, the last entry wins."""
    prev, alg = GENESIS_HASH, ""
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(entry, dict) and isinstance(entry.get("entry_hash"), str):
                prev, alg = entry["entry_hash"], entry.get("alg")
    return prev, alg


def _backward(path: str) -> tuple[str, str | None]:
    with open(path, encoding="utf-8") as f:
        return Ledger._last_entry(f)


class _Count:
    """json.loads, counted: what a receipt PARSES is the cost that must not grow with the ledger."""

    def __init__(self, monkeypatch):
        self.n, real = 0, json.loads

        def loads(s, *a, **k):
            self.n += 1
            return real(s, *a, **k)
        monkeypatch.setattr(L.json, "loads", loads)


def _entry(i: int, alg: str | None = "hmac-sha256") -> dict:
    e = {"ts": "t", "action": "a", "target": f"/t{i}", "entry_hash": f"{i:064x}", "prev_hash": "0" * 64}
    if alg:
        e["alg"] = alg
    return e


# --- the cost: a handful of parses per receipt, however long the ledger --------------------------

def test_a_receipt_on_a_long_ledger_parses_a_handful_of_lines(tmp_path, monkeypatch):
    config = LedgerConfig(ledger_log_path=str(tmp_path / "audit.log"))
    led = open_ledger(config)
    for i in range(5000):
        led.record("execute", path=f"/r{i}")
    open_ledger(config).record("execute", path="/warm")   # this process's first look reads it all, once
    count = _Count(monkeypatch)
    open_ledger(config).record("execute", path="/last")   # what ledger_row.write does for every receipt
    assert count.n <= 8, count.n          # two forward walks would parse 10,000 lines here
    count.n = 0
    assert L.detect_mode(config.ledger_log_path) == "keyed"
    assert count.n <= 2, count.n          # only the row appended since the last look
    assert led.verify().ok


def test_a_fresh_process_reads_the_whole_file_once(tmp_path, monkeypatch):
    config = LedgerConfig(ledger_log_path=str(tmp_path / "audit.log"))
    led = open_ledger(config)
    for i in range(200):
        led.record("execute", path=f"/r{i}")
    monkeypatch.setattr(L, "_MODE_SEEN", {})      # what a new CLI process starts with
    count = _Count(monkeypatch)
    assert L.detect_mode(config.ledger_log_path) == "keyed"
    assert count.n == 200


# --- the answer: the backward read IS the forward walk -------------------------------------------

_JUNK = [b"", b"   ", b"not json", b"[1, 2]", b"42", b'"s"', b'{"entry_hash": 123}', b'{"no": "hash"}',
         b"{broken", "{\"x\": \"中é\U0001F600\"}".encode(), b"\xef\xbb\xbf{}", b"null"]
_ENDS = [b"\n", b"\r\n", b"\r", b"\n\n", b"\r\r\n"]


def _random_file(rng: random.Random) -> bytes:
    parts = []
    for i in range(rng.randint(0, 12)):
        kind = rng.random()
        if kind < 0.4:
            line = json.dumps(_entry(i, rng.choice(["hmac-sha256", None])), ensure_ascii=rng.random() < 0.5)
            parts.append(line.encode())
        elif kind < 0.5:
            # a line longer than a block, multibyte all the way, so blocks cut inside UTF-8 sequences
            e = _entry(i)
            e["detail"] = {"pad": "中" * rng.randint(30_000, 80_000)}
            parts.append(json.dumps(e, ensure_ascii=False).encode())
        else:
            parts.append(rng.choice(_JUNK))
        parts.append(rng.choice(_ENDS))
    if parts and rng.random() < 0.4:
        parts.pop()                                   # an unterminated last line
    return b"".join(parts)


@pytest.mark.parametrize("seed", range(120))
def test_the_backward_read_is_the_forward_walk(tmp_path, seed):
    path = tmp_path / "audit.log"
    path.write_bytes(_random_file(random.Random(seed)))  # noqa: S311 -- a seeded fuzz, not a secret
    assert _backward(str(path)) == _forward(str(path))


@pytest.mark.parametrize("tail", [
    b"x" * (3 * 64 * 1024),                           # megabytes of junk would do the same, slower
    ("中" * 50_000).encode(),                     # no line end, multibyte across every block edge
    b"\r" * 70_000,
    b'{"entry_hash": 123}\n' * 5000,
])
def test_a_tail_with_no_entry_is_read_back_to_the_last_real_one(tmp_path, tail):
    path = tmp_path / "audit.log"
    path.write_bytes(json.dumps(_entry(7)).encode() + b"\n" + tail)
    assert _backward(str(path)) == _forward(str(path)) == (f"{7:064x}", "hmac-sha256")


def test_an_empty_or_all_junk_file_is_genesis(tmp_path):
    path = tmp_path / "audit.log"
    for body in (b"", b"\n\n\r\n", b"junk\n[1]\n"):
        path.write_bytes(body)
        assert _backward(str(path)) == _forward(str(path)) == (GENESIS_HASH, "")


def test_head_and_record_extend_the_one_chain(tmp_path):
    config = LedgerConfig(ledger_log_path=str(tmp_path / "audit.log"))
    led = open_ledger(config)
    for i in range(300):
        led.record("execute", path=f"/r{i}", detail={"pad": "中" * (i * 37 % 3000)})
    assert led.head() == _forward(config.ledger_log_path)[0]
    assert led.verify().ok


# --- the mode: the whole file, not the last row, under the cache ---------------------------------

def _keyed(tmp_path):
    config = LedgerConfig(ledger_log_path=str(tmp_path / "audit.log"))
    led = open_ledger(config)
    led.record("execute", path="/a", change=True)
    led.record("execute", path="/b", change=True)
    return config, led


def _forge_unkeyed(path: str, prev: str, n: int = 3) -> None:
    with open(path, "a", encoding="utf-8") as f:
        for i in range(n):
            body = {"ts": "t", "action": "shell", "target": f"/u{i}", "mutation": True,
                    "outcome": "ok", "detail": {}}
            entry = {**body, "prev_hash": prev, "entry_hash": L._hash(body, prev, None)}
            f.write(json.dumps(entry, separators=(",", ":")) + "\n")
            prev = entry["entry_hash"]


def test_unkeyed_rows_appended_after_a_cached_look_make_it_mixed(tmp_path):
    # unkeyed rows after a keyed chain, AFTER this process has cached the chain as keyed
    config, led = _keyed(tmp_path)
    assert L.detect_mode(config.ledger_log_path) == "keyed"
    _forge_unkeyed(config.ledger_log_path, led.head())
    assert L.detect_mode(config.ledger_log_path) == "mixed"


def test_a_keyed_row_after_an_unkeyed_tail_stays_mixed(tmp_path):
    # the kinds seen are kept: rows read before stay counted when only the newest bytes are read
    config, led = _keyed(tmp_path)
    _forge_unkeyed(config.ledger_log_path, led.head(), 1)
    assert L.detect_mode(config.ledger_log_path) == "mixed"
    with open(config.ledger_log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps(_entry(99)) + "\n")
    assert L.detect_mode(config.ledger_log_path) == "mixed"


def test_a_rotated_or_remade_ledger_is_read_again_whole(tmp_path):
    path = str(tmp_path / "audit.log")
    with open(path, "w", encoding="utf-8") as f:
        f.write("".join(json.dumps(_entry(i)) + "\n" for i in range(50)))
    assert L.detect_mode(path) == "keyed"
    os.rename(path, path + ".old")                       # a rotation: a new inode at the path
    with open(path, "w", encoding="utf-8") as f:
        f.write(json.dumps(_entry(1, None)) + "\n")
    assert L.detect_mode(path) == "unkeyed"
    os.remove(path)
    assert L.detect_mode(path) == "empty"


def test_the_same_inode_with_a_different_head_is_read_again_whole(tmp_path):
    # a ledger deleted and made again can get the old inode number straight back (ext4); the same thing,
    # forced: one inode, rewritten from byte 0 and LONGER, so neither the inode nor the size gives it away
    path = str(tmp_path / "audit.log")
    with open(path, "w", encoding="utf-8") as f:
        f.write("".join(json.dumps(_entry(i)) + "\n" for i in range(50)))
    ino = os.stat(path).st_ino
    assert L.detect_mode(path) == "keyed"
    with open(path, "r+", encoding="utf-8") as f:
        f.write("".join(json.dumps(_entry(i, None)) + "\n" for i in range(60)))
    assert os.stat(path).st_ino == ino
    assert L.detect_mode(path) == "unkeyed"


def test_a_partial_last_line_counts_and_is_read_again_when_it_ends(tmp_path):
    path = str(tmp_path / "audit.log")
    keyed = json.dumps(_entry(1)) + "\n"
    with open(path, "w", encoding="utf-8") as f:
        f.write(keyed + json.dumps(_entry(2, None)))       # no line end yet: the walk reads it
    assert L.detect_mode(path) == "mixed"
    with open(path, "w", encoding="utf-8") as f:
        f.write(keyed + '{"entry_ha')                       # half a row, rewritten in place below
    assert L.detect_mode(path) == "keyed"
    with open(path, "a", encoding="utf-8") as f:
        f.write('sh": "x"}\n')
    assert L.detect_mode(path) == "mixed"                   # the row, whole now, is unkeyed


class _Split:
    """The line splitter, counted: the bytes it is handed are the work the backward read does."""

    def __init__(self, monkeypatch):
        self.n, real = 0, L._EOL
        outer = self

        class _Counted:
            def split(self, data):
                outer.n += len(data)
                return real.split(data)

            def finditer(self, data):
                return real.finditer(data)
        monkeypatch.setattr(L, "_EOL", _Counted())


def test_a_long_tail_with_no_line_end_is_split_once(tmp_path, monkeypatch):
    # a backward read that glues each block onto the carry and splits it again does work that grows with
    # the square of the tail. A 4 MiB tail with no line end is about 130 MiB of splitting (64 blocks, each
    # with every one after it). That work runs under the exclusive lock every receipt waits on
    path = tmp_path / "audit.log"
    tail = b"x" * (4 * 1024 * 1024)
    path.write_bytes(json.dumps(_entry(3)).encode() + b"\n" + tail)
    split = _Split(monkeypatch)
    assert _backward(str(path)) == (f"{3:064x}", "hmac-sha256")
    assert split.n <= os.path.getsize(path), split.n


def test_a_ledger_cut_short_in_place_is_read_again_whole(tmp_path):
    # the size check makes the ledger read the file again when it is truncated on the same inode. Without
    # that check, a warm cache reads a negative length (ValueError)
    path = str(tmp_path / "audit.log")
    with open(path, "w", encoding="utf-8") as f:
        f.write("".join(json.dumps(_entry(i)) + "\n" for i in range(200)))
    assert L.detect_mode(path) == "keyed"
    ino = os.stat(path).st_ino
    os.truncate(path, 8192)
    with open(path, "a", encoding="utf-8") as f:
        f.write("\n" + json.dumps(_entry(999, None)) + "\n")
    assert os.stat(path).st_ino == ino and os.path.getsize(path) < 200 * 100
    assert L.detect_mode(path) == "mixed"


# --- the sidecar: a new process starts where the last one ended, by the key's word only ---------

def _ledger(tmp_path, n: int):
    config = LedgerConfig(ledger_log_path=str(tmp_path / "audit.log"))
    led = open_ledger(config)
    for i in range(n):
        led.record("execute", path=f"/r{i}")
    open_ledger(config)            # the look that writes the sidecar, as ledger_row.write does before a receipt
    return config, led


def _cold(monkeypatch):
    monkeypatch.setattr(L, "_MODE_SEEN", {})     # what a new CLI process starts with
    return _Count(monkeypatch)


def test_a_new_process_reads_only_what_was_appended_since_the_sidecar(tmp_path, monkeypatch):
    config, led = _ledger(tmp_path, 5000)
    assert os.path.exists(config.ledger_log_path + ".mode")
    count = _cold(monkeypatch)
    open_ledger(config).record("execute", path="/cold")
    assert count.n <= 8, count.n                   # a walk of the whole file would parse 5,000 lines here
    assert L.detect_mode(config.ledger_log_path, led.key) == "keyed" and led.verify().ok


def test_unkeyed_rows_after_a_sidecar_make_the_ledger_mixed(tmp_path, monkeypatch):
    config, led = _ledger(tmp_path, 50)
    _forge_unkeyed(config.ledger_log_path, led.head())
    _cold(monkeypatch)
    assert L.detect_mode(config.ledger_log_path, led.key) == "mixed"


@pytest.mark.parametrize("spoil", ["byte", "other_key", "deleted", "garbage", "huge", "done_past_end"])
def test_a_sidecar_the_key_did_not_sign_or_that_no_longer_fits_is_read_whole(tmp_path, monkeypatch, spoil):
    config, led = _ledger(tmp_path, 300)
    side = config.ledger_log_path + ".mode"
    body = json.loads(open(side, encoding="utf-8").read())
    if spoil == "byte":
        body["kinds"] = []                         # claim nothing was seen: the MAC no longer matches
        open(side, "w", encoding="utf-8").write(json.dumps(body))
    elif spoil == "other_key":
        L._sidecar_write(config.ledger_log_path, b"k" * 32, (body["dev"], body["ino"], body["head"], body["tail"]),
                         body["done"], frozenset())
    elif spoil == "deleted":
        os.remove(side)
    elif spoil == "garbage":
        open(side, "wb").write(b"\x00not json")
    elif spoil == "huge":
        open(side, "w", encoding="utf-8").write(" " * (L._SIDECAR_MAX + 10))
    elif spoil == "done_past_end":
        del body["mac"]
        body["done"] = 10 ** 9
        L._sidecar_write(config.ledger_log_path, led.key, (body["dev"], body["ino"], body["head"], body["tail"]),
                         body["done"], frozenset(body["kinds"]))
    count = _cold(monkeypatch)
    assert L.detect_mode(config.ledger_log_path, led.key) == "keyed"
    assert count.n >= 300                          # read whole, never trusted
    count.n = 0
    monkeypatch.setattr(L, "_MODE_SEEN", {})
    assert L.detect_mode(config.ledger_log_path, led.key) == "keyed" and count.n <= 2   # and written afresh


def test_a_ledger_cut_and_grown_back_past_the_sidecar_is_read_whole(tmp_path, monkeypatch):
    # the next process too: same inode, the first 4 KiB unchanged, the size not
    # smaller than what was scanned; only the tail of the scanned region tells it apart
    config, led = _ledger(tmp_path, 400)
    path = config.ledger_log_path
    done = json.loads(open(path + ".mode", encoding="utf-8").read())["done"]
    os.truncate(path, 8192)
    with open(path, "a", encoding="utf-8") as f:
        f.write("\n")
        while os.path.getsize(path) < done:            # the unkeyed rows sit INSIDE what the sidecar says
            f.write(json.dumps(_entry(1, None)) + "\n")   # was scanned; everything after it is keyed
            f.flush()                                     # (unflushed, the size lags and they spill past it)
        for i in range(5):
            f.write(json.dumps(_entry(900 + i)) + "\n")
    _cold(monkeypatch)
    assert L.detect_mode(path, led.key) == "mixed"


def test_a_rotated_ledger_does_not_take_the_old_sidecar(tmp_path, monkeypatch):
    config, led = _ledger(tmp_path, 100)
    path = config.ledger_log_path
    os.rename(path, path + ".old")
    with open(path, "w", encoding="utf-8") as f:
        f.write("".join(json.dumps(_entry(i, None)) + "\n" for i in range(150)))
    _cold(monkeypatch)
    assert L.detect_mode(path, led.key) == "unkeyed"


def test_a_symlinked_sidecar_is_not_followed(tmp_path, monkeypatch):
    config, led = _ledger(tmp_path, 100)
    side = config.ledger_log_path + ".mode"
    elsewhere = tmp_path / "elsewhere.json"
    os.rename(side, elsewhere)
    os.symlink(elsewhere, side)
    count = _cold(monkeypatch)
    assert L.detect_mode(config.ledger_log_path, led.key) == "keyed" and count.n >= 100   # not read through it
    assert not os.path.islink(side) and json.loads(open(elsewhere, encoding="utf-8").read())  # replaced, target kept


def test_without_the_key_the_sidecar_is_never_read(tmp_path, monkeypatch):
    config, _ = _ledger(tmp_path, 120)
    count = _cold(monkeypatch)
    assert L.detect_mode(config.ledger_log_path) == "keyed" and count.n >= 120   # the doctor's call: it gives no key


# --- what is planted at the sidecar's name costs a whole read, never the receipt ---

@pytest.mark.parametrize("plant", ["fifo", "directory"])
def test_a_fifo_or_a_directory_at_the_sidecar_costs_only_a_whole_read(tmp_path, monkeypatch, plant):
    # opened without O_NONBLOCK, a FIFO blocks every keyed open under the mode lock; a directory raises
    config, led = _ledger(tmp_path, 50)
    side = config.ledger_log_path + ".mode"
    os.remove(side)
    os.mkfifo(side) if plant == "fifo" else os.mkdir(side)
    _cold(monkeypatch)
    open_ledger(config).record("execute", path="/after")      # must return, and receipt
    assert L.detect_mode(config.ledger_log_path, led.key) == "keyed" and led.verify().ok


def test_a_symlinked_ledger_directory_gets_no_sidecar_written_through_it(tmp_path, monkeypatch):
    # detect_mode runs before Ledger's directory refusal, so it must not write audit.log.mode through the link
    real, link = tmp_path / "elsewhere", tmp_path / "ledgerdir"
    real.mkdir()
    (real / "audit.log").write_text(json.dumps(_entry(1)) + "\n", encoding="utf-8")
    link.symlink_to(real)
    config = LedgerConfig(ledger_log_path=str(link / "audit.log"), ledger_key_path=str(tmp_path / "audit.key"))
    _cold(monkeypatch)
    with pytest.raises(OSError, match="symlinked"):
        open_ledger(config).record("execute", path="/x")
    assert sorted(os.listdir(real)) == ["audit.log"]


def test_a_cold_process_with_nothing_appended_leaves_the_sidecar_as_it_is(tmp_path, monkeypatch):
    config, led = _ledger(tmp_path, 50)
    side = config.ledger_log_path + ".mode"
    before = os.stat(side).st_ino
    _cold(monkeypatch)
    assert L.detect_mode(config.ledger_log_path, led.key) == "keyed"
    assert os.stat(side).st_ino == before          # not rewritten by each cold process


def test_a_sidecar_of_another_version_is_read_whole(tmp_path, monkeypatch):
    config, led = _ledger(tmp_path, 120)
    side = config.ledger_log_path + ".mode"
    body = json.loads(open(side, encoding="utf-8").read())
    del body["mac"]
    body["v"] = 99
    body["mac"] = L._sidecar_mac(led.key, body)
    open(side, "w", encoding="utf-8").write(json.dumps(body))
    count = _cold(monkeypatch)
    assert L.detect_mode(config.ledger_log_path, led.key) == "keyed" and count.n >= 120


@pytest.mark.parametrize("alg", [5, 1.5, True, [1], {"a": 1}])
def test_a_bypass_row_whose_alg_is_not_text_is_sealed_never_a_stuck_ledger(tmp_path, monkeypatch, alg):
    # a kind is always text: with "alg": 5 as a number among the kinds, the sort for the sidecar raises on
    # every keyed open, the seal that would clear it included
    config, led = _ledger(tmp_path, 20)
    with open(config.ledger_log_path, "a", encoding="utf-8") as f:
        f.write(json.dumps({**_entry(500), "alg": alg}) + "\n")
    _cold(monkeypatch)
    with pytest.warns(UserWarning, match="sealed and archived"):
        open_ledger(config).record("execute", path="/after")      # sealed once
    _cold(monkeypatch)
    fresh = open_ledger(config)                                          # and every open after receipts
    fresh.record("execute", path="/again")
    assert fresh.verify().ok and L.detect_mode(config.ledger_log_path, fresh.key) == "keyed"
    assert any(n.startswith("audit.log.unkeyed-") for n in os.listdir(tmp_path))


@pytest.mark.parametrize("field,value", [("done", "Infinity"), ("done", "1e400"), ("dev", "-Infinity"),
                                         ("ino", "Infinity"), ("kinds", '"hmac-sha256"'), ("kinds", "[1]"),
                                         ("v", "true"), ("done", '"10"')])
def test_a_signed_sidecar_with_a_field_of_the_wrong_shape_costs_a_whole_read(tmp_path, monkeypatch, field, value):
    # int() of a signed "done": Infinity raises OverflowError, which must not stop a keyed open
    config, led = _ledger(tmp_path, 60)
    side = config.ledger_log_path + ".mode"
    body = json.loads(open(side, encoding="utf-8").read())
    del body["mac"]
    raw = json.dumps(body, separators=(",", ":"))
    raw = raw.replace(f'"{field}":{json.dumps(body[field], separators=(",", ":"))}', f'"{field}":{value}', 1)
    signed = json.loads(raw)                                      # Python reads Infinity / 1e400 as floats
    mac = L._sidecar_mac(led.key, signed)
    open(side, "w", encoding="utf-8").write(raw[:-1] + f',"mac":"{mac}"}}')
    count = _cold(monkeypatch)
    open_ledger(config).record("execute", path="/after")      # never raises
    assert count.n >= 60 and L.detect_mode(config.ledger_log_path, led.key) == "keyed"


_NON_ASCII_MACS = [
    '{"mac":"\u00e9"}'.encode(),                       # raw é: compare_digest raises on it
    b'{"mac":"\\ud800"}',                              # pure-ASCII bytes, a lone surrogate once decoded
    ('{"mac":"' + "\u00e9" * 64 + '"}').encode(),      # the right length, the wrong characters
]


@pytest.mark.parametrize("planted", _NON_ASCII_MACS)
def test_a_planted_sidecar_with_a_mac_of_the_wrong_shape_costs_a_whole_read(tmp_path, monkeypatch, planted):
    # NO KEY NEEDED to plant it: compare_digest raises on a non-ASCII str, so {"mac":"\u00e9"} at the
    # sidecar's name would stop every receipt
    config, led = _ledger(tmp_path, 40)
    open(config.ledger_log_path + ".mode", "wb").write(planted)
    count = _cold(monkeypatch)
    open_ledger(config).record("execute", path="/after")
    assert count.n >= 40 and L.detect_mode(config.ledger_log_path, led.key) == "keyed"


def test_a_signed_sidecar_that_stops_inside_a_character_reads_the_ledger_whole(tmp_path, monkeypatch):
    # a done of the right shape can sit inside a multibyte character (rows carry raw UTF-8). Any failure
    # to read on from a remembered point is a read of the whole ledger
    config = LedgerConfig(ledger_log_path=str(tmp_path / "audit.log"))
    led = open_ledger(config)
    for i in range(30):
        led.record("execute", path=f"/r{i}", detail={"n": "\u00e9\u4e2d" * 5})
    raw = open(config.ledger_log_path, "rb").read()
    done = raw.index("\u4e2d".encode()) + 1                     # inside the three-byte character
    with open(config.ledger_log_path, "rb") as f:
        ident = L._region_id(f, os.fstat(f.fileno()), done)
    L._sidecar_write(config.ledger_log_path, led.key, ident, done, frozenset({"hmac-sha256"}))
    count = _cold(monkeypatch)
    open_ledger(config).record("execute", path="/after")
    assert count.n >= 30 and L.detect_mode(config.ledger_log_path, led.key) == "keyed" and led.verify().ok


def test_a_ledger_with_no_line_end_yet_keeps_its_sidecar_as_it_is(tmp_path, monkeypatch):
    # a point of 0 must fit (at_line_start tests 0 before it seeks to n - 1). If it does not, every open
    # of a ledger whose only row has no line end yet rewrites the sidecar
    path = tmp_path / "audit.log"
    path.write_text(json.dumps(_entry(1)), encoding="utf-8")
    key = b"k" * 32
    assert L.detect_mode(str(path), key) == "keyed"
    writes = []
    real_write = L._sidecar_write
    monkeypatch.setattr(L, "_sidecar_write", lambda *a: writes.append(a) or real_write(*a))
    for _ in range(3):                             # counted per open: an inode compare at the end can alternate
        _cold(monkeypatch)                         # back on some filesystems and miss a rewrite
        assert L.detect_mode(str(path), key) == "keyed"
        assert writes == [], writes


def test_a_signed_point_of_zero_that_names_a_kind_is_refused(tmp_path, monkeypatch):
    # at_line_start(0) is true, so a signed {"done": 0, "kinds": ["sha256"]} that is not refused fits any
    # ledger on its inode and adds its lie to the whole read's answer, and every receipt refuses
    config, led = _ledger(tmp_path, 5)
    with open(config.ledger_log_path, "rb") as f:
        ident = L._region_id(f, os.fstat(f.fileno()), 0)
    L._sidecar_write(config.ledger_log_path, led.key, ident, 0, frozenset({"sha256"}))
    _cold(monkeypatch)
    open_ledger(config).record("execute", path="/after")
    assert L.detect_mode(config.ledger_log_path, led.key) == "keyed"


_DAMAGED = pytest.mark.parametrize("tail", [
    '{"action": "x", "path": "café'.encode()[:-1],   # a write cut inside a character
    b"[" * 200_000,                                     # nested past the recursion limit
    b"1" * 5000,                                        # past the int digit limit
    json.dumps({"entry_hash": "é" * 64, "alg": "hmac-sha256"}, ensure_ascii=False).encode() + b"\n",
    b'{"entry_hash": "\xff", "alg": "hmac-sha256"}\n',     # _hash() encodes the head as ASCII
], ids=["torn-character", "deep", "long-int", "non-ascii-hash", "non-utf8-hash"])


@_DAMAGED
def test_a_torn_or_hostile_tail_does_not_stop_the_next_row(tmp_path, tail):
    # a tail that raises in record() and head() lets one row that a crash cut short stop the ledger for good.
    # verify() reads the same bytes as a broken row
    led = Ledger(str(tmp_path / "audit.log"), key=b"k" * 32)
    first = led.record("execute", path="/before")
    with open(led.path, "ab") as f:
        f.write(tail)
    assert _backward(led.path)[0] == first["entry_hash"]
    assert led.head() == first["entry_hash"]
    after = led.record("execute", path="/after")
    assert after["prev_hash"] == first["entry_hash"]
    assert led.head() == after["entry_hash"]



@_DAMAGED
def test_a_damaged_row_does_not_stop_a_restart_or_the_read_of_the_entries(tmp_path, monkeypatch, tail):
    # with the next row written, the damaged one sits mid-file, where detect_mode (every door start) and
    # parse_lines read it. A torn character, deep nesting or a long int must not raise out of them, or the
    # door that keeps writing cannot start again
    config = LedgerConfig(ledger_log_path=str(tmp_path / "audit.log"))
    open_ledger(config).record("execute", path="/before")
    with open(config.ledger_log_path, "ab") as f:
        f.write(tail + b"\n5\n")                    # and a row that is JSON but not an entry
    open_ledger(config).record("execute", path="/after")
    _cold(monkeypatch)
    open_ledger(config).record("execute", path="/restarted")
    try:
        # The ledger leaves out a row that is text and not JSON, and refuses a row that this Python cannot read
        # to its end: bytes that are not text, a number too long, a row too deep. 3.14 bounds the depth by the
        # real C stack, so under `ulimit -s unlimited` (a public runner) it reads the deep row to its end: the
        # row is then only not JSON, and it is left out.
        json.loads(tail.decode("utf-8"))
        readable = True
    except json.JSONDecodeError:
        readable = True
    except (ValueError, RecursionError):                     # UnicodeDecodeError is a ValueError
        readable = False
    if readable:
        got = [e.get("path") for e in L.read_entries(file=config.ledger_log_path)["entries"]]
        assert got[:2] == ["/restarted", "/after"]         # the two newest rows, with no row left out
    else:   # proximo_ledger_entries refuses a ledger it cannot read: a ValueError, never a RecursionError
        with pytest.raises(ValueError):
            L.read_entries(file=config.ledger_log_path)
    assert [e["path"] for e in L.parse_lines(L._read_rows(config.ledger_log_path)) if "path" in e][-1] == "/restarted"
    assert not Ledger(config.ledger_log_path, key=open_ledger(config).key).verify().ok

def test_a_row_written_while_a_seal_runs_is_kept(tmp_path, monkeypatch):
    # record() takes a shared hold on the seal lock. Without it, a door can open the ledger between the seal's
    # rename and its os.replace. That door makes a log of its own, writes its row, and returns. The replace
    # then takes the path and the row is gone, both chains still verifying
    import threading
    log = str(tmp_path / "audit.log")
    legacy = Ledger(log)
    for i in range(3):
        legacy.record("execute", path=f"/old{i}")
    key = b"k" * 32
    racer: list[threading.Thread] = []
    real_replace = os.replace

    def replace(src, dst):
        if dst == log and not racer:              # inside the window: the old log is renamed away
            t = threading.Thread(target=lambda: Ledger(log, key=key).record("execute", path="/racer"))
            racer.append(t)
            t.start()
            t.join(timeout=1.0)                   # unheld, it writes its row here and is done
        real_replace(src, dst)
    monkeypatch.setattr(L.os, "replace", replace)
    archive, _ = L.seal_and_rotate(log, key)
    racer[0].join(timeout=10)
    assert archive and not racer[0].is_alive()
    paths = [json.loads(r).get("path") for r in L._read_rows(log) if r.strip()]
    assert "/racer" in paths
    assert Ledger(log, key=key).verify().ok


@pytest.mark.parametrize("plant", ["directory", "symlink"])
def test_a_thing_planted_at_the_seal_lock_costs_the_hold_never_the_row(tmp_path, plant):
    # the seal opens <log>.lock with O_NOFOLLOW and fails on the same plant, so no seal runs to wait on
    led = Ledger(str(tmp_path / "audit.log"), key=b"k" * 32)
    lock = tmp_path / "audit.log.lock"
    lock.mkdir() if plant == "directory" else lock.symlink_to(tmp_path / "elsewhere")
    led.record("execute", path="/x")
    v = led.verify()
    assert v.ok and v.entries == 1
    assert not (tmp_path / "elsewhere").exists()


def test_a_row_whose_entry_hash_is_not_ascii_is_named_not_raised(tmp_path):
    # compare_digest raises TypeError on a non-ASCII str; one edited row must not stop verify() and
    # verify_chain(), which name the line that was altered
    key = b"k" * 32
    led = Ledger(str(tmp_path / "audit.log"), key=key)
    led.record("execute", path="/a")
    led.record("execute", path="/b")
    rows = L._read_rows(led.path)
    row = json.loads(rows[1])
    row["entry_hash"] = "é" * 64
    rows[1] = json.dumps(row, ensure_ascii=False)
    with open(led.path, "w", encoding="utf-8") as f:
        f.write("\n".join(rows))
    for v in (led.verify(), L.verify_chain(led.path, key)):
        assert not v.ok and v.broken_at == 2 and "entry_hash mismatch" in (v.reason or "")


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0, reason="needs root to make a file another user's")
def test_root_writing_a_row_leaves_the_seal_lock_the_logs_owner(tmp_path):
    # every row opens <log>.lock. If `sudo proximo-shell doctor` left it root's 0600, the service user's
    # next seal would raise PermissionError opening it
    led = Ledger(str(tmp_path / "audit.log"), key=b"k" * 32)
    led.record("execute", path="/service")
    os.chown(led.path, 65534, 65534)
    led.record("execute", path="/by-root")
    st = os.stat(led.path + ".lock")
    assert (st.st_uid, st.st_gid) == (65534, 65534)


_ROOT_ONLY = pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() != 0,
                                reason="needs root to re-own a file and to see root re-own one")


@_ROOT_ONLY
def test_root_does_not_re_own_a_file_hardlinked_at_the_seal_lock(tmp_path):
    # O_NOFOLLOW stops a symlink, not a hardlink: root's chown of "the lock" would go through to the file
    # that the link shares. Only a regular file with one link is a lock root made or found.
    led = Ledger(str(tmp_path / "audit.log"), key=b"k" * 32)
    led.record("execute", path="/service")
    os.chown(led.path, 65534, 65534)
    victim = tmp_path / "victim"
    victim.write_text("not a lock")
    os.chown(victim, 0, 0)
    os.unlink(led.path + ".lock")                     # the first row made it; plant at its name
    os.link(victim, led.path + ".lock")
    led.record("execute", path="/by-root")
    st = os.stat(victim)
    assert (st.st_uid, st.st_gid) == (0, 0)
    assert led.verify().entries == 2


@_ROOT_ONLY
@pytest.mark.parametrize("plant", ["fifo", "directory"])
def test_root_does_not_chown_or_hang_on_a_fifo_or_directory_at_the_seal_lock(tmp_path, plant):
    led = Ledger(str(tmp_path / "audit.log"), key=b"k" * 32)
    led.record("execute", path="/service")
    os.chown(led.path, 65534, 65534)
    lock = led.path + ".lock"
    os.unlink(lock)
    os.mkfifo(lock) if plant == "fifo" else os.mkdir(lock)
    os.chown(lock, 0, 0)
    led.record("execute", path="/by-root")      # a FIFO must not block the open
    assert (os.stat(lock).st_uid, os.stat(lock).st_gid) == (0, 0)
    assert led.verify().entries == 2


def test_read_entries_names_a_row_it_skipped_for_not_being_an_entry(tmp_path):
    # a JSON array on a line is no entry; dropped with no word, "that was all of them" would be a lie
    led = Ledger(str(tmp_path / "audit.log"), key=b"k" * 32)
    led.record("execute", path="/a")
    with open(led.path, "ab") as f:
        f.write(b"[1, 2]\n")
    out = L.read_entries(file=led.path)
    assert [e["path"] for e in out["entries"]] == ["/a"]
    assert out["total"] == 1
    assert out["skipped"] == {"count": 1, "lines": [2]}


def test_read_entries_has_no_skipped_field_when_every_row_was_read(tmp_path):
    # the field is present only when something was skipped
    led = Ledger(str(tmp_path / "audit.log"), key=b"k" * 32)
    led.record("execute", path="/a")
    assert "skipped" not in L.read_entries(file=led.path)


@pytest.mark.timing
def test_a_lock_held_exclusive_forever_stops_a_row_within_the_bound_and_writes_none(tmp_path, monkeypatch):
    # with no bound, a lock file planted and held LOCK_EX blocks every record(), and so every door.
    # Past the bound the row is refused by name: written without the hold, a row can be lost in a seal.
    import subprocess
    import sys
    import time

    from proximo.errors import ProximoError
    led = Ledger(str(tmp_path / "audit.log"), key=b"k" * 32)
    led.record("execute", path="/before")
    lock = led.path + ".lock"
    holder = subprocess.Popen(  # noqa: S603 -- the test's own interpreter and a fixed script
        [sys.executable, "-I", "-c",
         "import fcntl,os,sys,time\n"
         "fd=os.open(sys.argv[1],os.O_RDWR|os.O_CREAT,0o600)\n"
         "fcntl.flock(fd,fcntl.LOCK_EX)\n"
         "print('held',flush=True)\n"
         "time.sleep(60)\n", lock],
        stdout=subprocess.PIPE, text=True)
    try:
        assert holder.stdout is not None and holder.stdout.readline().strip() == "held"
        monkeypatch.setattr(L, "ROTATION_WAIT_SECONDS", 1.0)
        t0 = time.monotonic()
        with pytest.raises(ProximoError, match="audit.log.lock"):
            led.record("execute", path="/blocked")
        assert time.monotonic() - t0 < 10
    finally:
        holder.kill()
        holder.wait()
    assert [json.loads(r)["path"] for r in L._read_rows(led.path) if r.strip()] == ["/before"]


# --- best-effort writers do not stall on a held lock ----------------------------------------------

def _hold_exclusive(lock: str):
    import subprocess
    import sys
    holder = subprocess.Popen(  # noqa: S603 -- the test's own interpreter and a fixed script
        [sys.executable, "-I", "-c",
         "import fcntl,os,sys,time\n"
         "fd=os.open(sys.argv[1],os.O_RDWR|os.O_CREAT,0o600)\n"
         "fcntl.flock(fd,fcntl.LOCK_EX)\n"
         "print('held',flush=True)\n"
         "time.sleep(60)\n", lock],
        stdout=subprocess.PIPE, text=True)
    assert holder.stdout is not None and holder.stdout.readline().strip() == "held"
    return holder


def test_the_waits_are_named_and_a_gating_row_keeps_the_long_one():
    assert L.ROTATION_WAIT_SECONDS == 60.0
    assert L.BEST_EFFORT_WAIT_SECONDS == 15.0       # longer than a seal of 1,000,000 rows (11.67 s measured)
    import inspect
    assert inspect.signature(Ledger.record).parameters["wait"].default is None   # None = the long wait


@pytest.mark.timing
def test_a_door_row_under_a_held_lock_returns_within_the_short_bound_and_loses_the_row(tmp_path, monkeypatch):
    import time

    from proximo.doors import start
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    Ledger(str(tmp_path / "audit.log"), key=b"k" * 32).record("execute", path="/before")
    monkeypatch.setattr(L, "BEST_EFFORT_WAIT_SECONDS", 0.5)
    holder = _hold_exclusive(str(tmp_path / "audit.log.lock"))
    try:
        t0 = time.monotonic()
        start.recorder("prog")("door.x", part="door")
        assert time.monotonic() - t0 < 10
    finally:
        holder.kill()
        holder.wait()
    assert [json.loads(r)["path"] for r in L._read_rows(str(tmp_path / "audit.log")) if r.strip()] == ["/before"]


@pytest.mark.timing
def test_a_memory_receipt_under_a_held_lock_returns_within_the_short_bound(tmp_path, monkeypatch):
    import time

    from proximo.estate import memory
    log = str(tmp_path / "audit.log")
    Ledger(log, key=b"k" * 32).record("execute", path="/before")
    monkeypatch.setattr(L, "BEST_EFFORT_WAIT_SECONDS", 0.5)
    holder = _hold_exclusive(log + ".lock")
    try:
        t0 = time.monotonic()
        memory._receipt(log, "since", "x", {"verdict": "ok"})
        assert time.monotonic() - t0 < 10
    finally:
        holder.kill()
        holder.wait()


def test_every_engine_row_waits_the_long_bound_required_or_not(tmp_path, monkeypatch):
    # a mutation's outcome rows (submitted, accepted, error, task, exec) are written best-effort. They are as much
    # the record of an act as the row before it: no engine row takes the short bound
    seen: list[float | None] = []

    class Spy:
        def record(self, *a, wait=None, **k):
            seen.append(wait)
            return {}

    monkeypatch.setattr(ledger_row, "open_ledger", lambda config: Spy())
    row = type("R", (), {"path": "/x", "method": "GET", "access": "read"})()
    ledger_row.write(None, "execute", row, outcome="ok", detail={})
    ledger_row.write(None, "execute", row, outcome="ok", detail={}, required=True)
    assert seen == [None, None]


def test_read_entries_says_when_it_cut_the_skipped_line_list(tmp_path):
    # the list of skipped line numbers is capped; a cut that is not said reads as the whole list
    led = Ledger(str(tmp_path / "audit.log"), key=b"k" * 32)
    led.record("execute", path="/a")
    with open(led.path, "ab") as f:
        f.write(b"[1]\n" * 101)
    sk = L.read_entries(file=led.path)["skipped"]
    assert sk["count"] == 101 and len(sk["lines"]) == 100 and sk["lines_cut_at"] == 100
    with open(led.path, "ab") as f:
        f.truncate(os.path.getsize(led.path) - 4)
    sk = L.read_entries(file=led.path)["skipped"]
    assert sk["count"] == 100 and len(sk["lines"]) == 100 and "lines_cut_at" not in sk
