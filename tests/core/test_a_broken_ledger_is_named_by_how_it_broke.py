"""PROVE on the LIVE chain, through the door: a broken ledger is named by the way it broke.

The live chain has a `prev_hash` check and a keyed-downgrade check. Detection does not depend
on them. The hash of every row is computed over the RUNNING previous hash with the ledger's own
key. So a removed, reordered or downgraded row still fails the hash compare.
What the two checks carry is the DIAGNOSIS: "removed or reordered" and "downgrade" instead
of "altered". An operator who reads "altered" when a row was cut out of the middle looks for the
wrong attacker. These tests call `tools.ledger_verify` on a live ledger written through `open_ledger`
(the ONE writer). They pin the reason for each class of break. A control proves that the fixture
reads intact before it is broken.
"""
from __future__ import annotations

import json
import os

import pytest

from proximo.core import ledger as L
from proximo.core import tools as door
from proximo.core.ledger import LedgerConfig, ledger_key
from proximo.core.ledger_open import open_ledger


def _rows(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


def _write(path, rows):
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(r, separators=(",", ":")) + "\n" for r in rows)


@pytest.fixture
def live(monkeypatch, tmp_path):
    """Four rows on a KEYED live ledger (the default), the door aimed at it."""
    path = str(tmp_path / "audit.log")
    for var in list(os.environ):
        # the pin on the real file stays
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES"):
            monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", path)
    led = open_ledger(LedgerConfig(ledger_log_path=path))
    for t in ("/a", "/b", "/c", "/d"):
        led.record("execute", path=t, change=True)
    assert ledger_key(LedgerConfig(ledger_log_path=path)) is not None   # keyed, as every live log is
    return path


def test_the_control_an_intact_live_chain_verifies_through_the_door(live):
    out = door.ledger_verify()
    assert out["ok"] and out["entries"] == 4 and out["broken_at"] is None


def test_a_row_cut_from_the_middle_is_named_removed_not_altered(live):
    rows = _rows(live)
    del rows[1]
    _write(live, rows)
    out = door.ledger_verify()
    assert not out["ok"] and out["broken_at"] == 2
    assert "removed" in out["reason"] and "altered" not in out["reason"]


def test_two_rows_swapped_are_named_reordered_at_the_first_of_them(live):
    rows = _rows(live)
    rows[1], rows[2] = rows[2], rows[1]
    _write(live, rows)
    out = door.ledger_verify()
    assert not out["ok"] and out["broken_at"] == 2 and "reordered" in out["reason"]


def test_a_row_altered_in_place_is_named_altered(live):
    """An edit of the body keeps every link and breaks only its own hash."""
    rows = _rows(live)
    rows[2]["path"] = "/tampered"
    _write(live, rows)
    out = door.ledger_verify()
    assert not out["ok"] and out["broken_at"] == 3 and "altered" in out["reason"]


def test_a_row_rewritten_without_the_key_is_named_a_downgrade(live):
    """A writer who can append but cannot read the key strips `alg` and signs with the plain
    hash: the keyed ledger must say DOWNGRADE at that row, never let the row's own `alg` pick
    the algorithm it is judged by."""
    rows = _rows(live)
    rows[1].pop("alg")
    body = {k: v for k, v in rows[1].items() if k not in L._CHAIN_FIELDS}
    rows[1]["entry_hash"] = L._hash(body, rows[1]["prev_hash"], None)      # the plain, keyless hash
    _write(live, rows)
    out = door.ledger_verify()
    assert not out["ok"] and out["broken_at"] == 2 and "downgrade" in out["reason"]


def test_a_truncated_tail_is_invisible_to_the_walk_and_caught_by_the_pinned_head(live):
    """Cutting the LAST row leaves a chain that verifies on its own, because the walk is forward. Only the
    head that the operator pinned on another host shows the cut. The tool takes that head."""
    head = door.ledger_verify()["head"]
    rows = _rows(live)
    _write(live, rows[:-1])
    assert door.ledger_verify()["ok"]                                   # the walk alone: blind
    out = door.ledger_verify(expected_head=head)
    assert not out["ok"] and out["broken_at"] is None and "head mismatch" in out["reason"]
