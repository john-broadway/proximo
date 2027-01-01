"""A read that ran and has no row in the ledger says so in its answer.

A read is not stopped by its row (`core/ledger_row.py`): a ledger that cannot be written, or whose lock is
held past the wait, lets the read answer. The caller must know that the chain holds no row of it. So the
answer carries `receipt`, as the answer of a mutation whose outcome row was lost does. A read whose row is
written carries no such key.
"""
from __future__ import annotations

import json
import os

import pytest

from proximo.core import engine, ledger_row, tools
from proximo.operator import sites

LOST = "not recorded: the ledger could not be written; this read has no row"


class Wire:
    def call(self, method, path, params=None):
        assert (method, path) == ("GET", "/version")
        return {"version": "9.2.2", "release": "9.2", "repoid": "b9984c6d90a4bd80"}


@pytest.fixture
def remote_of(armed_remote, monkeypatch):
    monkeypatch.setattr(engine, "_client", lambda product, config: Wire())
    return armed_remote


def _rows() -> list[dict]:
    log = os.environ["PROXIMO_LEDGER_LOG"]
    if not os.path.isfile(log):
        return []
    with open(log, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def _the_ledger_cannot_be_written() -> None:
    log = os.environ["PROXIMO_LEDGER_LOG"]
    if os.path.exists(log):
        os.rename(log, log + ".kept")
    os.mkdir(log)                                   # a directory where the file was: each write fails


def test_a_read_with_its_row_has_no_receipt_line(remote_of):
    got = engine.execute(engine.resolve("pve", "GET", "/version"), {}, path="/version", config=remote_of)
    assert got["data"]["version"] == "9.2.2" and "receipt" not in got
    assert [r["action"] for r in _rows()][-1] == "execute"


def test_a_read_with_no_row_answers_and_says_so(remote_of):
    _the_ledger_cannot_be_written()
    got = engine.execute(engine.resolve("pve", "GET", "/version"), {}, path="/version", config=remote_of)
    assert got["data"]["version"] == "9.2.2"          # the read is not stopped by its row
    assert got["receipt"] == LOST


def test_the_line_reaches_the_caller_of_a_door(remote_of):
    """Each door answers with `tools.run`: the line is in what a caller of a door reads."""
    _the_ledger_cannot_be_written()
    said = tools.run("proximo_read", {"path": "/version", "remote": "pve"}, estate=sites.at_start())
    assert LOST in json.dumps(said)


# A diagnosis is a set of reads, each with its row, and one row of its own after them.

NODE = {"/status": {"memory": {"total": 100, "used": 10}, "uptime": 5}, "/storage": [], "/tasks": []}


class NodeWire:
    """Answers the reads of a node. `at` is the end of the path of the read that runs `act` first."""

    def __init__(self, at=None, act=None):
        self.at, self.act = at, act

    def call(self, method, path, params=None):
        if self.at and path.endswith(self.at):
            self.act()
        return next(body for tail, body in NODE.items() if path.endswith(tail))


def _diagnosed(monkeypatch, remote_of, wire):
    monkeypatch.setattr(engine, "_client", lambda product, config: wire)
    return tools.read(remote_of, "/nodes/pve1", diagnose=True)


def test_a_diagnosis_with_its_rows_has_no_receipt_line(remote_of, monkeypatch):
    got = _diagnosed(monkeypatch, remote_of, NodeWire())
    assert len(got["battery"]) >= 3 and "receipt" not in json.dumps(got)
    assert _rows()[-1]["action"] == "diagnose"


def test_a_diagnosis_with_no_rows_says_so_for_each_read_and_for_itself(remote_of, monkeypatch):
    _the_ledger_cannot_be_written()
    got = _diagnosed(monkeypatch, remote_of, NodeWire())
    assert got["receipt"] == "not recorded: the ledger could not be written; this diagnosis has no row"
    read = [s for s in got["battery"].values() if "error" not in s]
    assert len(read) >= 3 and all(s["receipt"] == LOST for s in read), got["battery"]


def test_only_the_read_whose_row_is_lost_says_so(remote_of, monkeypatch):
    """The row of one read only is lost: the diagnosis has its own row, and one section has none."""
    real, lose = ledger_row.write, []

    def write(config, action, row, **k):
        if lose and action == "execute":
            lose.clear()
            return None
        return real(config, action, row, **k)
    monkeypatch.setattr(ledger_row, "write", write)
    got = _diagnosed(monkeypatch, remote_of, NodeWire("/storage", lambda: lose.append(1)))
    assert "receipt" not in got
    assert [s["published_path"] for s in got["battery"].values() if "receipt" in s] == ["/nodes/{node}/storage"]
