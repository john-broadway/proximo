"""An answer says how many rows of its call could not be written to the ledger.

Proximo makes reads for itself:

- the target in a plan
- the net of a rollback
- what the token holds
- the record of a restore
- the probes of a diagnosis
- the stations of the doctor

Each writes a row and none is stopped by it. The envelope of such a read does not reach the caller, and a
read that fails has no envelope. So neither can say that a row is absent. The count is taken where the row
is written, so it holds for each of them.
"""
from __future__ import annotations

import json
import os

import httpx
import pytest

from proximo.core import engine, ledger_row, tools
from proximo.doctor import doctor
from proximo.doors import dispatch, shell
from proximo.errors import ProximoError
from proximo.operator import sites

CONFIG = "/nodes/pve1/qemu/101/config"


class Wire:
    def __init__(self, fail=None):
        self.fail, self.sent = fail, []

    def call(self, method, path, params=None):
        self.sent.append((method, path))
        if self.fail:
            raise self.fail
        if path == "/access/permissions":
            return {(params or {}).get("path", "/"): {"VM.Config.Options": 1}}
        return {"onboot": 0, "digest": "d1"}


@pytest.fixture
def wire(armed_remote, monkeypatch):
    w = Wire()
    monkeypatch.setattr(engine, "_client", lambda product, config: w)
    return w


def _the_ledger_cannot_be_written() -> None:
    log = os.environ["PROXIMO_LEDGER_LOG"]
    if os.path.exists(log):
        os.rename(log, log + ".kept")
    os.mkdir(log)


def _run(tool, **arguments):
    return tools.run(tool, {"remote": "pve", **arguments}, estate=sites.at_start())


def test_a_plan_whose_reads_have_their_rows_says_nothing(wire):
    out = _run("proximo_plan", method="PUT", path=CONFIG, args={"onboot": "1"})
    assert out["current"]["onboot"] == 0 and "rows_not_written" not in out


def test_a_plan_says_how_many_of_its_reads_have_no_row(wire):
    _the_ledger_cannot_be_written()
    out = _run("proximo_plan", method="PUT", path=CONFIG, args={"onboot": "1"})
    assert out["current"]["onboot"] == 0
    assert out["rows_not_written"] == len(wire.sent) >= 1, (out, wire.sent)


def test_a_read_that_failed_and_has_no_row_is_counted(wire):
    wire.fail = httpx.ConnectError("down")
    _the_ledger_cannot_be_written()
    out = _run("proximo_read", path="/nodes/pve1", diagnose=True)
    assert all("error" in section for section in out["battery"].values())
    assert out["rows_not_written"] == len(wire.sent) + 1       # each read, and the row of the diagnosis


def test_the_count_starts_again_for_each_call(wire, monkeypatch):
    real, left = ledger_row.open_ledger, [1]

    def once(config):
        if left:
            left.clear()
            raise OSError("no space")
        return real(config)
    monkeypatch.setattr(ledger_row, "open_ledger", once)
    assert _run("proximo_read", path="/version")["rows_not_written"] == 1
    assert "rows_not_written" not in _run("proximo_read", path="/version")


def test_a_mutation_whose_outcome_is_recorded_is_still_said_to_be_recorded(wire, monkeypatch):
    """The key is its own: `receipt` on a call that ran means that its outcome has no row."""
    real = ledger_row.open_ledger

    class Refuses:
        def __init__(self, ledger):
            self.ledger = ledger

        def record(self, action, **row):
            if row["path"] != CONFIG:
                raise OSError("no space")
            return self.ledger.record(action, **row)
    monkeypatch.setattr(ledger_row, "open_ledger", lambda config: Refuses(real(config)))
    out = _run("proximo_call", method="PUT", path=CONFIG, args={"onboot": "1"}, confirm=True)
    assert out["intent"] and "receipt" not in out


@pytest.mark.parametrize("call", [
    {"method": "PUT", "path": CONFIG, "args": {"nosuch": "1"}},
    {"method": "PUT", "path": CONFIG, "args": {"vmid": "999"}},
])
def test_a_refusal_with_no_row_says_so_and_keeps_its_kind(wire, call):
    with pytest.raises(ProximoError) as before:
        _run("proximo_call", confirm=True, **call)
    _the_ledger_cannot_be_written()
    with pytest.raises(ProximoError) as after:
        _run("proximo_call", confirm=True, **call)
    assert type(after.value) is type(before.value) and "not in the ledger" not in str(before.value)
    assert str(after.value) == str(before.value) + "; 1 row of this call is not in the ledger: it could not be written"


def test_a_failed_read_with_no_row_says_so_on_the_doors(wire, capsys):
    import anyio
    wire.fail = httpx.ConnectError("down")
    _the_ledger_cannot_be_written()
    assert shell.main(["GET", "/version", "--remote", "pve"]) == 4
    assert "1 row of this call is not in the ledger" in capsys.readouterr().err

    async def ask():
        return await dispatch.call("proximo_read", {"path": "/version", "remote": "pve"}, estate=sites.at_start())
    with pytest.raises(dispatch.DispatchError, match="1 row of this call is not in the ledger"):
        anyio.run(ask)


def test_the_doctor_says_how_many_of_its_rows_are_absent(wire):
    _the_ledger_cannot_be_written()
    report = doctor.run()
    assert report["rows_not_written"] >= 1 and json.dumps(report["flags"]).count("could not be written") == 1
