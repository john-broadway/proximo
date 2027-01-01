"""`where`, `uses` and `learn` at the shell door."""
from __future__ import annotations

import json

import pytest

from estate_memory_remote import LISTS, URL, _Config, _feed_all, _Wire
from proximo.core import engine
from proximo.doors import shell as shell
from proximo.estate import memory


@pytest.fixture
def config(tmp_path):
    return _Config("pve", URL, "/dev/null", ledger_log_path=str(tmp_path / "audit.log"))


@pytest.fixture
def vendor(monkeypatch):
    w = _Wire(LISTS)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    return w


# --- the shell door -------------------------------------------------------------------------------

@pytest.fixture
def door(config, vendor, monkeypatch, estate):
    estate.one("pve", base_url=URL)                                # one remote: a verb names none
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", config.ledger_log_path)     # the door's ledger is the test's
    _feed_all(config)
    return config


def test_the_shell_door_answers_where_and_uses(door, capsys):
    assert shell.main(["where", "105"]) == shell.EXIT_OK
    out = json.loads(capsys.readouterr().out)
    assert out["matches"][0]["paths"][0] == "GET /nodes/pve1/lxc/105/status/current"
    assert shell.main(["uses", "local"]) == shell.EXIT_OK
    assert json.loads(capsys.readouterr().out)["guests"][0]["guest"] == "lxc/105"
    assert shell.main(["where", "999"]) == shell.EXIT_OK          # an honest "not in memory" is an answer
    assert json.loads(capsys.readouterr().out)["found"] is False


def test_the_shell_door_refuses_a_verb_it_cannot_answer_as_the_callers_mistake(door, monkeypatch, capsys, estate):
    def refused(argv):
        capsys.readouterr()
        assert shell.main(argv) == shell.EXIT_USAGE
        return capsys.readouterr().err

    assert "words" in refused(["where"])
    assert "unknown remote" in refused(["where", "105", "--remote", "nope"])
    real = memory.shape
    monkeypatch.setattr(memory, "shape", lambda product: None)
    assert "the estate memory has no shape for pve" in refused(["where", "105"])   # a product with no shape
    monkeypatch.setattr(memory, "shape", real)
    estate.none()
    assert "no sites file" in refused(["where", "105"])       # no remote: never the URL ""
    estate.one("pve", base_url=URL)
    assert shell.main(["where", "105"]) == shell.EXIT_OK           # the control: the same verb answers
    monkeypatch.setenv("PROXIMO_MEMORY", "off")
    assert "PROXIMO_MEMORY" in refused(["where", "105"])


def test_the_shell_door_learns(door, capsys):
    assert shell.main(["learn"]) == shell.EXIT_OK
    out = json.loads(capsys.readouterr().out)
    assert out["complete"] is True and out["source"] == "live"
