"""A variable that has a new name is refused when it is set with its old name (`docs/NAMES.md`, section 7).

Proximo never ignores it. With `PROXIMO_AUDIT_LOG` ignored, Proximo would start a second ledger at the
default path. With a pin, a key path or an anchor ignored, the chain would be checked against less than
the operator set. With a token file or a list of hosts of the REST door ignored, the door would start
with less than the operator set.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

import proximo
from conftest import DOOR_WAIT_SECONDS
from proximo.core import anchor, ledger, ledger_open, tools
from proximo.doors import shell as shell
from proximo.doors import start
from proximo.errors import ProximoError
from proximo.operator import settings

LEDGER = sorted(settings.RENAMED_ENV)
REST = sorted(settings.RENAMED_REST_ENV)
VALUE = "/planted/value-7f3a"


@pytest.fixture
def env(monkeypatch, tmp_path, estate):
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES"):
            monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    return tmp_path


def _sentence(old: str) -> str:
    new = {**settings.RENAMED_ENV, **settings.RENAMED_REST_ENV}[old]
    return (f"{old} is set, and Proximo does not read it: the name is {new}. "
            f"Set {new} to the same value, and unset {old}.")


def test_the_names_are_the_seven_of_the_ledger_and_the_four_of_the_rest_door():
    assert LEDGER == sorted(f"PROXIMO_AUDIT_{n}" for n in (
        "LOG", "KEY_PATH", "EXPECTED_HEAD", "ANCHOR_SINK", "ANCHOR_FILE_PATH", "ANCHOR_INTERVAL",
        "ANCHOR_REARM"))
    assert all(new == old.replace("_AUDIT_", "_LEDGER_") for old, new in settings.RENAMED_ENV.items())
    assert REST == sorted(f"PROXIMO_HTTP_{n}" for n in ("HOST", "PORT", "TOKEN_FILE", "ALLOWED_HOSTS"))
    assert all(new == old.replace("_HTTP_", "_REST_") for old, new in settings.RENAMED_REST_ENV.items())


@pytest.mark.parametrize("old", LEDGER)
def test_each_way_into_the_ledger_refuses_an_old_name(env, monkeypatch, old):
    monkeypatch.setenv(old, VALUE)
    said = _sentence(old)
    for way in (ledger.LedgerConfig.from_environment, ledger.read_entries, anchor.from_environment,
                lambda: ledger_open.open_ledger(ledger.LedgerConfig(str(env / "audit.log"))),
                lambda: tools.run("proximo_ledger_verify", {}, estate={}),
                lambda: tools.run("proximo_ledger_entries", {}, estate={})):
        with pytest.raises(ProximoError) as e:
            way()
        assert str(e.value) == said and VALUE not in str(e.value)
    assert not (env / "audit.log").exists()                      # no ledger was started


@pytest.mark.parametrize("old", LEDGER + REST)
def test_a_door_does_not_start_and_a_change_is_refused(env, monkeypatch, capsys, old):
    monkeypatch.setenv(old, VALUE)
    refusal = settings.retired_refusal()
    assert refusal is not None and refusal.reason == _sentence(old) and refusal.detail == {"env": old}
    assert start.refuse_surfaces("proximo-test") is True       # a door that serves does not start
    assert capsys.readouterr().err == f"proximo-test: {_sentence(old)}\n"


@pytest.mark.parametrize("old", LEDGER + REST)
def test_an_old_name_with_no_value_is_not_set(env, monkeypatch, old):
    monkeypatch.setenv(old, "  ")
    assert settings.retired_refusal() is None
    ledger.refuse_old_names()


def test_the_shell_says_the_refusal_of_the_ledger_and_reads_nothing(env, monkeypatch, capsys):
    monkeypatch.setenv("PROXIMO_AUDIT_LOG", VALUE)
    assert shell.main(["ledger", "verify"]) != 0
    err = capsys.readouterr().err
    assert _sentence("PROXIMO_AUDIT_LOG") in err and VALUE not in err


def test_the_new_names_are_the_ones_that_proximo_reads(env, monkeypatch, tmp_path):
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "named.log"))
    monkeypatch.setenv("PROXIMO_LEDGER_KEY_PATH", str(tmp_path / "named.key"))
    config = ledger.LedgerConfig.from_environment()
    assert (config.ledger_log_path, config.ledger_key_path) == (str(tmp_path / "named.log"),
                                                                str(tmp_path / "named.key"))
    assert settings.retired_refusal() is None


# --- the verbs of the shell that run past a removed switch, each in a real process ------------------

def _shell(tmp_path, old, *argv):
    """One verb of the shell in a new process. The command line is fixed by the test."""
    env = {"PATH": os.environ["PATH"], "HOME": str(tmp_path), "PROXIMO_ENV_FILE": str(tmp_path / "absent"),
           "PROXIMO_SITES": os.environ["PROXIMO_SITES"], "PROXIMO_LEDGER_LOG": str(tmp_path / "named.log"),
           old: VALUE}
    argv = [sys.executable, "-m", "proximo.doors.shell", *argv]
    return subprocess.run(argv, env=env, cwd=tmp_path, capture_output=True, text=True,  # noqa: S603
                          timeout=DOOR_WAIT_SECONDS, check=False)


@pytest.mark.parametrize("old", ["PROXIMO_AUDIT_LOG", "PROXIMO_AUDIT_KEY_PATH", "PROXIMO_AUDIT_ANCHOR_SINK"])
def test_the_doctor_says_an_old_name_of_the_ledger_as_its_one_finding_and_reads_no_ledger(env, old):
    """The doctor does not know which ledger the operator means, so it reads none and writes none."""
    done = _shell(env, old, "doctor")
    report = json.loads(done.stdout)
    assert (done.returncode, done.stderr) == (3, "")
    assert report == {"doctor": "proximo-shell", "version": proximo.__version__, "retired": [_sentence(old)],
                      "complete": False, "flags": [
        f"a variable of the ledger is set with its old name, and the doctor read no ledger: {_sentence(old)}"]}
    assert sorted(p.name for p in env.iterdir() if p.suffix in (".log", ".key")) == []


def test_the_doctor_writes_its_whole_report_for_an_old_name_of_the_rest_door(env):
    done = _shell(env, "PROXIMO_HTTP_PORT", "doctor")
    report = json.loads(done.stdout)
    assert _sentence("PROXIMO_HTTP_PORT") in report["retired"] and "ledger" in report and "Traceback" not in done.stderr


@pytest.mark.parametrize("old", ["PROXIMO_AUDIT_LOG", "PROXIMO_HTTP_PORT"])
def test_mint_runs_with_an_old_name_set(env, old):
    """`mint` prints what an operator runs on the vendor. It reads no ledger."""
    assert _shell(env, old, "mint", "pve").returncode == 0
