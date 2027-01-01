"""The shell lanes' wait is the operator's to set: `PROXIMO_SHELL_TIMEOUT`, whole seconds from 1 to
600, unset is 60. A value that is set and is not that refuses the shell call before anything
dials, naming the variable: a wait the operator did not mean is never guessed. No argument a model sends moves it."""

from __future__ import annotations

import subprocess

import pytest

from proximo.doctor import doctor
from proximo.errors import ProximoError
from proximo.vendor import pct

EXEC = "/nodes/pve1/lxc/105/exec"


def _client():
    """The SSH client for `EXEC` on the pve remote of the sites file."""
    from proximo.operator import sites
    return pct.client(sites.remote("lab", "pve"), path=EXEC)


@pytest.fixture
def recorded(monkeypatch, estate):
    seen: list[int] = []

    def _run(argv, timeout):
        seen.append(timeout)
        raise subprocess.TimeoutExpired(argv, timeout)

    monkeypatch.setattr(pct, "_run", _run)
    estate.change("pve", nodes={"pve1": "pve1"})     # the SSH destination of the node in `EXEC`
    return seen


def _dial():
    client = _client()
    with pytest.raises(ProximoError) as ei:
        client.call("POST", EXEC, {"command": ["uptime"]})
    return client, str(ei.value)


def test_unset_is_sixty_seconds(recorded, monkeypatch):
    monkeypatch.delenv(pct.TIMEOUT_ENV, raising=False)
    client, said = _dial()
    assert client.timeout == 60 and recorded == [60] and "within 60s" in said


@pytest.mark.parametrize("value,seconds", [("180", 180), (" 600 ", 600), ("1", 1)])
def test_a_set_value_is_the_wait_the_ssh_child_gets(recorded, monkeypatch, value, seconds):
    monkeypatch.setenv(pct.TIMEOUT_ENV, value)
    client, said = _dial()
    assert client.timeout == seconds and recorded == [seconds] and f"within {seconds}s" in said


@pytest.mark.parametrize("value", ["0", "601", "90000", "-5", "60.5", "1e3", "sixty", "60s", "١٢٠"])
def test_anything_else_refuses_before_anything_dials(recorded, monkeypatch, value):
    monkeypatch.setenv(pct.TIMEOUT_ENV, value)
    with pytest.raises(ProximoError) as ei:
        _client()
    said = str(ei.value)
    assert pct.TIMEOUT_ENV in said and "1 to 600" in said and recorded == []
    assert value.strip() not in said or value.strip() in ("0", "600")   # the bound is named, the junk is not echoed


def test_an_empty_value_is_unset(recorded, monkeypatch):
    monkeypatch.setenv(pct.TIMEOUT_ENV, "  ")
    assert _client().timeout == 60


def test_doctor_reports_the_effective_wait_and_a_garbled_one(monkeypatch):
    monkeypatch.setenv(pct.TIMEOUT_ENV, "240")
    rep = doctor.run()
    assert rep["pillars"]["DIAGNOSE"]["shell_timeout"] == 240
    monkeypatch.setenv(pct.TIMEOUT_ENV, "lots")
    rep = doctor.run()
    assert rep["pillars"]["DIAGNOSE"]["shell_timeout"] is None
    flags = [f for f in rep["flags"] if f.startswith("the shell timeout is garbled")]
    assert len(flags) == 1 and "lots" not in flags[0]
