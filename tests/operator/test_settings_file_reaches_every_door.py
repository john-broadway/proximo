"""The operator's env file reaches every core door.

The file is `~/.config/proximo/proximo.env`. If a door does not read it, a gate that is set in the
file (`PROXIMO_FORBID`) is inert with no message. `proximo.operator.settings` is the core's loader, and every
door calls it before its first env read, with the process environment winning. Each door test
stubs the step after the load and asserts the file's key had arrived by then.
"""
from __future__ import annotations

import os

import pytest

from conftest import door_token_file
from proximo.core import principal
from proximo.doors import shell as shell
from proximo.doors import start
from proximo.doors.mcp import stdio
from proximo.errors import ProximoError
from proximo.operator import settings


@pytest.fixture(autouse=True)
def _clean(monkeypatch, tmp_path):
    """The loader writes os.environ directly. Remove only the PROXIMO_* keys a test adds, and point
    the loader at a file under tmp_path so no real ~/.config is read."""
    monkeypatch.delenv("PROXIMO_SURFACES", raising=False)
    monkeypatch.setenv(settings.PATH_ENV, str(tmp_path / "proximo.env"))
    before = {k for k in os.environ if k.startswith("PROXIMO_")}
    yield
    for k in [k for k in os.environ if k.startswith("PROXIMO_") and k not in before]:
        os.environ.pop(k, None)
    principal.set_serving_door("mcp-stdio")   # `main_of` sets a process global; put it back


def _file(tmp_path, text: str) -> None:
    (tmp_path / "proximo.env").write_text(text)


# --- the loader ------------------------------------------------------------------------------

def test_parse_takes_proximo_keys_strips_export_and_quotes_skips_the_rest():
    got = settings.parse(["# c\n", "\n", "export PROXIMO_A='x y'\n", 'PROXIMO_B="q"\n', "PATH=/evil\n",
                         "LD_PRELOAD=x\n", "PROXIMO_C = bare \n", "noequals\n"])
    assert got == {"PROXIMO_A": "x y", "PROXIMO_B": "q", "PROXIMO_C": "bare"}


def test_load_fills_only_unset_keys_and_names_a_differing_shadow(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PROXIMO_FORBID", "from-env")
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", "same")
    _file(tmp_path, "PROXIMO_FORBID=from-file\nPROXIMO_LEDGER_LOG=same\nPROXIMO_STORE_DIR=/t\nPATH=/evil\n")
    loaded, shadowed = settings.load(prog="p")
    assert loaded == ["PROXIMO_STORE_DIR"] and shadowed == ["PROXIMO_FORBID"]
    assert os.environ["PROXIMO_FORBID"] == "from-env"      # the process environment wins
    assert os.environ["PROXIMO_STORE_DIR"] == "/t"
    assert os.environ["PATH"] != "/evil"
    err = capsys.readouterr().err
    assert "p: loaded 1 setting(s)" in err and "PROXIMO_FORBID" in err and "from-file" not in err


def test_load_is_a_silent_noop_without_a_file_and_quiet_when_asked(tmp_path, capsys):
    assert settings.load() == ([], [])
    _file(tmp_path, "PROXIMO_STORE_DIR=/t\n")
    assert settings.load(announce=False) == (["PROXIMO_STORE_DIR"], [])
    assert capsys.readouterr().err == ""


def test_the_control_the_loader_sees_its_own_failure(tmp_path):
    """The file's key must NOT be in the environment before the load. If it were, every door test
    below would pass on a key that was already there."""
    _file(tmp_path, "PROXIMO_STORE_DIR=/t\n")
    assert "PROXIMO_STORE_DIR" not in os.environ
    settings.load(announce=False)
    assert os.environ["PROXIMO_STORE_DIR"] == "/t"


# --- every door sources it before its first env read -----------------------------------------

def test_the_stdio_door_sources_the_file_before_it_builds(tmp_path, monkeypatch):
    _file(tmp_path, "PROXIMO_STORE_DIR=/from-file\n")
    seen = {}

    def _build(*a, **k):
        seen["store"] = os.environ.get("PROXIMO_STORE_DIR")
        raise ProximoError("stop here")
    monkeypatch.setattr(stdio, "build_server", _build)
    assert stdio.main([]) == 3
    assert seen["store"] == "/from-file"


def test_the_stdio_door_refuses_surfaces_like_the_network_doors(monkeypatch, capsys):
    monkeypatch.setenv("PROXIMO_SURFACES", "pve")
    monkeypatch.setattr(stdio, "build_server", lambda *a, **k: (_ for _ in ()).throw(AssertionError("built")))
    assert stdio.main([]) == 3
    assert "PROXIMO_SURFACES" in capsys.readouterr().err


def test_a_network_door_sources_the_file_before_it_reads_its_env(tmp_path, monkeypatch):
    _file(tmp_path, "PROXIMO_REST_PORT=45999\n")
    monkeypatch.setenv("PROXIMO_REST_TOKEN_FILE", door_token_file(tmp_path))     # with no token the door is not built
    seen = {}

    def _build(url, token, allowed):
        seen["url"] = url
        raise start.ProximoError("stop here")
    rc = start.main_of("proximo-rest", "rest", prefix="REST", default_port=41242, token_env="X",
                         help_="h", doc="d", extra_env="", argv=[], build=_build)
    assert rc == 3
    assert seen["url"] == "http://127.0.0.1:45999/"


def test_the_shell_door_sources_the_file_before_a_verb(tmp_path, monkeypatch):
    _file(tmp_path, "PROXIMO_STORE_DIR=/from-file\n")
    seen = {}
    monkeypatch.setattr(shell, "doctor_main",
                        lambda argv: seen.setdefault("store", os.environ.get("PROXIMO_STORE_DIR")) and 0)
    assert shell.main(["doctor"]) == 0
    assert seen["store"] == "/from-file"


# --- the order is the point: the file is read BEFORE the refusal reads the environment --------

def test_the_stdio_door_refuses_a_switch_set_only_in_the_file(tmp_path, monkeypatch, capsys):
    """The load comes before the refusal. With the load after it, a door would start with a
    PROXIMO_SURFACES that is in the file alone. Nothing would then say that it is not read."""
    _file(tmp_path, "PROXIMO_SURFACES=pve\n")
    monkeypatch.setattr(stdio, "build_server", lambda *a, **k: (_ for _ in ()).throw(AssertionError("built")))
    assert stdio.main([]) == 3
    assert "PROXIMO_SURFACES" in capsys.readouterr().err


def test_a_network_door_refuses_a_switch_set_only_in_the_file(tmp_path, monkeypatch, capsys):
    _file(tmp_path, "PROXIMO_SCOPE_PATH=/vms/100\n")
    rc = start.main_of("proximo-rest", "rest", prefix="REST", default_port=41242, token_env="X",
                         help_="h", doc="d", extra_env="", argv=[],
                         build=lambda *a: (_ for _ in ()).throw(AssertionError("built")))
    assert rc == 3
    assert "PROXIMO_SCOPE_PATH" in capsys.readouterr().err


# --- an allowlist is compared as the grant it is, and its refusal names its source --------------
# Capability `allowlist-compares-grants`: a reordered allowlist that holds the same ids is not reported
# as shadowed. A refusal says which store fed the value, and that only a restart applies an edit.

@pytest.fixture
def _fresh_state(monkeypatch):
    monkeypatch.setattr(settings, "_STATE", settings._fresh_state())


@pytest.mark.parametrize("key", ["PROXIMO_CT_ALLOWLIST", "PROXIMO_AGENT_ALLOWLIST"])
@pytest.mark.parametrize("env,file", [("101,102,103", "103,101,102"), ("101,102", " 102 , 101 ,"),
                                       ("*", "7,*"), ("101,101", "101")])
def test_same_ids_in_another_order_or_spacing_are_one_grant_not_shadowed(
        tmp_path, monkeypatch, capsys, _fresh_state, key, env, file):
    monkeypatch.setenv(key, env)
    _file(tmp_path, f"{key}={file}\n")
    loaded, shadowed = settings.load(prog="p")
    assert shadowed == [] and loaded == []
    assert "is hidden" not in capsys.readouterr().err


@pytest.mark.parametrize("key", ["PROXIMO_CT_ALLOWLIST", "PROXIMO_AGENT_ALLOWLIST"])
@pytest.mark.parametrize("env,file", [("101,102", "101,103"), ("101", "101,102"), ("101", "*"), ("", "101")])
def test_a_genuinely_different_grant_is_still_shadowed(tmp_path, monkeypatch, _fresh_state, key, env, file):
    monkeypatch.setenv(key, env)
    _file(tmp_path, f"{key}={file}\n")
    assert settings.load(announce=False)[1] == [key]


def test_a_non_allowlist_key_still_compares_as_raw_text(tmp_path, monkeypatch, _fresh_state):
    monkeypatch.setenv("PROXIMO_FORBID", "a,b")
    monkeypatch.setenv("PROXIMO_STORE_DIR", "/t")
    _file(tmp_path, "PROXIMO_FORBID=b,a\nPROXIMO_STORE_DIR=/t\n")
    assert settings.load(announce=False)[1] == ["PROXIMO_FORBID"]   # reordered text IS a difference here


def _refusal(lane: str, vmid: str) -> str:
    from proximo.core import gates
    r = gates.opt_in_refusal(lane, vmid)
    assert r is not None
    return r.reason


@pytest.mark.parametrize("lane,enable,allow", [("shell", "PROXIMO_ENABLE_EXEC", "PROXIMO_CT_ALLOWLIST"),
                                                ("agent", "PROXIMO_ENABLE_AGENT", "PROXIMO_AGENT_ALLOWLIST")])
def test_the_refusal_names_the_store_that_fed_the_allowlist_and_the_restart(
        tmp_path, monkeypatch, _fresh_state, lane, enable, allow):
    monkeypatch.setenv(enable, "1")
    secret = str(tmp_path)

    # fed by the env file
    monkeypatch.delenv(allow, raising=False)
    _file(tmp_path, f"{allow}=101\n")
    settings.load(announce=False)
    msg = _refusal(lane, "999")
    assert "env file" in msg and "restart" in msg and secret not in msg and "proximo.env" not in msg

    # fed by the process environment alone
    monkeypatch.setattr(settings, "_STATE", settings._fresh_state())
    monkeypatch.setenv(allow, "101")
    _file(tmp_path, "")
    settings.load(announce=False)
    msg = _refusal(lane, "999")
    assert "process environment" in msg and "env file" not in msg and "restart" in msg

    # both, the environment winning with a different grant: the file's copy is named dead
    monkeypatch.setattr(settings, "_STATE", settings._fresh_state())
    _file(tmp_path, f"{allow}=999\n")
    settings.load(announce=False)
    msg = _refusal(lane, "999")
    assert "process environment" in msg and "env file" in msg and "is hidden" in msg and "restart" in msg
    assert secret not in msg

    # both, same grant: no shadow claim
    monkeypatch.setattr(settings, "_STATE", settings._fresh_state())
    monkeypatch.setenv(allow, "101,102")
    _file(tmp_path, f"{allow}=102,101\n")
    settings.load(announce=False)
    assert "is hidden" not in _refusal(lane, "999")
