"""Every door refuses a retired switch at start; the shell door too. Without that refusal, a shell READ
with `PROXIMO_AUDIT_KEYED=off` and an unkeyed log would seal the log with no message. The door says it
before anything runs."""
from __future__ import annotations

import pytest

from proximo.doors import shell as shell


@pytest.mark.parametrize("env,value", [
    ("PROXIMO_AUDIT_KEYED", "off"), ("PROXIMO_SCOPE_PATH", "/etc/proximo/scope.json"),
                                       ("PROXIMO_ARM_TTL", "3600"),
    ("PROXIMO_CALLER_KEYS_DIR", "/etc/proximo/callers"),
    ("PROXIMO_A2A_SIGNING_KEY_FILE", "/etc/proximo/a2a.pem"),
    ("PROXIMO_LEDGER_ANCHOR_URL", "https://pins.example.com/head"),
    ("PROXIMO_AUDIT_ANCHOR_TOKEN_PATH", "/etc/proximo/anchor-token")])
def test_a_read_at_the_shell_door_is_refused_while_a_retired_switch_is_set(monkeypatch, capsys, env, value):
    monkeypatch.setenv(env, value)
    assert shell.main(["GET", "/nodes/{node}/status", "--plan", "--remote", "pve"]) == shell.EXIT_USAGE
    assert f"{env} is set, and the core does not read it" in capsys.readouterr().err


@pytest.mark.parametrize("env", ["PROXIMO_API_BASE_URL", "PROXIMO_TOKEN_PATH", "PROXIMO_ARM_SOURCE",
                                 "PROXIMO_FINGERPRINT", "PROXIMO_PBS_TOKEN_PATH", "PROXIMO_TARGETS"])
def test_a_read_at_the_shell_door_is_refused_while_a_variable_of_a_remote_is_set(monkeypatch, capsys, env):
    """A variable for a field of a remote, or for a file of remotes: the operator expects it
    to apply, and Proximo does not read it. The door says so and runs nothing."""
    monkeypatch.setenv(env, "x")
    assert shell.main(["GET", "/nodes/{node}/status", "--plan", "--remote", "pve"]) == shell.EXIT_USAGE
    said = capsys.readouterr()
    assert f"{env} is set" in said.err and "PROXIMO_SITES" in said.err and said.out == ""


@pytest.mark.parametrize("env,value", [("PROXIMO_AUDIT_KEYED", "true"), ("PROXIMO_ARM_TTL", "0")])
def test_a_value_that_asks_for_what_the_core_does_refuses_nothing(monkeypatch, capsys, env, value):
    monkeypatch.setenv(env, value)
    assert shell.main(["GET", "/nodes/{node}/status", "--plan", "--remote", "pve"]) == 0
    assert "does not read it" not in capsys.readouterr().err
