"""Every console entrypoint must answer --help by PRINTING USAGE and EXITING, never by binding a
socket or starting the stdin loop.

An entrypoint that does not parse argv serves until someone kills it: `proximo-rest --help` would bind
127.0.0.1:41242. The three network doors parse through `main_of`, the stdio door
through its own `main`. The guard fires before any config read and before the optional-extra
probe, so these tests also stand on a wheel without the [rest]/[a2a]/[mcp-http] extras.
"""
from __future__ import annotations

import pytest

from proximo.doors.mcp import stdio


@pytest.fixture(autouse=True)
def _no_estate(estate):
    # No sites file: if the guard did NOT fire, the serve path would fail on the missing sites
    # file or try to bind. The serve path never returns 0 with usage. So rc 0 + usage proves the entrypoint
    # short-circuits before any config read or socket bind.
    estate.none()


@pytest.mark.parametrize(("mod", "prog", "flag", "env", "port"), [
    ("proximo.doors.rest", "proximo-rest", "--help", "PROXIMO_REST_", "41242"),
    ("proximo.doors.mcp.http", "proximo-mcp-http", "-h", "PROXIMO_MCP_HTTP_", "41243"),
    ("proximo.doors.a2a", "proximo-a2a", "--help", "PROXIMO_A2A_", "41241"),
])
def test_a_network_door_answers_help_with_usage_and_returns_zero(mod, prog, flag, env, port, capsys):
    import importlib  # noqa: PLC0415
    rc = importlib.import_module(mod).main([flag])
    out = capsys.readouterr().out
    assert rc == 0
    assert prog in out and env in out and port in out


def test_the_stdio_door_answers_help_with_usage_and_returns_zero(capsys):
    from proximo.doors.mcp.stdio import main  # noqa: PLC0415
    rc = main(["--help"])
    out = capsys.readouterr().out
    assert rc == 0
    assert out.startswith("usage: proximo-mcp-stdio ") and "PROXIMO_SITES" in out
    assert "The verbs of an operator are on the shell door: `proximo-shell doctor`." in out


def test_the_stdio_door_refuses_an_unknown_argument_before_any_build(monkeypatch, capsys):
    monkeypatch.setattr(stdio, "build_server", lambda *a, **k: (_ for _ in ()).throw(AssertionError("built")))
    assert stdio.main(["--serve-please"]) == 3
    err = capsys.readouterr().err
    assert err.startswith("proximo-mcp-stdio: unknown argument") and "usage: proximo-mcp-stdio" in err


@pytest.mark.parametrize("verb", ["mint", "doctor", "arm", "disarm", "instructions", "runbook",
                                  "ledger", "audit", "find"])
def test_the_stdio_command_has_no_verbs(monkeypatch, capsys, verb):
    """A command of a door that serves has no verbs (`docs/NAMES.md`, section 3). A verb of the shell
    door is an unknown argument here. The shell door is not called, and no server is built."""
    from proximo.doors import shell as shell  # noqa: PLC0415
    monkeypatch.setattr(shell, "main", lambda argv: (_ for _ in ()).throw(AssertionError("the shell ran")))
    monkeypatch.setattr(stdio, "build_server", lambda *a, **k: (_ for _ in ()).throw(AssertionError("built")))
    assert stdio.main([verb, "pve"]) == 3
    assert capsys.readouterr().err.startswith(f"proximo-mcp-stdio: unknown argument '{verb}'\n")


def test_the_image_smoke_greps_for_what_the_door_prints(capsys):
    """The GHCR release job runs `proximo-mcp-stdio --help` in the built image and greps its output. A
    pattern that the door does not print fails the build on a working image. Read the pattern from the
    workflow itself, never a copy of it."""
    import re  # noqa: PLC0415
    from pathlib import Path  # noqa: PLC0415

    from proximo.doors.mcp.stdio import main  # noqa: PLC0415
    wf = (Path(__file__).parents[2] / ".github" / "workflows" / "release.yml").read_text()
    step = wf[wf.index("The entrypoint must actually run"):]
    pattern = re.search(r"grep -q '([^']+)'", step).group(1)
    assert main(["--help"]) == 0
    assert pattern in capsys.readouterr().out, pattern


def test_an_unknown_argument_with_a_hidden_character_or_over_the_limit_is_not_printed_raw(capsys):
    """The stdio command prints the argument that it does not know. A hidden character shows as its escape, and
    an argument over the input limit shows as its length and fingerprint."""
    from proximo.doors.mcp import stdio

    assert stdio.main(["a\u202eb"]) == 3
    err = capsys.readouterr().err
    assert "\u202e" not in err and "\\u202e" in err
    assert stdio.main(["x" * 5000]) == 3
    err = capsys.readouterr().err
    assert "x" * 100 not in err and "[5000 chars sha256:" in err
