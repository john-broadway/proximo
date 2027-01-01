"""A row of a call names the door that ran it, with a caller name or without one.

A row has a principal only when the caller has a name, so the door is not written only inside the
principal. Which door ran a call is a fact about the call: without it, a ledger of four doors does not
say which door ran each row.
"""
from __future__ import annotations

import json
import os

import pytest

from conftest import DOOR_WAIT_SECONDS, wait_for_door
from proximo.core import engine, ledger, ledger_open, ledger_row, principal


@pytest.fixture
def log(monkeypatch, tmp_path):
    for var in [v for v in os.environ if v.startswith("PROXIMO_") and v not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES")]:
        monkeypatch.delenv(var)
    path = tmp_path / "audit.log"
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(path))
    return path


def _write() -> None:
    row = engine.resolve("pve", "GET", "/version")
    ledger_row.write(None, "execute", row, outcome="ok", called="/version", detail={})


def _rows(path) -> list[dict]:
    return [json.loads(line) for line in path.read_text().splitlines()]


@pytest.mark.parametrize("door", ["shell", "mcp-stdio", "mcp-http", "rest", "a2a"])
def test_a_row_with_no_caller_names_its_door(log, door):
    principal.set_serving_door(door)
    _write()
    assert _rows(log)[-1]["principal"] == {"door": door}


def test_a_row_with_no_caller_has_no_empty_name(log):
    """`id: ""` would read as a caller whose name is empty. The door stands alone."""
    principal.set_serving_door("rest")
    _write()
    assert set(_rows(log)[-1]["principal"]) == {"door"}


def test_the_control_a_process_that_is_not_a_door_names_no_door(log):
    """A script that imports the core starts no door. Its row must not say `mcp-stdio`: no door ran that call."""
    principal._door = None
    _write()
    assert "principal" not in _rows(log)[-1]


def test_a_process_that_is_not_a_door_and_has_a_caller_name_names_the_caller_and_no_door(log, monkeypatch):
    """A script that imports the core with `PROXIMO_PRINCIPAL` set, or a program that embeds a perimeter and
    starts no door: the row does not say `door: mcp-stdio`. It names who asked, and
    no door. The reader shows the row as it is, and the chain verifies."""
    principal._door = None
    monkeypatch.setenv("PROXIMO_PRINCIPAL", "the-night-job")
    _write()
    assert _rows(log)[-1]["principal"] == {"id": "the-night-job", "via": "spawn"}


def test_a_row_of_an_earlier_release_with_a_verified_caller_still_reads_and_verifies(log, monkeypatch):
    """A network door of an earlier release read a signed badge, and its row says `via: verified`."""
    monkeypatch.setattr(ledger_row, "ledger_principal", lambda: {"id": "agent-x", "via": "verified"})
    _write()
    shown = ledger.read_entries()["entries"][0]
    assert shown["principal"] == {"id": "agent-x", "via": "verified"} and "note" not in shown
    assert ledger_open.open_ledger(ledger.LedgerConfig.from_environment()).verify().ok is True


def test_a_named_caller_keeps_the_three_fields(log, monkeypatch):
    monkeypatch.setenv("PROXIMO_PRINCIPAL", "the-night-job")
    principal.set_serving_door("shell")
    _write()
    assert _rows(log)[-1]["principal"] == {"id": "the-night-job", "via": "spawn", "door": "shell"}


def test_the_reader_shows_the_door_and_still_says_no_caller_was_recorded(log):
    principal.set_serving_door("mcp-http")
    _write()
    shown = ledger.read_entries()["entries"][0]
    assert shown["principal"] == {"door": "mcp-http"}
    assert shown["note"].startswith("no caller recorded on this entry")
    assert "no principal" not in shown["note"]          # the row has a `principal` key: the note does not deny it


def test_the_ledger_still_verifies_with_rows_of_both_kinds(log, monkeypatch):
    principal._door = None
    _write()
    principal.set_serving_door("shell")
    _write()
    monkeypatch.setenv("PROXIMO_PRINCIPAL", "walker")
    _write()
    got = ledger_open.open_ledger(ledger.LedgerConfig.from_environment()).verify()
    assert got.ok is True
    assert ["principal" in r for r in _rows(log)] == [False, True, True]


# --- each door gives its name -------------------------------------------------------------------------
#
# The module starts with no door name, so a door that does not give its name writes rows with no door.
# Each door is held to it here, by what it does and not by what it says.

def test_the_mcp_door_on_standard_input_and_output_names_itself_in_its_rows(tmp_path):
    import pathlib
    import subprocess
    import sys

    sites = tmp_path / "sites.toml"
    token = tmp_path / "t.token"
    token.write_text("u@pam!t=00000000-0000-0000-0000-000000000000")
    token.chmod(0o600)
    sites.write_text(f'[sites.lab.pve]\nproduct = "pve"\nbase_url = "https://pve.invalid:8006"\n'
                     f'token_path = "{token}"\n')
    sites.chmod(0o600)
    log = tmp_path / "audit.log"
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path), "PROXIMO_ENV_FILE": str(tmp_path / "none.env"),
           "PROXIMO_SITES": str(sites), "PROXIMO_LEDGER_LOG": str(log),
           "PYTHONPATH": str(pathlib.Path(__file__).resolve().parents[2] / "src")}   # this tree, not another
    done = subprocess.run([sys.executable, "-m", "proximo.doors.mcp.stdio"], input=b"", env=env,
                          capture_output=True, timeout=DOOR_WAIT_SECONDS, check=False)
    assert log.exists(), done.stderr.decode()[-400:]
    doors = {r["action"]: r.get("principal") for r in _rows(log) if r["action"] in ("door_start", "door_end")}
    assert doors == {"door_start": {"door": "mcp-stdio"}, "door_end": {"door": "mcp-stdio"}}


def test_each_door_gives_its_name_when_it_starts():
    """Five doors. Three start through `doors.start.main_of`, which gives the name; the two others give
    it themselves. A sixth door that gives no name fails here, by its file."""
    import pathlib

    from proximo import doors
    root = pathlib.Path(doors.__file__).parent
    texts = {str(p.relative_to(root)): p.read_text(encoding="utf-8") for p in root.rglob("*.py")}
    has_main = sorted(name for name, text in texts.items() if "\ndef main(" in text and "\nDOOR = " in text)
    assert has_main == ["a2a.py", "mcp/http.py", "mcp/stdio.py", "rest.py", "shell.py"]
    for name in has_main:
        text = (root / name).read_text(encoding="utf-8")
        assert "set_serving_door(DOOR)" in text or "main_of(PROG, DOOR" in text, name
    assert "set_serving_door(door)" in (root / "start.py").read_text(encoding="utf-8")



def _a_door_env(tmp_path) -> tuple[dict, os.PathLike]:
    import pathlib

    sites = tmp_path / "sites.toml"
    token = tmp_path / "t.token"
    token.write_text("u@pam!t=00000000-0000-0000-0000-000000000000")
    token.chmod(0o600)
    sites.write_text(f'[sites.lab.pve]\nproduct = "pve"\nbase_url = "https://pve.invalid:8006"\n'
                     f'token_path = "{token}"\n')
    sites.chmod(0o600)
    log = tmp_path / "audit.log"
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path), "PROXIMO_ENV_FILE": str(tmp_path / "none.env"),
           "PROXIMO_SITES": str(sites), "PROXIMO_LEDGER_LOG": str(log),
           "PYTHONPATH": str(pathlib.Path(__file__).resolve().parents[2] / "src")}   # this tree, not another
    return env, log


def test_the_shell_door_names_itself_in_the_row_of_a_call(tmp_path):
    """The call cannot reach a vendor (`pve.invalid`). Its row is written all the same, by this door."""
    import subprocess
    import sys

    env, log = _a_door_env(tmp_path)
    done = subprocess.run([sys.executable, "-m", "proximo.doors.shell", "GET", "/version"], env=env,
                          capture_output=True, timeout=DOOR_WAIT_SECONDS, check=False)
    assert log.exists(), done.stderr.decode()[-400:]
    rows = [r for r in _rows(log) if r.get("path") == "/version"]
    assert rows and all(r["principal"] == {"door": "shell"} for r in rows), rows


@pytest.mark.parametrize(("module", "door", "var"), [
    ("proximo.doors.rest", "rest", "REST"),
    ("proximo.doors.mcp.http", "mcp-http", "MCP_HTTP"),
    ("proximo.doors.a2a", "a2a", "A2A"),
])
def test_a_network_door_names_itself_in_its_rows(tmp_path, module, door, var):
    """Each network door is started as a process, as an operator starts it, and its own `door_start`
    row is read. The row is written before the door listens: this holds the name, not that it serves."""
    pytest.importorskip({"rest": "starlette", "mcp-http": "mcp", "a2a": "a2a"}[door])
    import socket
    import subprocess
    import sys

    env, log = _a_door_env(tmp_path)
    bearer = tmp_path / "bearer"
    bearer.write_text("b" * 64)
    bearer.chmod(0o600)
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    env |= {f"PROXIMO_{var}_TOKEN_FILE": str(bearer), f"PROXIMO_{var}_PORT": str(port)}
    errors = tmp_path / "door.err"                       # a file, so that a full pipe cannot stop the door
    with errors.open("wb") as err_to:
        proc = subprocess.Popen([sys.executable, "-m", module], env=env,  # noqa: S603 -- this interpreter, a fixed module
                                stdout=subprocess.DEVNULL, stderr=err_to)

    def started() -> list[dict]:
        try:
            return [r for r in _rows(log) if r["action"] == "door_start"] if log.exists() else []
        except json.JSONDecodeError:                      # read while the door wrote a row: look again
            return []
    try:
        wait_for_door(proc, lambda: bool(started()), lambda: errors.read_text(errors="replace"))
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    assert started()[0]["principal"] == {"door": door}
