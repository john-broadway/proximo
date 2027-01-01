"""The shell's one exit seal.

The tool doors escape every refusal and error at their exit (`DispatchError`:
`echo.plain`) and say a caller's own bytes through the bound helpers (`echo.said`, `said_names`).
The shell does the same: every refusal, error and usage line it prints is escaped, and the caller's own
bytes it echoes hold at most `echo.MAX_INPUT["value"]` characters per refusal. The vendor's error text
is escaped and never bounded.

The tests drive each site below with a right-to-left override, a tag
character and an ANSI escape, and with 60,000 characters. The exit codes are the shell's contract.
"""
from __future__ import annotations

import contextlib
import io
import os
import re

import httpx
import pytest

from proximo.core import engine
from proximo.core.row import READ
from proximo.doors import shell as shell
from proximo.errors import ProximoError

H = "a\u202eb\U000e0041c\x1b[31md"          # a right-to-left override, a tag character, an ANSI escape
Z = "Z" * 60_000
RAW = ("\u202e", "\U000e0041", "\x1b")
BOUND = 128                                 # MAX_INPUT["value"]: a caller's characters one refusal may hold


def _shell(argv: list[str]) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = shell.main(argv)
        except SystemExit as e:                     # argparse's own exit, where a verb does not catch it
            code = e.code
    return code, out.getvalue() + err.getvalue()


def _run(text: str, ch: str = "Z") -> int:
    return max((len(m) for m in re.findall(f"{re.escape(ch)}+", text)), default=0)


@pytest.fixture
def env_free(monkeypatch, tmp_path, estate):
    """One remote (`lab/pve`), so a call names none; the ledger under tmp."""
    estate.one("pve")
    for var in [v for v in os.environ if v.startswith("PROXIMO_") and v not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES")]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    return tmp_path


#: shell sites that say a caller's own bytes: (argv, exit code)
CALLER_SITES = {
    "a method": (lambda v: [v, "/nodes/pve1/status"], shell.EXIT_REFUSED),
    "an argument that is not k=v": (lambda v: ["GET", "/version", v], shell.EXIT_USAGE),
    "--site, a name that is not there": (lambda v: ["GET", "/version", "--site", v], shell.EXIT_USAGE),
    "--remote, a name that is not there": (lambda v: ["GET", "/version", "--remote", v], shell.EXIT_USAGE),
    "an unrecognised flag": (lambda v: ["GET", "/version", "--" + v], shell.EXIT_USAGE),
    "--wait not an integer": (lambda v: ["GET", "/version", "--wait", v], shell.EXIT_USAGE),
    "--wait=, not an integer": (lambda v: ["GET", "/version", "--wait=" + v], shell.EXIT_USAGE),
    "uses, an extra argument": (lambda v: ["uses", "local-lvm", v], shell.EXIT_USAGE),
    "learn --site": (lambda v: ["learn", "--site", v], shell.EXIT_USAGE),
    "where --remote": (lambda v: ["where", "--remote", v, "x"], shell.EXIT_USAGE),
    "uses --site": (lambda v: ["uses", "--site", v, "local"], shell.EXIT_USAGE),
    "many unrecognised flags": (lambda v: ["GET", "/version", *(f"--n{i:05d}" for i in range(20_000)),
                                           "--" + v], shell.EXIT_USAGE),
}


@pytest.mark.parametrize("site", CALLER_SITES, ids=CALLER_SITES)
@pytest.mark.parametrize("value", [H, Z], ids=["hidden", "60000"])
def test_every_shell_site_escapes_and_bounds_a_callers_bytes(env_free, site, value):
    argv, code = CALLER_SITES[site]
    got, said = _shell(argv(value))
    assert got == code, said[:300]
    assert not any(ch in said for ch in RAW), said[:300]
    assert _run(said) <= BOUND, _run(said)
    names = re.findall(r"n\d{5}", said)                     # the many flags: a few of them, in total
    assert len(names) * len("--n00000") <= BOUND, len(names)


@pytest.mark.parametrize("value", [H, Z], ids=["hidden", "60000"])
def test_an_unknown_site_or_remote_is_escaped_and_bounded(env_free, value):
    got, said = _shell(["GET", "/version", "--site", value])
    assert got == shell.EXIT_USAGE and "unknown site" in said
    assert not any(ch in said for ch in RAW) and _run(said) <= BOUND
    got, said = _shell(["GET", "/version", "--remote", value])
    assert got == shell.EXIT_USAGE and "unknown remote" in said
    assert not any(ch in said for ch in RAW) and _run(said) <= BOUND


#: the vendor's error text, as each door's caller meets it on the shell: (exception, exit code)
VENDOR = {
    "RuntimeError": (lambda t: RuntimeError(t), shell.EXIT_USAGE),
    "ProximoError": (lambda t: ProximoError(t), shell.EXIT_REFUSED),
    "HTTPStatusError": (lambda t: httpx.HTTPStatusError(
        t, request=httpx.Request("GET", "https://pve.invalid/x"),
        response=httpx.Response(500, request=httpx.Request("GET", "https://pve.invalid/x"))), shell.EXIT_VENDOR),
    "ConnectError": (lambda t: httpx.ConnectError(t), shell.EXIT_VENDOR),
}


def _failing(monkeypatch, exc):
    def boom(*a, **kw):
        raise exc
    monkeypatch.setattr(shell.engine, "execute", boom)


@pytest.mark.parametrize("kind", VENDOR, ids=VENDOR)
def test_a_vendor_error_on_the_shell_is_escaped(env_free, monkeypatch, kind):
    make, code = VENDOR[kind]
    _failing(monkeypatch, make(f"x{H}y"))
    got, said = _shell(["GET", "/version"])
    assert got == code and "x" in said and not any(ch in said for ch in RAW), said[:300]


@pytest.mark.parametrize("kind", VENDOR, ids=VENDOR)
def test_a_vendor_error_of_60000_characters_reaches_the_shell_whole(env_free, monkeypatch, kind):
    make, code = VENDOR[kind]
    _failing(monkeypatch, make("v" * 60_000))
    got, said = _shell(["GET", "/version"])
    assert got == code and "v" * 60_000 in said


def test_a_memory_verbs_refusal_is_escaped(env_free, monkeypatch):
    def boom(*a, **kw):
        raise ProximoError(f"the taint marker {H} could not be written")
    monkeypatch.setattr(engine, "learn", boom)
    got, said = _shell(["learn"])
    assert got == shell.EXIT_REFUSED and "taint marker" in said and not any(ch in said for ch in RAW)


def test_a_short_argparse_message_and_a_short_value_are_said_whole(env_free):
    """The control: what is short and plain prints unchanged."""
    got, said = _shell(["GET", "/version", "--wait", "soon"])
    assert got == shell.EXIT_USAGE and "argument --wait: invalid int value: 'soon'" in said
    got, said = _shell(["GET", "/version", "novalue"])
    assert got == shell.EXIT_USAGE and "argument 'novalue' is not k=v" in said
    got, said = _shell(["GET", "/version", "--nope"])
    assert got == shell.EXIT_USAGE and "unrecognized arguments: --nope" in said
    assert engine.resolve("pve", "GET", "/version").access == READ


def test_argparse_colour_is_off_on_every_parser_the_shell_builds():
    """Python 3.14 colours argparse's usage with ANSI escapes on a terminal, and the seal would print them as
    escapes. So every parser of the shell (subparsers included) has the colour off. 3.13 never reads the setting."""
    ap = shell._Parser(prog="proximo-shell x")
    sub = ap.add_subparsers(dest="cmd").add_parser("mint")
    assert ap.color is False and sub.color is False and isinstance(sub, shell._Parser)
