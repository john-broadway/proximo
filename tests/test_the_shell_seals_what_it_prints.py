"""The shell's one exit seal.

The tool doors escape every refusal and error at their exit (`mcpcompat._bounded`, `DispatchError`:
`rawdoor.plain`) and say a caller's own bytes through the bound helpers (`rawdoor.said`, `said_names`).
The shell does the same: every refusal, error and usage line it prints is escaped, and the caller's own
bytes it echoes hold at most `rawdoor.MAX_INPUT["value"]` characters per refusal. The vendor's error text
is escaped and never bounded. Each site the review drove is driven here with a right-to-left override, a tag
character and an ANSI escape, and with 60,000 characters; the exit codes are the shell's contract.
"""
from __future__ import annotations

import contextlib
import io
import os
import re

import httpx
import pytest

from proximo.core.doors import cli
from proximo.core.engine import engine, memory
from proximo.core.engine.errors import ProximoError

H = "a\u202eb\U000e0041c\x1b[31md"          # a right-to-left override, a tag character, an ANSI escape
Z = "Z" * 60_000
RAW = ("\u202e", "\U000e0041", "\x1b")
BOUND = 128                                 # MAX_INPUT["value"]: a caller's characters one refusal may hold


def _shell(argv: list[str]) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(argv)
        except SystemExit as e:                     # argparse's own exit, where a verb does not catch it
            code = e.code
    return code, out.getvalue() + err.getvalue()


def _run(text: str, ch: str = "Z") -> int:
    return max((len(m) for m in re.findall(f"{re.escape(ch)}+", text)), default=0)


@pytest.fixture
def env_free(monkeypatch, tmp_path):
    """No box configured; the ledger under tmp."""
    for var in [v for v in os.environ if v.startswith("PROXIMO_") and v != "PROXIMO_ENV_FILE"]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_AUDIT_LOG", str(tmp_path / "audit.log"))
    return tmp_path


@pytest.fixture
def registry(env_free, monkeypatch):
    path = env_free / "targets.toml"
    path.write_text('[targets.east]\nkind = "pve"\nbase_url = "https://east.invalid:8006/api2/json"\n')
    monkeypatch.setenv("PROXIMO_TARGETS", str(path))


#: every shell site of the review's findings 2 and 4 that says a caller's own bytes: (argv, exit code)
CALLER_SITES = {
    "a method": (lambda v: ["pve", v, "/nodes/pve1/status"], cli.EXIT_REFUSED),
    "an argument that is not k=v": (lambda v: ["pve", "GET", "/version", v], cli.EXIT_USAGE),
    "--target, no registry": (lambda v: ["pve", "GET", "/version", "--target", v], cli.EXIT_USAGE),
    "an unrecognised flag": (lambda v: ["pve", "GET", "/version", "--" + v], cli.EXIT_USAGE),
    "--wait not an integer": (lambda v: ["pve", "GET", "/version", "--wait", v], cli.EXIT_USAGE),
    "--wait=, not an integer": (lambda v: ["pve", "GET", "/version", "--wait=" + v], cli.EXIT_USAGE),
    "changed, an extra argument": (lambda v: ["changed", "local-lvm", v], cli.EXIT_USAGE),
    "learn --plane": (lambda v: ["learn", "--plane", v], cli.EXIT_USAGE),
    "where --plane": (lambda v: ["where", "--plane", v, "x"], cli.EXIT_USAGE),
    "changed --plane": (lambda v: ["changed", "--plane", v, "1h"], cli.EXIT_USAGE),
    "many unrecognised flags": (lambda v: ["pve", "GET", "/version", *(f"--n{i:05d}" for i in range(20_000)),
                                           "--" + v], cli.EXIT_USAGE),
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
def test_an_unknown_registry_target_is_escaped_and_bounded(registry, value):
    got, said = _shell(["pve", "GET", "/version", "--target", value])
    assert got == cli.EXIT_USAGE and "unknown target" in said
    assert not any(ch in said for ch in RAW) and _run(said) <= BOUND


#: the vendor's error text, as each door's caller meets it on the shell: (exception, exit code)
VENDOR = {
    "RuntimeError": (lambda t: RuntimeError(t), cli.EXIT_USAGE),
    "ProximoError": (lambda t: ProximoError(t), cli.EXIT_REFUSED),
    "HTTPStatusError": (lambda t: httpx.HTTPStatusError(
        t, request=httpx.Request("GET", "https://pve.invalid/x"),
        response=httpx.Response(500, request=httpx.Request("GET", "https://pve.invalid/x"))), cli.EXIT_VENDOR),
    "ConnectError": (lambda t: httpx.ConnectError(t), cli.EXIT_VENDOR),
}


def _failing(monkeypatch, exc):
    def boom(*a, **kw):
        raise exc
    monkeypatch.setattr(cli.engine, "execute", boom)


@pytest.mark.parametrize("kind", VENDOR, ids=VENDOR)
def test_a_vendor_error_on_the_shell_is_escaped(env_free, monkeypatch, kind):
    make, code = VENDOR[kind]
    _failing(monkeypatch, make(f"x{H}y"))
    got, said = _shell(["pve", "GET", "/version"])
    assert got == code and "x" in said and not any(ch in said for ch in RAW), said[:300]


@pytest.mark.parametrize("kind", VENDOR, ids=VENDOR)
def test_a_vendor_error_of_60000_characters_reaches_the_shell_whole(env_free, monkeypatch, kind):
    make, code = VENDOR[kind]
    _failing(monkeypatch, make("v" * 60_000))
    got, said = _shell(["pve", "GET", "/version"])
    assert got == code and "v" * 60_000 in said


def test_a_memory_verbs_refusal_is_escaped(env_free, monkeypatch):
    monkeypatch.setenv("PROXIMO_API_BASE_URL", "https://pve.invalid:8006/api2/json")

    def boom(*a, **kw):
        raise ProximoError(f"the taint marker {H} could not be written")
    monkeypatch.setattr(memory, "learn", boom)
    got, said = _shell(["learn"])
    assert got == cli.EXIT_REFUSED and "taint marker" in said and not any(ch in said for ch in RAW)


def test_a_short_argparse_message_and_a_short_value_are_said_whole(env_free):
    """The control: what is short and plain prints as it did."""
    got, said = _shell(["pve", "GET", "/version", "--wait", "soon"])
    assert got == cli.EXIT_USAGE and "argument --wait: invalid int value: 'soon'" in said
    got, said = _shell(["pve", "GET", "/version", "novalue"])
    assert got == cli.EXIT_USAGE and "argument 'novalue' is not k=v" in said
    got, said = _shell(["pve", "GET", "/version", "--nope"])
    assert got == cli.EXIT_USAGE and "unrecognized arguments: --nope" in said
    assert engine.resolve("pve", "GET", "/version").access == engine.READ


def test_argparse_colour_is_off_on_every_parser_the_shell_builds():
    """Python 3.14 colours argparse's usage with ANSI escapes on a terminal, and the seal would print them as
    escapes; every parser of the shell (subparsers included) has it off. 3.12 and 3.13 never read it."""
    ap = cli._Parser(prog="proximo-core x")
    sub = ap.add_subparsers(dest="cmd").add_parser("mint")
    assert ap.color is False and sub.color is False and isinstance(sub, cli._Parser)
