"""The installed version is easy to see: `--version` on every console script
exits 0 and prints it, and `proximo-shell doctor` carries the same string in its JSON `version`. One source:
`proximo.__version__`, the one `doctor` prints."""
from __future__ import annotations

import contextlib
import io
import json
import tomllib
from pathlib import Path

import pytest

import proximo
import test_doctor_reports_what_stands

# the doctor tests' estate: one remote, one wire
proxmox = test_doctor_reports_what_stands.proxmox
ROOT = Path(__file__).resolve().parent.parent.parent


def _scripts() -> dict[str, str]:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["scripts"]


def _entry(entry_point: str):
    module, _, func = entry_point.partition(":")
    return getattr(__import__(module, fromlist=[func]), func)


def _run_main(entry_point: str, argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    code: int | str | None = 0
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = _entry(entry_point)(argv)
        except SystemExit as e:
            code = e.code
    return (code if isinstance(code, int) else 0), out.getvalue(), err.getvalue()


def test_the_package_declares_the_console_scripts_this_test_walks():
    assert set(_scripts()) == {"proximo-mcp-stdio", "proximo-mcp-http", "proximo-rest", "proximo-a2a",
                               "proximo-shell", "proximo"}


@pytest.mark.parametrize("name", ["proximo-mcp-stdio", "proximo-mcp-http", "proximo-rest", "proximo-a2a",
                                  "proximo-shell", "proximo"])
def test_version_prints_the_installed_version_and_exits_0_on_every_console_script(name):
    entry_point = _scripts()[name]
    rc, out, err = _run_main(entry_point, ["--version"])
    assert rc == 0, (rc, err[:300])
    assert proximo.__version__ in out, (out, err[:300])


def test_the_short_name_is_the_shell_door():
    """`proximo` is the default door. It listens to nothing: with no argument it prints its usage and ends."""
    assert _scripts()["proximo"] == _scripts()["proximo-shell"]


def test_the_short_name_with_no_argument_starts_nothing(proxmox):
    rc, out, err = _run_main(_scripts()["proximo"], [])
    assert rc == 3 and out == "" and "usage: proximo-shell" in err


def test_version_is_the_one_the_doctor_prints(proxmox):
    from proximo.doors import shell
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        shell.main(["doctor"])
    printed = json.loads(out.getvalue())["version"]
    rc, vout, _ = _run_main(_scripts()["proximo-shell"], ["--version"])
    assert rc == 0 and printed in vout


def test_doctor_json_carries_the_version(proxmox):
    from proximo.doors import shell
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        shell.main(["doctor"])
    assert json.loads(out.getvalue())["version"] == proximo.__version__
