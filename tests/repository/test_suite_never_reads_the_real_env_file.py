"""No test may let a door read the operator's REAL `~/.config/proximo/proximo.env`.

Each door sources the env file. `tests/conftest.py` pins `PROXIMO_ENV_FILE` at an absent path for
every test. A subprocess test that strips every `PROXIMO_*` key from the environment of the child
strips the pin with them. The door that it starts then reads the real file of this machine and
calls the real estate. So every place where a test strips `PROXIMO_*` must keep the pin. This scan
holds each of them to it, with a control that shows that it can fail.

The ledger is the second pin. `tests/conftest.py` puts `PROXIMO_LEDGER_LOG` under tmp for every test.
A strip that drops it lets a door write its rows to the operator's real ledger in the home. So each
strip also keeps `PROXIMO_LEDGER_LOG`, or sets it within ten lines.
"""
from __future__ import annotations

import pathlib
import re

import pytest

TESTS = pathlib.Path(__file__).resolve().parent.parent
STRIP = re.compile(r'startswith\("PROXIMO_"\)')
PIN = "PROXIMO_ENV_FILE"
LEDGER = "PROXIMO_LEDGER_LOG"


def strips_without_the_pin(text: str) -> list[int]:
    """1-based line numbers of a `startswith("PROXIMO_")` strip whose statement does not keep the
    pin. The pin must be named in one of these places:

    - on the line before (a tuple of the names to keep);
    - on the same line;
    - on one of the next four (a delenv loop's body, a comprehension's tail, a setenv right after).

    A snapshot-and-restore (`before = {...}` and a loop that pops only what `before` lacks) is not a
    strip: the pin was there before, it stays."""
    lines = text.splitlines()
    bad = []
    for i, line in enumerate(lines):
        if not STRIP.search(line):
            continue
        window = lines[max(i - 1, 0):i + 5]
        if any(PIN in later for later in window) or any("before" in later for later in window):
            continue
        bad.append(i + 1)
    return bad


def strips_without_the_ledger(text: str) -> list[int]:
    """1-based line numbers of a `startswith("PROXIMO_")` strip that does not name the ledger pin. The pin
    must be on the line before, on the same line or on one of the next ten. A snapshot-and-restore is not
    a strip."""
    lines = text.splitlines()
    bad = []
    for i, line in enumerate(lines):
        if not STRIP.search(line) or any("before" in later for later in lines[max(i - 1, 0):i + 5]):
            continue
        if not any(LEDGER in later for later in lines[max(i - 1, 0):i + 11]):
            bad.append(i + 1)
    return bad


@pytest.mark.parametrize("path", sorted(p for p in TESTS.rglob("test_*.py") if p.name != pathlib.Path(__file__).name),
                         ids=lambda p: p.name)
def test_every_strip_of_proximo_vars_keeps_the_env_file_pin(path):
    bad = strips_without_the_pin(path.read_text(encoding="utf-8"))
    assert bad == [], f"{path.name}: a PROXIMO_* strip at line(s) {bad} drops {PIN}; the real file would be read"


@pytest.mark.parametrize("path", sorted(p for p in TESTS.rglob("test_*.py") if p.name != pathlib.Path(__file__).name),
                         ids=lambda p: p.name)
def test_every_strip_of_proximo_vars_keeps_the_ledger_pin(path):
    bad = strips_without_the_ledger(path.read_text(encoding="utf-8"))
    assert bad == [], f"{path.name}: a PROXIMO_* strip at line(s) {bad} drops {LEDGER}: the real ledger"


def test_the_control_a_strip_without_the_ledger_is_caught():
    planted = ('env = {k: v for k, v in os.environ.items()\n'
               '       if not k.startswith("PROXIMO_") or k in ("PROXIMO_ENV_FILE", "PROXIMO_SITES")}\n'
               'subprocess.run([door, "GET", "/nodes"], env=env)\n')
    assert strips_without_the_ledger(planted) == [2]
    kept = planted.replace('env=env)', 'env={**env, "PROXIMO_LEDGER_LOG": str(tmp_path / "audit.log")})')
    assert strips_without_the_ledger(kept) == []


def test_the_control_a_strip_without_the_pin_is_caught():
    planted = 'env = {k: v for k, v in os.environ.items() if not k.startswith("PROXIMO_")}\n' \
              'env["PROXIMO_LEDGER_LOG"] = "x"\nparams = Stdio(env=env)\n'
    assert strips_without_the_pin(planted) == [1]
    kept = planted.replace('startswith("PROXIMO_")}', 'startswith("PROXIMO_") or k == "PROXIMO_ENV_FILE"}')
    assert strips_without_the_pin(kept) == []
    restore = ('before = {k for k in os.environ if k.startswith("PROXIMO_")}\nyield\n'
               'for k in [k for k in os.environ if k.startswith("PROXIMO_")]:\n'
               '    if k not in before:\n        os.environ.pop(k)\n')
    assert strips_without_the_pin(restore) == []
    assert strips_without_the_pin(restore.replace("before", "seen")) == [1, 3]   # the word is the idiom


def test_the_pin_is_set_for_this_very_test(monkeypatch):
    """The conftest fixture is what every other test relies on; see it stand."""
    import os  # noqa: PLC0415
    assert PIN in os.environ and not pathlib.Path(os.environ[PIN]).exists()
