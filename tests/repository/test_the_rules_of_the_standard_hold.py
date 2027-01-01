"""The rules of `docs/STANDARD.md` that a test can check.

A rule that the tree does not obey yet has a list of the names that break it. A list can only get shorter:
a new name that breaks the rule fails, and a name that is fixed must leave the list.
"""
from __future__ import annotations

import re
import subprocess
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent.parent
STANDARD = (ROOT / "docs" / "STANDARD.md").read_text(encoding="utf-8")
SRC = ROOT / "src" / "proximo"

EMPTY_NAMES = ("utils", "helpers", "common", "misc", "compat", "stuff", "manager")

# Rule 3.9. These files have a name that says nothing. Rename each one, then remove it from this list.
EMPTY_NAMED_FILES: set[str] = set()

# Rule 3.6. A command has the name of its door. This list is empty, and it stays empty.
#: The one short name (docs/NAMES.md, section 3): `proximo` is the shell door.
MISNAMED_COMMANDS: dict[str, str] = {"proximo": "proximo-shell"}


def test_each_word_of_the_word_list_is_there_one_time():
    section = STANDARD.split("## 4. Proximo's word list")[1].split("### Words that Proximo stops using")[0]
    words = re.findall(r"^\| ([a-z]+) \|", section, re.M)
    assert len(words) >= 19 and len(words) == len(set(words))
    stopped = STANDARD.split("### Words that Proximo stops using")[1].split("## 5.")[0]
    old = set(re.findall(r"^\| ([a-z]+) \| [a-z]+ \|", stopped, re.M))
    assert old == {"target", "address", "audit", "face", "plane"} and not old & set(words)


def test_no_new_file_or_folder_has_a_name_that_says_nothing():
    found = set()
    for path in SRC.rglob("*"):
        if "__pycache__" in path.parts or not (path.is_dir() or path.suffix == ".py"):
            continue
        if any(empty in path.stem.lower() for empty in EMPTY_NAMES):
            found.add(path.relative_to(SRC).as_posix())
    assert found == EMPTY_NAMED_FILES


def test_a_command_has_the_name_of_its_door():
    scripts = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["scripts"]
    misnamed = {}
    for command, entry in scripts.items():
        module = entry.split(":")[0]
        assert module.startswith("proximo.doors."), (command, entry)
        door = "proximo-" + module.removeprefix("proximo.doors.").replace(".", "-")
        if command != door:
            misnamed[command] = door
    assert misnamed == MISNAMED_COMMANDS


# Rule 3.6, in each file. A command that Proximo had before is not named in a file of today. The files that
# tell the history keep the old names: the changelog, the plans, the specs and `docs/NAMES.md` itself.
_HISTORY = ("CHANGELOG.md", "debian/changelog", "docs/plans/", "docs/specs/", "docs/internal/", "docs/NAMES.md",
            "uv.lock", "requirements/", "tests/repository/test_the_rules_of_the_standard_hold.py",
            # it holds that the old second package `proximo-core` is not installed
            "tests/doors/test_the_core_runs_with_no_model.py")
_OLD_COMMANDS = re.compile(
    r"proximo-core\b|proximo-http\b"                                 # the shell door and the REST door, before
    r"|uvx proximo-proxmox\b"                                        # the package name as a command
    r"|\"command\": *\"proximo\"|ExecStart=\S*/proximo(?![\w/-])"      # bare `proximo` as a door that serves
    r"|ENTRYPOINT \[\"proximo\"\]"
    r"|python -m proximo(?![\w.])"
    r"|(?<![\w/.-])proximo(?:-shell)? (?:audit|badge)\b")


def test_no_file_of_today_names_a_command_from_before():
    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True, check=True)  # noqa: S603, S607
    found = []
    for name in tracked.stdout.splitlines():
        path = ROOT / name
        if name.startswith(_HISTORY) or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        found += [f"{name}:{n}: {m.group(0)}" for n, line in enumerate(text.splitlines(), 1)
                  for m in _OLD_COMMANDS.finditer(line)]
    assert found == []
