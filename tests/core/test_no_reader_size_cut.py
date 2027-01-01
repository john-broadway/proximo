"""The code holds no cut that sizes an answer for its reader.

Proximo does not know which model reads an answer, so it assumes no reader size. Every name below is the name
of such a cut; none may be defined or used anywhere under
`src/proximo/`. The three cap variables are named only where the code says they are not read (`operator/settings.py`).
A cut under a new name is not caught here; `test_the_core_is_whole.py` catches it by content.
"""
from __future__ import annotations

import ast
import contextlib
import pathlib
import shutil

import pytest

import test_doctor_reports_what_stands as tdoc
from proximo.core import engine
from proximo.doors import shell as shell
from proximo.operator import settings

_SRC = pathlib.Path(__file__).resolve().parent.parent.parent / "src" / "proximo"

#: names of a cut that sizes an answer, wherever they appear (a definition, a use, an attribute)
CUT_NAMES = frozenset({
    # budgets, a token estimate, a fitter and an exit cap
    "DEFAULT_MAX_BYTES", "DEFAULT_MAX_TOKENS", "PLAN_MAX_BYTES", "PLAN_MAX_TOKENS", "COMPOSED_MAX_BYTES",
    "COMPOSED_MAX_TOKENS", "CAP_FLOORS", "_env_number", "max_tokens", "answer_cap", "plan_cap", "composed_cap",
    "cap_problems", "raw_cap_line", "answer_problem", "note_problems", "problem_cost", "TOKEN_WEIGHTS",
    "TOKEN_MARGIN", "estimate_tokens", "cost_of", "NOTE_ROOM", "PROTECTED", "fit_answer", "_TRIM_NEXT",
    "CEILINGS", "EXIT_ENV", "EXIT_MIN", "EXIT_MAX", "exit_problem", "kind_of", "over_cap", "_minimal",
    "evaluation_cap", "EVALUATION_MAX_BYTES", "OPERATOR_VIEW", "operator_view", "echo_bytes", "echo_wire",
    "echo_value", "echo_map", "ECHO_LIMIT", "first_sentence", "refusal_text",
    # a plan fitter and a reduced spec
    "with_vendor_door", "with_published", "with_the_canon", "_NOTES_NEXT", "_PLAN_ENTRIES", "SHORT_VALUE",
    "NAMES_SHOWN", "_echoed_entries", "_mutation_arguments", "_displayed", "_BRIEF_WORDS", "_brief",
    # a read fitter, its advice, a recall fitter
    "ECHO_PURSES", "_echoes", "_shrink", "_bounded_data", "_fence_part", "_bearer_split", "_advice_room",
    "_fewer", "_narrowing", "_summary_next", "summarize", "_OBJECT_NEXT", "_recalled", "_CARRIES_BYTES",
    "_CARRIES_KEY_BYTES",
    # undo, diagnose, the lane, may_never, memory, find
    "REPORT_KEYS", "_reported", "_handed", "FAILED_ROWS", "_same_channels", "ENVELOPE_ROOM", "STREAM_ROOM",
    "_FENCE_KEY", "AFFECTS_SHOWN", "PIECE_BYTES", "WHY_BYTES", "ANSWER_BYTES", "WHERE_SHOWN", "MAX_FIND", "_shed",
})

#: names too common to forbid anywhere: forbidden as an attribute of `path_check`, and as a definition in it
RAWDOOR_NAMES = frozenset({"Cap", "max_bytes", "fits", "describe", "bounded", "spent", "finish", "terse",
                           "ceilings", "echo", "quote", "shorten"})

#: what an answer says when it is cut (a key that a fitter writes)
CUT_MARKS = frozenset({"trimmed", "notes_cut", "over_cap", "keys_total", "keys_returned", "arguments_more",
                       "change_more", "not_shown_whole", "operator_view", "limit_note", "matches_shown",
                       "paths_shown", "params_more", "enum_count", "cap_problem"})

CAPS = ("PROXIMO_RAW_MAX_BYTES", "PROXIMO_RAW_MAX_TOKENS", "PROXIMO_EXIT_MAX_BYTES")
#: the one file that names the cap variables: it says they are set and not read
CAPS_HOME = "operator/settings.py"


def cuts_in(root: pathlib.Path) -> list[str]:
    """Every cut name, cut mark and cap variable under `root`, as `file:line: what`."""
    found: list[str] = []
    for f in sorted(root.rglob("*.py")):
        rel = f.relative_to(root).as_posix()
        for node in ast.walk(ast.parse(f.read_text(encoding="utf-8"), filename=str(f))):
            line = getattr(node, "lineno", 0)
            names: list[str] = []
            if isinstance(node, ast.Name):
                names.append(node.id)
            elif isinstance(node, ast.Attribute):
                names.append(node.attr)
                if isinstance(node.value, ast.Name) and node.value.id == "path_check" and node.attr in RAWDOOR_NAMES:
                    found.append(f"{rel}:{line}: path_check.{node.attr}")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.append(node.name)
                if rel == "core/path_check.py" and node.name in RAWDOOR_NAMES:
                    found.append(f"{rel}:{line}: def {node.name}")
            elif isinstance(node, ast.alias):
                names.append(node.asname or node.name.rpartition(".")[2])
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                if node.value in CUT_MARKS:
                    found.append(f"{rel}:{line}: the mark {node.value!r}")
                if rel != CAPS_HOME and any(k in node.value for k in CAPS):
                    found.append(f"{rel}:{line}: a knob in {node.value[:60]!r}")
            found += [f"{rel}:{line}: {n}" for n in names if n in CUT_NAMES]
    return found


def test_no_reader_size_cut_is_left_under_src():
    assert cuts_in(_SRC) == []


def test_the_caps_are_named_where_the_code_says_they_are_not_read():
    text = (_SRC / CAPS_HOME).read_text(encoding="utf-8")
    assert all(k in text for k in CAPS)


def test_the_planted_control_a_door_calling_answer_cap_is_found(tmp_path):
    """The test above relies on the walk. This test plants two things in a door of a copy of the tree: one
    cut, and a cap variable named outside its one file. The walk finds both by file and line."""
    tree = tmp_path / "proximo"
    shutil.copytree(_SRC, tree)
    door = tree / "doors" / "mcp" / "__init__.py"
    lines = door.read_text(encoding="utf-8").count("\n")
    planted = "\n_CAP = path_check.answer_cap()\n_K = 'PROXIMO_RAW_MAX_BYTES'\n"
    door.write_text(door.read_text(encoding="utf-8") + planted, encoding="utf-8")
    found = [f for f in cuts_in(tree) if f.startswith("doors/mcp/__init__.py:")]
    assert f"doors/mcp/__init__.py:{lines + 2}: answer_cap" in found
    assert any(f.startswith(f"doors/mcp/__init__.py:{lines + 3}: a knob") for f in found)


@pytest.mark.parametrize("name", ["PROXIMO_REACH_PRIVILEGE", "PROXIMO_LEXICAL"])
def test_a_variable_of_an_older_release_that_is_not_read_is_said(doctor_proxmox, monkeypatch, capsys, name):
    """Neither was a gate, so a set one is said and not refused: at the start of a door and by the doctor. The
    flag of the doctor is advice, as the mirror was: alone it leaves the report as complete as it was."""
    before = tdoc._report()
    assert settings.not_read_said() == []
    monkeypatch.setenv(name, "1")
    [said] = settings.not_read_said()
    assert said.startswith(f"{name} is set and is not read: ")
    settings.say_not_read()
    assert capsys.readouterr().err == f"proximo: {said}\n"
    report = tdoc._report()
    assert [f for f in report["flags"] if f not in before["flags"]] == [said]
    assert said.startswith(tdoc.doctor._ADVISORY) and report["complete"] is before["complete"]


# --- a set cap variable is named, and nothing is cut ---------------------------------------------------

doctor_proxmox = tdoc.proxmox


def test_a_set_cap_is_named_at_each_door_start_and_in_doctor_and_nothing_is_cut(
        doctor_proxmox, monkeypatch, capsys, estate):
    said = [f"{k} is set and is not read: every answer is whole" for k in CAPS]
    for k in CAPS:
        monkeypatch.setenv(k, "1200")
    capsys.readouterr()
    settings.say_not_read()                                                    # the MCP, REST and A2A starts
    assert capsys.readouterr().err.splitlines() == [f"proximo: {s}" for s in said]
    shell.main(["ledger", "entries", "--limit", "1"])
    err = capsys.readouterr().err
    assert all(f"proximo-shell: {s}" in err for s in said), err             # the shell
    assert [f for f in tdoc._report()["flags"] if "is set and is not read" in f] == said   # doctor
    rows = [{"vmid": 100 + i, "name": "n" * 200, "mem": i} for i in range(40)]
    monkeypatch.setattr(doctor_proxmox, "call", lambda m, p, params=None: rows)
    env = engine.execute(engine.resolve("pve", "GET", "/nodes/{node}/qemu"), {}, path="/nodes/pve1/qemu",
                         config=estate.remote("pve"))
    assert env["data"] == rows                                              # read whole with every cap set


@pytest.mark.parametrize("argv", [["mint"], ["disarm"], ["consent", "show"], ["instructions"],
                                  ["runbook", "list"], ["doctor"], ["ledger", "entries"]])
def test_a_set_cap_is_named_on_every_shell_verb(doctor_proxmox, monkeypatch, capsys, argv):
    """Every verb of the shell door names a set cap variable, the ones that return early too."""
    monkeypatch.setenv(CAPS[2], "4096")
    capsys.readouterr()
    with contextlib.suppress(SystemExit):
        shell.main(argv)
    assert f"proximo-shell: {CAPS[2]} is set and is not read: every answer is whole" in capsys.readouterr().err
