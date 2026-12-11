"""SEAM 2: no reader-size cut is left in the code.

John, 2026-11-29: "We are agnostic to models. thats why the cap was misplaced." Every name below sized an
answer for an assumed reader (design 5.2, class D); none may be defined or used anywhere under
`src/proximo/`. The three cap knobs are named only where the code says they are not read (`words.py`).
A cut under a new name is not caught here; `test_the_core_is_whole.py` catches it by content.
"""
from __future__ import annotations

import ast
import contextlib
import pathlib
import shutil

import pytest

import test_core_doctor as tdoc
from proximo.core.doors import cli
from proximo.core.engine import engine, words

_SRC = pathlib.Path(__file__).resolve().parent.parent / "src" / "proximo"

#: names that sized an answer, wherever they appear (a definition, a use, an attribute)
CUT_NAMES = frozenset({
    # rawdoor's budgets, token estimate, fitter and exit (D1 to D5)
    "DEFAULT_MAX_BYTES", "DEFAULT_MAX_TOKENS", "PLAN_MAX_BYTES", "PLAN_MAX_TOKENS", "COMPOSED_MAX_BYTES",
    "COMPOSED_MAX_TOKENS", "CAP_FLOORS", "_env_number", "max_tokens", "answer_cap", "plan_cap", "composed_cap",
    "cap_problems", "raw_cap_line", "answer_problem", "note_problems", "problem_cost", "TOKEN_WEIGHTS",
    "TOKEN_MARGIN", "estimate_tokens", "cost_of", "NOTE_ROOM", "PROTECTED", "fit_answer", "_TRIM_NEXT",
    "CEILINGS", "EXIT_ENV", "EXIT_MIN", "EXIT_MAX", "exit_problem", "kind_of", "over_cap", "_minimal",
    "evaluation_cap", "EVALUATION_MAX_BYTES", "OPERATOR_VIEW", "operator_view", "echo_bytes", "echo_wire",
    "echo_value", "echo_map", "ECHO_LIMIT", "first_sentence", "refusal_text",
    # the plan fitter and the reduced spec (D7 to D10)
    "with_vendor_door", "with_published", "with_the_canon", "_NOTES_NEXT", "_PLAN_ENTRIES", "SHORT_VALUE",
    "NAMES_SHOWN", "_echoed_entries", "_mutation_arguments", "_displayed", "_BRIEF_WORDS", "_brief",
    # the read fitter, its advice, the recall fitter (D12 to D14)
    "ECHO_PURSES", "_echoes", "_shrink", "_bounded_data", "_fence_part", "_bearer_split", "_advice_room",
    "_fewer", "_narrowing", "_summary_next", "summarize", "_OBJECT_NEXT", "_recalled", "_CARRIES_BYTES",
    "_CARRIES_KEY_BYTES",
    # undo, diagnose, the lane, consult, maynever, sight, memory, find (D18 to D27)
    "REPORT_KEYS", "_reported", "_handed", "FAILED_ROWS", "_same_channels", "ENVELOPE_ROOM", "STREAM_ROOM",
    "_FENCE_KEY", "AFFECTS_SHOWN", "PIECE_BYTES", "WHY_BYTES", "ANSWER_BYTES", "WHERE_SHOWN", "MAX_FIND", "_shed",
})

#: names too common to forbid anywhere: forbidden as an attribute of `rawdoor`, and as a definition in it
RAWDOOR_NAMES = frozenset({"Cap", "max_bytes", "fits", "describe", "bounded", "spent", "finish", "terse",
                           "ceilings", "echo", "quote", "shorten"})

#: what an answer said when it was cut (a key a fitter wrote)
CUT_MARKS = frozenset({"trimmed", "notes_cut", "over_cap", "keys_total", "keys_returned", "arguments_more",
                       "change_more", "not_shown_whole", "operator_view", "limit_note", "matches_shown",
                       "paths_shown", "params_more", "enum_count", "cap_problem"})

KNOBS = ("PROXIMO_RAW_MAX_BYTES", "PROXIMO_RAW_MAX_TOKENS", "PROXIMO_EXIT_MAX_BYTES")
#: the one file that names the knobs: it says they are set and not read
KNOB_HOME = "core/engine/words.py"


def cuts_in(root: pathlib.Path) -> list[str]:
    """Every cut name, cut mark and knob name under `root`, as `file:line: what`."""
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
                if isinstance(node.value, ast.Name) and node.value.id == "rawdoor" and node.attr in RAWDOOR_NAMES:
                    found.append(f"{rel}:{line}: rawdoor.{node.attr}")
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                names.append(node.name)
                if rel == "core/engine/rawdoor.py" and node.name in RAWDOOR_NAMES:
                    found.append(f"{rel}:{line}: def {node.name}")
            elif isinstance(node, ast.alias):
                names.append(node.asname or node.name.rpartition(".")[2])
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                if node.value in CUT_MARKS:
                    found.append(f"{rel}:{line}: the mark {node.value!r}")
                if rel != KNOB_HOME and any(k in node.value for k in KNOBS):
                    found.append(f"{rel}:{line}: a knob in {node.value[:60]!r}")
            found += [f"{rel}:{line}: {n}" for n in names if n in CUT_NAMES]
    return found


def test_no_reader_size_cut_is_left_under_src():
    assert cuts_in(_SRC) == []


def test_the_knobs_are_named_where_the_code_says_they_are_not_read():
    text = (_SRC / KNOB_HOME).read_text(encoding="utf-8")
    assert all(k in text for k in KNOBS)


def test_the_planted_control_a_door_calling_answer_cap_is_found(tmp_path):
    """The walk is what the test above relies on: a copy of the tree with one cut planted in a door, and
    a knob named outside its home, are both found by file and line."""
    tree = tmp_path / "proximo"
    shutil.copytree(_SRC, tree)
    door = tree / "core" / "doors" / "mcp.py"
    lines = door.read_text(encoding="utf-8").count("\n")
    door.write_text(door.read_text(encoding="utf-8") + "\n_CAP = rawdoor.answer_cap()\n_K = 'PROXIMO_RAW_MAX_BYTES'\n",
                    encoding="utf-8")
    found = [f for f in cuts_in(tree) if f.startswith("core/doors/mcp.py:")]
    assert f"core/doors/mcp.py:{lines + 2}: answer_cap" in found
    assert any(f.startswith(f"core/doors/mcp.py:{lines + 3}: a knob") for f in found)


# --- a set knob is named, and nothing is cut (design section 9) ----------------------------------------

doctor_box = tdoc.box


def test_a_set_knob_is_named_at_each_door_start_and_in_doctor_and_nothing_is_cut(doctor_box, monkeypatch, capsys):
    said = [f"{k} is set and is not read: every answer is whole" for k in KNOBS]
    for k in KNOBS:
        monkeypatch.setenv(k, "1200")
    assert [line for line in words.at_start(bearer=False).said if "is set and is not read" in line] == \
        [f"proximo: {s}" for s in said]                                     # the MCP, REST and A2A starts
    capsys.readouterr()
    cli.main(["audit", "entries", "--limit", "1"])
    err = capsys.readouterr().err
    assert all(f"proximo-core: {s}" in err for s in said), err             # the shell
    assert [f for f in tdoc._report()["flags"] if "is set and is not read" in f] == said   # doctor
    rows = [{"vmid": 100 + i, "name": "n" * 200, "mem": i} for i in range(40)]
    monkeypatch.setattr(doctor_box, "call", lambda m, p, params=None: rows)
    env = engine.execute(engine.resolve("pve", "GET", "/nodes/{node}/qemu"), {}, path="/nodes/pve1/qemu")
    assert env["data"] == rows                                              # read whole with every knob set


def test_doctors_receipt_codes_the_new_wordings():
    """`doctor --receipt` recognises the words this phase writes."""
    from proximo.core.engine import receipt
    assert receipt.flag_code(f"{KNOBS[0]} is set and is not read: every answer is whole") == "cap-knob-not-read"
    assert receipt.flag_code("pve: GET /access/permissions was not read whole; nothing was judged") == \
        "permissions-unread:pve"
    assert receipt.flag_code("pve: no reach: GET /version was not read whole; nothing was judged") == "no-reach:pve"
    assert "exit_ceilings" not in receipt.SCHEMA["pillars"][2]


@pytest.mark.parametrize("argv", [["mint"], ["badge"], ["disarm"], ["consent", "show"], ["instructions"],
                                  ["runbook", "list"], ["doctor"], ["audit", "entries"]])
def test_a_set_knob_is_named_on_every_shell_verb(doctor_box, monkeypatch, capsys, argv):
    """Every verb of the shell door says a set knob, the ones that return early too."""
    monkeypatch.setenv(KNOBS[2], "4096")
    capsys.readouterr()
    with contextlib.suppress(SystemExit):
        cli.main(argv)
    assert f"proximo-core: {KNOBS[2]} is set and is not read: every answer is whole" in capsys.readouterr().err
