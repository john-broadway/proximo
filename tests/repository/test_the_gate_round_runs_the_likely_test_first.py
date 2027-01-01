"""The gate round runs the test that is likely to kill a mutation first, and the whole suite judges the rest.

A SURVIVED never comes from a part of the suite, and a set that is red with no mutation kills nothing.
"""
from __future__ import annotations

import subprocess
from types import SimpleNamespace

import pytest

from test_every_gate_mutation_finds_its_target_once import gm

GREEN = SimpleNamespace(returncode=0, stdout="3 passed in 0.1s\n")
RED = SimpleNamespace(returncode=1, stdout="FAILED tests/a.py::test_a\n1 failed in 0.1s\n")
BROKEN = SimpleNamespace(returncode=2, stdout="ERROR tests/a.py\n1 error in 0.1s\n")


@pytest.fixture
def round_of(tmp_path, monkeypatch):
    """Run one planted mutation. `answer(files, mutated)` stands for pytest. Gives the exit code,
    the log and the runs."""
    (tmp_path / "src").mkdir()
    gate = tmp_path / "src" / "gate.py"
    gate.write_text("on = True\n")
    monkeypatch.setattr(gm, "M", [("M1", "src/gate.py", "True", "False")])
    monkeypatch.setattr(gm, "CORE", ["tests/a.py", "tests/b.py"])
    runs: list[tuple[tuple[str, ...], bool]] = []

    def go(answer, first=(("M1", "tests/a.py"),)) -> tuple[int, str, list]:
        def pytest_run(root, files, workers=0) -> subprocess.CompletedProcess:
            mutated = "False" in gate.read_text()
            runs.append((tuple(files), mutated))
            return answer(files, mutated)
        monkeypatch.setattr(gm, "_pytest", pytest_run)
        code = gm.run(tmp_path, tmp_path / "out", [], dict(first))
        assert gate.read_text() == "on = True\n"
        return code, (tmp_path / "out" / "log.txt").read_text(), [f for f, mutated in runs if mutated]
    return go


def test_a_kill_by_the_first_file_does_not_run_the_suite(round_of):
    code, log, runs = round_of(lambda files, mutated: RED if mutated else GREEN)
    assert code == 0 and "M1: rc=1 KILLED" in log and runs == [("tests/a.py",)]


def test_a_mutation_that_the_first_file_misses_gets_the_whole_suite(round_of):
    code, log, runs = round_of(lambda files, mutated: RED if mutated and len(files) == 2 else GREEN)
    assert code == 0 and "KILLED" in log and runs == [("tests/a.py",), ("tests/a.py", "tests/b.py")]


def test_survived_comes_from_the_whole_suite(round_of):
    code, log, runs = round_of(lambda files, mutated: GREEN)
    assert code == 1 and "SURVIVED" in log and runs[-1] == ("tests/a.py", "tests/b.py")


def test_a_file_that_is_red_alone_is_no_judge(round_of):
    code, log, runs = round_of(lambda files, mutated: RED if len(files) == 1 else GREEN)
    assert code == 1 and "SURVIVED" in log and runs == [("tests/a.py", "tests/b.py")]


def test_a_broken_first_file_is_not_a_kill(round_of):
    code, log, runs = round_of(lambda files, mutated: BROKEN if mutated and len(files) == 1 else GREEN)
    assert code == 1 and "SURVIVED" in log and len(runs) == 2


def test_a_worker_that_crashed_is_not_a_kill(round_of):
    dead = SimpleNamespace(returncode=1, stdout="FAILED tests/a.py::test_a\n1 failed\n".replace(
        "::test_a", "::test_a - worker 'gw0' crashed while running it"))
    code, log, runs = round_of(lambda files, mutated: dead if mutated and len(files) == 1 else GREEN)
    assert code == 1 and "SURVIVED" in log and len(runs) == 2


def test_an_empty_set_of_files_is_no_judge(round_of, monkeypatch):
    monkeypatch.setattr(gm, "near", lambda rel: [])
    code, log, runs = round_of(lambda files, mutated: RED if mutated and not files else GREEN, first={})
    assert code == 1 and "SURVIVED" in log and runs == [("tests/a.py", "tests/b.py")]


def test_the_log_of_a_round_gives_the_file_that_killed(tmp_path, monkeypatch):
    monkeypatch.setattr(gm, "CORE", ["tests/core/test_a.py"])
    log = tmp_path / "log.txt"
    log.write_text("M1: rc=1 KILLED in 9s restored=True | 1 failed\n    FAILED tests/test_a.py::test_x - assert\n"
                   "M2: rc=1 KILLED in 9s restored=True | 1 failed\n    FAILED tests/test_gone.py::test_y\n"
                   "M3: rc=0 SURVIVED in 9s restored=True | 3 passed\n")
    assert gm.hints([log]) == {"M1": "tests/core/test_a.py"}      # moved is found; gone and survived give none
