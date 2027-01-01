"""The help of the shell door lists each verb, and each verb answers `--help` with its usage and exit 0.

A person who starts with `proximo-shell --help` must find `doctor` and `mint` there, because the first steps of
the setup use them. The list in the code is `shell.VERBS`. The man page names the same verbs.
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from proximo.doors import shell

MAN_PAGE = Path(__file__).parent.parent.parent / "debian" / "proximo-mcp-stdio.1"
#: `undo` is in the place of a method on the line of a call. The man page has it as METHOD on the line of a call.
VERB_WORDS = [verb.split()[0] for verb, _ in shell.VERBS]


def test_the_help_lists_each_verb_with_what_it_does(capsys):
    assert shell.main(["--help"]) == 0
    out = capsys.readouterr().out
    for verb, does in shell.VERBS:
        assert re.search(rf"^  proximo-shell {re.escape(verb)} +{re.escape(does)}$", out, re.M), verb


def test_the_word_help_gives_the_help(capsys):
    assert shell.main(["--help"]) == 0
    flag = capsys.readouterr().out
    assert shell.main(["help"]) == 0
    assert capsys.readouterr().out == flag


@pytest.mark.parametrize("verb", VERB_WORDS)
@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_each_verb_answers_help_with_its_usage_and_exits_zero(capsys, verb, flag):
    assert shell.main([verb, flag]) == 0
    said = capsys.readouterr()
    assert said.out.startswith("usage: proximo-shell ") and said.err == ""


def test_a_verb_with_two_words_answers_help_after_the_second_word(capsys):
    for line in (["ledger", "verify", "--help"], ["consent", "show", "--help"], ["runbook", "list", "-h"]):
        assert shell.main(line) == 0
        assert capsys.readouterr().out.startswith("usage: proximo-shell ")


def test_the_list_has_each_verb_once():
    assert len(set(VERB_WORDS)) == len(VERB_WORDS)
    assert set(shell.MEMORY_VERBS) <= set(VERB_WORDS) and set(shell._VERB_USAGE) <= set(VERB_WORDS)


def test_the_man_page_names_the_same_verbs():
    synopsis = next(line for line in MAN_PAGE.read_text(encoding="utf-8").splitlines() if line.startswith(".BR mint"))
    named = {word for word in re.split(r"[ |]+", synopsis.removeprefix(".BR ")) if word}
    assert named == set(VERB_WORDS) - {"undo"}
