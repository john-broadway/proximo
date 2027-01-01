"""The example of "words in the place of a path" is one that reads.

Words that match more than one path read nothing: the answer is the paths, because Proximo does not make that
choice. So the example that Proximo gives must match one path.
"""
from __future__ import annotations

import re
from pathlib import Path

from proximo.core import tools
from proximo.doors import shell

ROOT = Path(__file__).resolve().parents[2]


def _example() -> str:
    found = re.findall(r'proximo-shell GET "([^"]+)"\s+# words in the place of a path', shell.__doc__ or "")
    assert len(found) == 1
    return found[0]


def test_the_words_of_the_example_match_one_path_so_the_call_reads():
    path, answer = tools._resolve_words("proximo_read", "pve", "GET", _example())
    assert path.startswith("/") and answer is not None and len(answer["matches"]) == 1


def test_the_control_the_old_example_matches_more_than_one_path():
    path, answer = tools._resolve_words("proximo_read", "pve", "GET", "cluster resources")
    assert path == "" and answer is not None and len(answer["matches"]) > 1


def test_the_changelog_gives_the_same_example_and_says_what_several_matches_do():
    text = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    # the section with the example: found by its text, so the test holds when the
    # heading `Unreleased` becomes a version
    section = next(s for s in text.split("\n## [") if "words in the place of a path" in s)
    assert f'`proximo-shell GET "{_example()}"`' in section
    assert "answer the paths and read nothing" in section
