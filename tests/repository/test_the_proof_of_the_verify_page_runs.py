"""VERIFY.md gives a reader a proof to run: forge one byte of a ledger and see the check refuse. It runs as written."""
from __future__ import annotations

import contextlib
import io
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _proof() -> str:
    page = (ROOT / "VERIFY.md").read_text(encoding="utf-8")
    section = page.split("\n## 2. ")[1].split("\n## 3. ")[0]
    blocks = re.findall(r"```python\n(.*?)```", section, re.S)
    assert len(blocks) == 1, "section 2 of VERIFY.md has one Python proof"
    return blocks[0]


def test_the_ledger_proof_of_the_verify_page_runs_and_prints_what_the_page_says():
    said = io.StringIO()
    with contextlib.redirect_stdout(said):
        exec(compile(_proof(), "VERIFY.md", "exec"), {"__name__": "proof"})  # noqa: S102
    lines = said.getvalue().splitlines()
    assert lines[0].split() == ["clean:", "True"]
    assert lines[1].startswith("forged: False | broken_at: 1 | entry_hash mismatch")
    # The page shows the reader the same line that the proof prints.
    assert "# => " + lines[1] in _proof()
