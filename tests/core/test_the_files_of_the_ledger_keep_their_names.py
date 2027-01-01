"""The files of the ledger keep their names, and the names page says so.

Proximo calls its record the ledger, but the files are `audit.log` and `audit.key` on purpose. The file is
`audit.log` so that an install of an earlier release keeps its ledger, and the key has the name of its
log. A key under a different name would be a new key: the rows that the first key signed would not verify.
"""
from __future__ import annotations

import os
from pathlib import Path

from proximo.core import ledger, ledger_open
from proximo.operator import settings

ROOT = Path(__file__).resolve().parents[2]


def test_the_default_log_and_its_key_have_the_names_of_an_earlier_release(tmp_path):
    assert os.path.basename(settings.LEDGER_DEFAULT) == "audit.log"
    log = tmp_path / "audit.log"
    ledger_open.open_ledger(ledger.LedgerConfig(ledger_log_path=str(log))).record("recall", part="memory", detail={})
    assert (tmp_path / "audit.key").is_file()
    assert sorted(p.name for p in tmp_path.iterdir() if p.suffix == ".key") == ["audit.key"]


def test_a_key_that_is_there_is_used_and_never_made_again(tmp_path):
    """The reason the name stays: the key of an earlier release is the key of this one."""
    log = tmp_path / "audit.log"
    config = ledger.LedgerConfig(ledger_log_path=str(log))
    ledger_open.open_ledger(config).record("recall", part="memory", detail={})
    key = (tmp_path / "audit.key").read_bytes()
    ledger_open.open_ledger(config).record("recall", part="memory", detail={})
    assert (tmp_path / "audit.key").read_bytes() == key
    assert ledger_open.open_ledger(config).verify().ok is True


def test_the_names_page_says_the_file_names_and_why_they_stay():
    names = (ROOT / "docs" / "NAMES.md").read_text(encoding="utf-8")
    for name in ("`audit.log`", "`audit.key`", "`audit.log.mode`", "`audit.log.lock`",
                 "`PROXIMO_LEDGER_LOG`", "`PROXIMO_LEDGER_KEY_PATH`"):
        assert name in names
    assert "an install of an earlier\nrelease keeps its ledger and its key" in names


def test_the_install_names_the_same_two_files():
    env = (ROOT / "packaging" / "lxc" / "install" / "proximo-install.sh").read_text(encoding="utf-8")
    assert "PROXIMO_LEDGER_LOG=/var/log/proximo/audit.log" in env
    assert "PROXIMO_LEDGER_KEY_PATH=/var/lib/proximo/audit.key" in env
