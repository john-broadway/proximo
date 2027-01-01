"""The ledger key signs each row. A key file that the group or others can access is refused, as each secret file is.

SECURITY.md promises it. The key that Proximo makes has mode 600, so only a key that a person put in place can fail.
"""
from __future__ import annotations

import os

import pytest

from proximo.core import ledger, ledger_open

posix = pytest.mark.skipif(os.name != "posix", reason="the mode bits have a meaning on POSIX only")


def _config(tmp_path):
    return ledger.LedgerConfig(ledger_log_path=str(tmp_path / "audit.log"), ledger_key_path=str(tmp_path / "audit.key"))


@posix
def test_the_key_that_proximo_makes_has_mode_600_and_opens_again(tmp_path):
    config = _config(tmp_path)
    ledger_open.open_ledger(config)
    assert os.stat(config.ledger_key_path).st_mode & 0o777 == 0o600
    ledger_open.open_ledger(config)


@posix
@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604, 0o660])
def test_a_key_that_the_group_or_others_can_access_is_refused(tmp_path, mode):
    config = _config(tmp_path)
    ledger_open.open_ledger(config)
    os.chmod(config.ledger_key_path, mode)
    with pytest.raises(RuntimeError, match=r"ledger key file .* is group/other-accessible .*chmod 600"):
        ledger_open.open_ledger(config)
    os.chmod(config.ledger_key_path, 0o600)
    ledger_open.open_ledger(config)                      # the fix that the message names is enough


@posix
def test_the_refusal_does_not_show_the_key(tmp_path):
    config = _config(tmp_path)
    ledger_open.open_ledger(config)
    secret = open(config.ledger_key_path, encoding="utf-8").read().strip()
    os.chmod(config.ledger_key_path, 0o644)
    with pytest.raises(RuntimeError) as said:
        ledger_open.open_ledger(config)
    assert secret not in str(said.value)


@posix
@pytest.mark.parametrize("argv", [["GET", "/version"], ["find", "node"], ["learn"]])
def test_the_shell_door_serves_nothing_with_such_a_key(tmp_path, monkeypatch, capsys, argv):
    """The refusal is at the start of the door: a read does not go to Proxmox without its row."""
    from proximo.doors import shell

    config = _config(tmp_path)
    ledger_open.open_ledger(config)
    os.chmod(config.ledger_key_path, 0o644)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", config.ledger_log_path)
    monkeypatch.setenv("PROXIMO_LEDGER_KEY_PATH", config.ledger_key_path)
    assert shell.main(argv) == 3
    err = capsys.readouterr().err
    assert "ledger key file" in err and "chmod 600" in err


@posix
def test_the_stdio_door_does_not_start_with_such_a_key(tmp_path, monkeypatch, capsys):
    from proximo.doors.mcp import stdio

    config = _config(tmp_path)
    ledger_open.open_ledger(config)
    os.chmod(config.ledger_key_path, 0o640)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", config.ledger_log_path)
    monkeypatch.setenv("PROXIMO_LEDGER_KEY_PATH", config.ledger_key_path)
    assert stdio.main([]) == 3
    assert "chmod 600" in capsys.readouterr().err


@posix
def test_the_doctor_says_the_same_sentence_and_reads_nothing(tmp_path, monkeypatch, capsys):
    """`doctor` reads from Proxmox and writes a row for each read. With such a key no row can be written, so it
    says the sentence and reads nothing."""
    from proximo.doctor import doctor
    from proximo.doors import shell

    config = _config(tmp_path)
    ledger_open.open_ledger(config)
    os.chmod(config.ledger_key_path, 0o644)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", config.ledger_log_path)
    monkeypatch.setenv("PROXIMO_LEDGER_KEY_PATH", config.ledger_key_path)
    monkeypatch.setattr(doctor, "run", lambda: pytest.fail("the doctor ran"))
    assert shell.main(["doctor"]) == 3
    err = capsys.readouterr().err
    assert "ledger key file" in err and "chmod 600" in err


@posix
def test_a_key_path_with_a_tilde_is_one_file_for_the_writer_and_the_reader(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    config = ledger.LedgerConfig(ledger_log_path=str(tmp_path / "audit.log"), ledger_key_path="~/keys/audit.key")
    ledger_open.open_ledger(config)
    assert (tmp_path / "keys" / "audit.key").exists()
    assert ledger.ledger_key(config) is not None
    os.chmod(tmp_path / "keys" / "audit.key", 0o644)
    with pytest.raises(RuntimeError, match="chmod 600"):
        ledger_open.refuse_exposed_key(config)
