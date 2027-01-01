"""The write token stays where the operator keeps it; the container holds only its SHA-256 (`arm_sha256`).

The LXC install makes a write token on the PVE host and keeps it there, root only. The container's
sites file names it by `arm_sha256`. `proximo-shell arm --token-stdin` takes the token on stdin from
the host and serves it only when its SHA-256 is that digest; `disarm` takes it out again. While
Proximo is disarmed, the write token is not in the container, so nothing in the container can arm it.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
from types import SimpleNamespace

import pytest

from proximo.doors import shell as shell
from proximo.errors import ProximoError
from proximo.vendor import arm, wire

WRITE = b"proximo@pve!ct180-write=11111111-1111-1111-1111-111111111111"
READ = b"proximo@pve!ct180-read=22222222-2222-2222-2222-222222222222"
DIGEST = hashlib.sha256(WRITE).hexdigest()


@pytest.fixture
def folder(tmp_path, monkeypatch, estate):
    """One pve remote as the LXC install writes it: a served file holding the read token, the read
    token's source, and `arm_sha256`. No file of the container holds the write token."""
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES"):
            monkeypatch.delenv(var)
    ro, served = tmp_path / "ro.tok", tmp_path / "served.tok"
    ro.write_bytes(READ)
    served.write_bytes(READ)
    for p in (ro, served):
        p.chmod(0o600)
    estate.one("pve", base_url="https://pve.invalid:8006/api2/json", token_path=str(served),
               readonly_source=str(ro), arm_sha256=DIGEST)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    return tmp_path


def _stdin(monkeypatch, data: bytes, tty: bool = False) -> None:
    monkeypatch.setattr(shell.sys, "stdin", SimpleNamespace(isatty=lambda: tty, buffer=io.BytesIO(data)))


def _rows(folder):
    log = folder / "audit.log"
    return [json.loads(x) for x in log.read_text().splitlines() if x.strip()] if log.exists() else []


def _config(folder, **more):
    fields = {"token_path": str(folder / "served.tok"), "readonly_source": str(folder / "ro.tok"), "arm_sha256": DIGEST,
              "arm_source": None, "product": "pve", "base_url": "https://pve.invalid:8006/api2/json"}
    fields.update(more)
    return SimpleNamespace(**fields)


# ---- the sites file -----------------------------------------------------------------------------

@pytest.mark.parametrize("bad", ["", "ABC", DIGEST.upper(), DIGEST[:-1], DIGEST + "0", 5])
def test_an_arm_sha256_that_is_not_a_sha256_is_refused(bad):
    with pytest.raises(ProximoError, match="arm_sha256"):
        wire.remote("s", "n", {"product": "pve", "base_url": "https://x:8006/api2/json",
                                     "token_path": "/nonexistent/t", "arm_sha256": bad})


def test_arm_sha256_and_arm_source_together_are_refused():
    with pytest.raises(ProximoError, match="one way to arm"):
        wire.remote("s", "n", {"product": "pve", "base_url": "https://x:8006/api2/json",
                                     "token_path": "/nonexistent/t", "arm_sha256": DIGEST, "arm_source": "/a"})


def test_the_sites_file_carries_arm_sha256_to_the_remote():
    config = wire.remote("s", "n", {"product": "pve", "base_url": "https://x:8006/api2/json",
                                       "token_path": "/nonexistent/t", "arm_sha256": DIGEST})
    assert config.arm_sha256 == DIGEST and config.arm_source is None


# ---- the predicate ------------------------------------------------------------------------------

def test_the_read_token_served_is_disarmed(folder):
    state = arm.arm_state(_config(folder))
    assert state.armed is False and "disarmed" in state.reason


def test_the_write_token_served_is_armed(folder):
    (folder / "served.tok").write_bytes(WRITE + b"\n")      # a trailing newline is not part of the token
    state = arm.arm_state(_config(folder))
    assert state.armed is True and "arm_sha256" in state.reason


def test_any_other_token_served_is_not_armed(folder):
    (folder / "served.tok").write_bytes(WRITE[:-1] + b"2")
    assert arm.arm_state(_config(folder)).armed is False


@pytest.mark.parametrize("content", [b"", b"   \n"])
def test_an_empty_served_file_is_not_armed_even_for_the_digest_of_nothing(folder, content):
    (folder / "served.tok").write_bytes(content)
    empty = hashlib.sha256(b"").hexdigest()
    assert arm.arm_state(_config(folder, arm_sha256=empty)).armed is False


def test_a_missing_served_file_is_not_armed(folder):
    (folder / "served.tok").unlink()
    assert arm.arm_state(_config(folder)).armed is False


def test_a_read_only_source_that_is_the_write_token_is_misconfigured(folder):
    (folder / "ro.tok").write_bytes(WRITE)
    (folder / "served.tok").write_bytes(READ)
    state = arm.arm_state(_config(folder))
    assert state.armed is False and "misconfigured" in state.reason


def test_both_ways_to_arm_on_one_remote_is_misconfigured(folder):
    (folder / "served.tok").write_bytes(WRITE)
    state = arm.arm_state(_config(folder, arm_source=str(folder / "ro.tok")))
    assert state.armed is False and "misconfigured" in state.reason


def test_the_host_holds_no_copy_of_the_write_token_while_disarmed(folder):
    for path in folder.rglob("*"):
        if path.is_file():
            assert WRITE not in path.read_bytes(), path


# ---- arm --token-stdin ----------------------------------------------------------------------------

def test_arm_serves_the_write_token_when_its_sha256_is_arm_sha256(folder, monkeypatch, capsys):
    _stdin(monkeypatch, WRITE + b"\n")
    assert shell.main(["arm", "--token-stdin"]) == 0
    served = folder / "served.tok"
    assert served.read_bytes() == WRITE
    assert oct(served.stat().st_mode & 0o777) == "0o600"
    assert "ARMED" in capsys.readouterr().out
    rows = [r for r in _rows(folder) if r.get("action") == "arm"]
    assert rows and rows[-1]["detail"]["armed"] is True
    assert WRITE.decode() not in (folder / "audit.log").read_text()


def test_arm_refuses_a_token_that_is_not_the_one_and_writes_nothing(folder, monkeypatch, capsys):
    _stdin(monkeypatch, WRITE[:-1] + b"2")
    assert shell.main(["arm", "--token-stdin"]) == shell.EXIT_REFUSED
    assert (folder / "served.tok").read_bytes() == READ
    assert "NOT ARMED" in capsys.readouterr().err
    rows = [r for r in _rows(folder) if r.get("action") == "arm"]
    assert rows and rows[-1]["outcome"] == "refused"


def test_arm_refuses_a_token_typed_at_a_terminal(folder, monkeypatch, capsys):
    _stdin(monkeypatch, WRITE, tty=True)
    assert shell.main(["arm", "--token-stdin"]) == shell.EXIT_USAGE
    assert (folder / "served.tok").read_bytes() == READ


def test_arm_refuses_when_the_remote_has_no_arm_sha256(folder, monkeypatch, estate):
    estate.change(remote="pve", arm_sha256=None)
    tables = estate.tables
    tables["lab"]["pve"].pop("arm_sha256", None)
    estate.write(tables)
    _stdin(monkeypatch, WRITE)
    assert shell.main(["arm", "--token-stdin"]) == shell.EXIT_USAGE
    assert (folder / "served.tok").read_bytes() == READ


def test_arm_refuses_more_than_a_token_on_stdin(folder, monkeypatch):
    _stdin(monkeypatch, WRITE + b"\n" + b"x" * shell.TOKEN_STDIN_MAX)
    assert shell.main(["arm", "--token-stdin"]) == shell.EXIT_REFUSED
    assert (folder / "served.tok").read_bytes() == READ


def test_user_and_token_stdin_are_two_ways_and_one_is_given(folder, monkeypatch, capsys):
    _stdin(monkeypatch, WRITE)
    assert shell.main(["arm", "--token-stdin", "--user", "root@pam"]) == 3     # the mistake of the caller
    assert (folder / "served.tok").read_bytes() == READ


# ---- disarm ---------------------------------------------------------------------------------------

def test_disarm_puts_the_read_token_back_and_the_write_token_leaves_the_host(folder, monkeypatch):
    _stdin(monkeypatch, WRITE)
    assert shell.main(["arm", "--token-stdin"]) == 0
    assert shell.main(["disarm"]) == 0
    assert (folder / "served.tok").read_bytes() == READ
    for path in folder.rglob("*"):
        if path.is_file():
            assert WRITE not in path.read_bytes(), path


def test_disarm_with_no_read_token_to_put_back_still_removes_the_write_token(folder, monkeypatch):
    _stdin(monkeypatch, WRITE)
    assert shell.main(["arm", "--token-stdin"]) == 0
    (folder / "ro.tok").unlink()
    assert shell.main(["disarm"]) == 0
    assert not (folder / "served.tok").exists()
