"""`proximo-shell arm|disarm`: ARM's switch, the operator's hand.

THE TICKET IS THE ARM. `arm` logs the operator in from a terminal of their own and
serves the vendor's ticket; `disarm` installs the read-only token. The verb's login, prompts and
refusals are pinned in `test_ticket_is_the_arm.py`. This file keeps what the verbs do to the served
FILE and the ledger:

- atomic installs;
- the directory on a fresh state dir;
- the one disarm that would lie: a read-only source byte-identical to a job's write token;
- retired switches;
- the shell door's dispatch.
"""
from __future__ import annotations

import json
import os
import time

import httpx
import pytest

from proximo.doors import shell as shell
from proximo.doors.mcp import stdio
from proximo.vendor import wire

SIG = "Zm9v0123456789abcdef0123456789abcdef0123456789abcdef0123456789ab"


def _ticket(user: str = "u@pam", age: int = 10) -> str:
    return f"PVE:{user}:{int(time.time()) - age:08X}::{SIG}"


@pytest.fixture
def folder(tmp_path, monkeypatch, estate):
    """One remote, a pve, with the token pair of a job; a verb names no remote."""
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES"):   # the pins stay
            monkeypatch.delenv(var)
    write, ro, served = tmp_path / "write.tok", tmp_path / "ro.tok", tmp_path / "served.tok"
    write.write_text("u@pam!w=11111111-1111-1111-1111-111111111111")      # the pair of a job
    ro.write_text("u@pam!r=22222222-2222-2222-2222-222222222222")
    served.write_text(ro.read_text())
    for p in (write, ro, served):
        p.chmod(0o600)
    estate.one("pve", base_url="https://pve.invalid:8006/api2/json", token_path=str(served),
                arm_source=str(write), readonly_source=str(ro))
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    return tmp_path


@pytest.fixture
def terminal(monkeypatch):
    """A terminal on stdin, a silent prompt answered 'pw', and a vendor that hands out a ticket for it."""
    monkeypatch.setattr(shell.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(shell, "_prompt_secret", lambda label: "pw")
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"data": {"ticket": _ticket(), "CSRFPreventionToken": "CSRF:1:x",
                                                  "username": "u@pam"}})
    real = httpx.Client

    def build(**kw):
        return real(transport=httpx.MockTransport(handler), **{k: v for k, v in kw.items() if k != "verify"})
    monkeypatch.setattr(wire.httpx, "Client", build)
    return seen


def _rows(folder):
    log = folder / "audit.log"
    return [json.loads(x) for x in log.read_text().splitlines() if x.strip()] if log.exists() else []


def _served_is_ticket(path) -> bool:
    return path.read_text().startswith("{") and "ticket" in json.loads(path.read_text())


def test_arm_serves_a_ticket_atomically_and_records_a_row(folder, terminal, capsys):
    assert shell.main(["arm"]) == 0
    served = folder / "served.tok"
    assert _served_is_ticket(served)
    assert oct(served.stat().st_mode & 0o777) == "0o600"
    assert not [p for p in folder.iterdir() if p.name.startswith(".tok.")]   # no temp file left behind
    assert "ARMED" in capsys.readouterr().out
    assert [(r["action"], r["detail"]["armed"]) for r in _rows(folder)] == [("arm", True)]


def test_arm_creates_the_served_tokens_directory_on_a_fresh_state_dir(folder, terminal, monkeypatch, capsys):
    """On an empty state dir, `arm` makes the directory of the served token (0700) when it is missing.
    A missing grandparent is still the operator's: `arm` refuses."""
    served = folder / "state" / "served" / "token"
    (folder / "state").mkdir()
    assert shell.main(["arm", "--serve", str(served)]) == 0
    assert _served_is_ticket(served)
    assert oct(served.parent.stat().st_mode & 0o777) == "0o700" and oct(served.stat().st_mode & 0o777) == "0o600"
    assert shell.main(["arm", "--serve", str(folder / "nowhere" / "served" / "token")]) != 0
    assert not (folder / "nowhere").exists()
    assert "arm" in capsys.readouterr().err


def test_two_arms_racing_on_a_fresh_state_dir_both_arm(folder, terminal, monkeypatch, capsys):
    """The loser of a mkdir race finds the directory that the winner made, and it arms all the same.
    The test makes the race by hand: mkdir makes the directory, then raises FileExistsError."""
    served = folder / "state2" / "served" / "token"
    (folder / "state2").mkdir()
    real_mkdir = os.mkdir

    def racing_mkdir(path, mode=0o777, *a, **kw):
        real_mkdir(path, 0o700)                                              # the other arm wins the race
        raise FileExistsError(17, "File exists", path)

    monkeypatch.setattr(os, "mkdir", racing_mkdir)
    assert shell.main(["arm", "--serve", str(served)]) == 0
    assert _served_is_ticket(served)
    monkeypatch.setattr(os, "mkdir", real_mkdir)
    (folder / "state3").mkdir()
    (folder / "state3" / "served").write_text("a file where the directory should be")
    assert shell.main(["arm", "--serve", str(folder / "state3" / "served" / "token")]) != 0  # a file in the way refuses
    assert "arm" in capsys.readouterr().err


def test_disarm_restores_the_read_only_token_and_records_a_row(folder, terminal, capsys):
    assert shell.main(["arm"]) == 0
    assert shell.main(["disarm", "--json"]) == 0
    assert (folder / "served.tok").read_text() == (folder / "ro.tok").read_text()
    assert [r["action"] for r in _rows(folder)] == ["arm", "disarm"]


@pytest.mark.parametrize("old", ["PROXIMO_AUDIT_LOG", "PROXIMO_HTTP_PORT"])
def test_disarm_removes_the_authority_to_write_with_an_old_name_of_a_variable_set(folder, terminal, monkeypatch,
                                                                                   capsys, old):
    """`disarm` runs past a removed switch, because it removes the authority to write. With an old name
    of a variable of the ledger set, no ledger is opened: the row is not written, and the door says so."""
    assert shell.main(["arm"]) == 0
    capsys.readouterr()
    monkeypatch.setenv(old, "/planted/value")
    assert shell.main(["disarm"]) == 0
    assert (folder / "served.tok").read_text() == (folder / "ro.tok").read_text()
    out, err = capsys.readouterr()
    assert out == "DISARMED: the served credential is the read-only token.\n"
    if old == "PROXIMO_AUDIT_LOG":
        assert err == "proximo-shell: disarm not recorded (ProximoError)\n"
        assert [r["action"] for r in _rows(folder)] == ["arm"]
    else:
        assert err == "" and [r["action"] for r in _rows(folder)] == ["arm", "disarm"]


def test_disarm_json_is_the_result(folder, capsys):
    assert shell.main(["disarm", "--json"]) == 0
    assert json.loads(capsys.readouterr().out) == {"armed": False, "token_path": str(folder / "served.tok"),
                                                   "product": "pve",
                                                  "site": "lab", "remote": "pve"}


def test_the_stdio_command_has_no_verbs_and_arm_changes_nothing_there(folder, terminal, monkeypatch, capsys):
    """A command of a door that serves has no verbs (`docs/NAMES.md`, section 3). `arm` and `disarm` are
    verbs of the shell door. On the stdio command each is an unknown argument, and the token stays."""
    monkeypatch.setattr(stdio, "build_server", lambda *a, **k: (_ for _ in ()).throw(AssertionError("built")))
    before = (folder / "served.tok").read_text()
    for verb in ("arm", "disarm"):
        assert stdio.main([verb]) == 3
        assert capsys.readouterr().err.startswith(f"proximo-mcp-stdio: unknown argument '{verb}'\n")
        assert (folder / "served.tok").read_text() == before
    assert shell.main(["arm"]) == 0
    assert _served_is_ticket(folder / "served.tok")
    assert shell.main(["disarm"]) == 0
    assert (folder / "served.tok").read_text() == (folder / "ro.tok").read_text()


@pytest.mark.parametrize(("verb", "field"), [("disarm", "readonly_source"), ("arm", "token_path"),
                                             ("disarm", "token_path")])
def test_a_missing_source_or_served_file_refuses_and_changes_nothing(folder, terminal, verb, field, estate, capsys):
    """The remote has no `readonly_source` to put back, or no `token_path` to serve at."""
    estate.write({"lab": {"pve": {k: v for k, v in estate.tables["lab"]["pve"].items() if k != field}}})
    before = (folder / "served.tok").read_text()
    assert shell.main([verb]) == 3
    err = capsys.readouterr().err
    said = [x for x in err.splitlines() if x.startswith(f"proximo-shell {verb}: ")]   # `arm` says it at its start also
    assert len(said) == 1 and field in said[0] and "Traceback" not in err
    assert (folder / "served.tok").read_text() == before
    assert _rows(folder) == []


def test_a_symlinked_served_path_refuses(folder, terminal, monkeypatch, capsys):
    link = folder / "served-link.tok"
    os.symlink(folder / "served.tok", link)
    for verb in ("arm", "disarm"):
        assert shell.main([verb, "--serve", str(link)]) == 3
        assert "symlink" in capsys.readouterr().err
    assert (folder / "served.tok").read_text() == (folder / "ro.tok").read_text()


def test_disarm_never_installs_a_jobs_write_token_and_still_removes_the_ticket(folder, terminal, capsys):
    """The one disarm that would lie: a read-only source byte-identical to a job's write token.
    It is never installed. The ticket that `arm` served is removed all the same: a ticket that
    stays is live for the vendor's two hours."""
    (folder / "ro.tok").write_text((folder / "write.tok").read_text())
    assert shell.main(["arm"]) == 0
    assert shell.main(["disarm"]) == 0
    out = capsys.readouterr()
    assert "byte-identical" in out.out + out.err and "DISARMED" in out.out
    assert not (folder / "served.tok").exists()
    rows = _rows(folder)
    assert [r["action"] for r in rows] == ["arm", "disarm"]
    assert rows[-1]["detail"]["armed"] is False and rows[-1]["detail"]["removed"] is True


def test_disarm_with_no_read_only_token_removes_a_served_ticket(folder, terminal, capsys):
    """An install with no read token (`var_proximo_token=no`, or its token step failed): disarm
    cannot put the read token back, so it removes the ticket and says that reads are refused too."""
    assert shell.main(["arm"]) == 0
    (folder / "ro.tok").unlink()
    assert shell.main(["disarm"]) == 0
    out = capsys.readouterr().out
    assert "DISARMED" in out and "reads are refused" in out
    assert not (folder / "served.tok").exists()


def test_disarm_with_no_read_only_token_removes_a_served_write_token(folder, capsys):
    """A job's pair, armed by its write token in the served file, and no read-only token to put back."""
    (folder / "served.tok").write_text((folder / "write.tok").read_text())
    (folder / "ro.tok").unlink()
    assert shell.main(["disarm"]) == 0
    assert not (folder / "served.tok").exists()
    assert (folder / "write.tok").exists()          # the arm source is the operator's: never touched


def test_disarm_removes_a_served_ticket_when_the_read_token_cannot_be_written(folder, terminal, monkeypatch, capsys):
    """The read token is there and readable, and the write of it to the served file fails (a full disk).
    Disarm must not end with the ticket still served: it removes the ticket and says that reads are refused too."""
    from proximo.vendor import arm

    assert shell.main(["arm"]) == 0
    assert (folder / "served.tok").exists()

    def no_space(src, served_path):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(arm, "serve_file", no_space)
    assert shell.main(["disarm"]) == 0
    out = capsys.readouterr().out
    assert "DISARMED" in out and "reads are refused" in out
    assert not (folder / "served.tok").exists()
    rows = _rows(folder)
    assert rows[-1]["action"] == "disarm" and rows[-1]["detail"]["removed"] is True


def test_disarm_keeps_a_served_read_token_when_the_read_token_cannot_be_written(folder, monkeypatch, capsys):
    """The same failed write with a read token served: nothing is removed, because that token can be the last copy
    on the host. Disarm says that nothing changed."""
    from proximo.vendor import arm

    before = (folder / "served.tok").read_bytes()

    def no_space(src, served_path):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(arm, "serve_file", no_space)
    assert shell.main(["disarm"]) == 3
    assert "Nothing was changed" in capsys.readouterr().err
    assert (folder / "served.tok").read_bytes() == before


def test_disarm_removes_a_served_ticket_file_that_cannot_be_read_as_a_ticket(folder, terminal, capsys):
    """A ticket file that is damaged (its ticket text is cut) is still a ticket file: Proxmox can honour what is
    left of it for two hours. With no read token to put back, disarm removes it."""
    assert shell.main(["arm"]) == 0
    served = folder / "served.tok"
    whole = served.read_text()
    assert whole.lstrip().startswith("{")
    served.write_text(whole[: len(whole) // 2])
    (folder / "ro.tok").unlink()
    assert shell.main(["disarm"]) == 0
    assert "DISARMED" in capsys.readouterr().out
    assert not served.exists()


def test_a_removal_with_an_error_that_has_no_text_still_says_removed(folder, terminal, monkeypatch, capsys):
    from proximo.vendor import arm

    assert shell.main(["arm"]) == 0

    def silent(src, served_path):
        raise OSError
    monkeypatch.setattr(arm, "serve_file", silent)
    assert shell.main(["disarm"]) == 0
    assert "the write credential is removed" in capsys.readouterr().out
    assert _rows(folder)[-1]["detail"]["removed"] is True


def test_disarm_never_removes_a_served_read_token(folder, capsys):
    """The control: the served file holds the read token (not armed) and its source is gone. Nothing
    can write, so nothing is removed: the served copy may be the last read token on the host."""
    (folder / "ro.tok").unlink()
    before = (folder / "served.tok").read_text()
    assert shell.main(["disarm"]) == 3
    assert (folder / "served.tok").read_text() == before
    assert _rows(folder) == []


def test_the_control_the_engine_reads_the_ticket_on_the_next_call(folder, terminal):
    """The verb is only worth having if the predicate the engine runs reads the file the verb
    wrote: armed after `arm`, not armed after `disarm`, no restart."""
    from proximo.vendor import arm  # noqa: PLC0415

    class Config:
        product = "pve"
        base_url = "https://pve.invalid:8006/api2/json"
        token_path = str(folder / "served.tok")
        arm_source = None
        readonly_source = str(folder / "ro.tok")
    assert arm.arm_state(Config()).armed is False
    assert shell.main(["arm"]) == 0
    assert arm.arm_state(Config()).armed is True
    assert shell.main(["disarm"]) == 0
    assert arm.arm_state(Config()).armed is False


def test_an_exposed_read_only_source_refuses_like_every_other_secret_by_path(folder, capsys):
    """`disarm` refuses a read-only source that the group or the world can read. This is the
    floor that `refuse_exposed_secret` gives every secret loaded by path."""
    (folder / "ro.tok").chmod(0o644)
    before = (folder / "served.tok").read_text()
    assert shell.main(["disarm"]) == 3
    err = capsys.readouterr().err
    assert "readable" in err or "mode" in err
    assert (folder / "served.tok").read_text() == before


@pytest.mark.parametrize("switch", ["PROXIMO_SURFACES", "PROXIMO_SCOPE_PATH", "PROXIMO_ARM_TTL"])
def test_a_retired_switch_never_keeps_write_authority_live(folder, terminal, switch, monkeypatch, capsys):
    """`disarm` and `doctor` run past a retired switch: `disarm` drops the write authority, and
    `doctor` names the switch. `arm` still refuses, because the operator can believe that the
    retired gate bounds the ticket."""
    assert shell.main(["arm"]) == 0
    monkeypatch.setenv(switch, "/vms/100" if switch != "PROXIMO_ARM_TTL" else "900")
    assert shell.main(["disarm"]) == 0
    assert (folder / "served.tok").read_text() == (folder / "ro.tok").read_text()
    capsys.readouterr()
    assert shell.main(["arm"]) == 3
    assert switch in capsys.readouterr().err
    assert (folder / "served.tok").read_text() == (folder / "ro.tok").read_text()
    shell.main(["doctor"])
    assert switch in capsys.readouterr().out


def test_disarm_never_asks_the_vendor(folder, monkeypatch, capsys):
    from proximo.core import engine  # noqa: PLC0415
    monkeypatch.setattr(engine, "_client", lambda *a, **k: (_ for _ in ()).throw(AssertionError("dialled")))
    monkeypatch.setattr(wire.httpx, "Client", lambda **kw: (_ for _ in ()).throw(AssertionError("dialled")))
    assert shell.main(["disarm"]) == 0
    assert (folder / "served.tok").read_text() == (folder / "ro.tok").read_text()


@pytest.mark.parametrize("verb", ["arm", "disarm"])
def test_a_rename_that_fails_leaves_no_staged_copy(folder, terminal, monkeypatch, capsys, verb):
    before = (folder / "served.tok").read_text()

    def failing_replace(src, dst):
        raise OSError(5, "I/O error", dst)
    monkeypatch.setattr(os, "replace", failing_replace)
    assert shell.main([verb]) == 3
    assert (folder / "served.tok").read_text() == before
    assert not [p for p in folder.iterdir() if p.name.startswith(".tok.")]


# --- the row of an arm and a disarm ------------------------------------------------------
#
# Each arm and disarm row names its remote at the top of the row, and not only inside `detail`.
# The reader of a row looks at the top. The disarm of a login ticket says `part: ticket`.


def test_an_arm_and_a_disarm_row_name_the_remote_as_a_row_of_a_call_does(folder, terminal):
    assert shell.main(["arm"]) == 0
    assert shell.main(["disarm"]) == 0
    assert [(r["action"], r.get("site"), r.get("remote")) for r in _rows(folder)] == \
        [("arm", "lab", "pve"), ("disarm", "lab", "pve")]


def test_the_reader_shows_the_remote_of_an_arm_and_a_disarm_row(folder, terminal):
    from proximo.core import ledger
    assert shell.main(["arm"]) == 0
    assert shell.main(["disarm"]) == 0
    shown = ledger.read_entries()["entries"]
    assert [(e["action"], e.get("site"), e.get("remote")) for e in shown] == \
        [("disarm", "lab", "pve"), ("arm", "lab", "pve")]


def test_the_reader_finds_the_remote_of_a_row_from_before_in_its_detail():
    """A ledger that 0.59 wrote keeps its rows. Such a row has no `site` field: the reader takes it
    from `detail`, for `arm` and `disarm` only (the detail of a call is the vendor's and the caller's)."""
    from proximo.core import ledger
    before = {"action": "disarm", "part": "token",
              "detail": {"armed": False, "product": "pve", "site": "home", "remote": "main"}}
    assert ledger.ran_on(before) == {"site": "home", "remote": "main"}
    a_call = {"action": "execute", "path": "/x", "detail": {"site": "not-this", "remote": "nor-this"}}
    assert ledger.ran_on(a_call) == {}


def test_the_disarm_of_a_ticket_says_ticket_and_the_disarm_of_a_token_says_token(folder, terminal):
    assert shell.main(["arm"]) == 0                       # a login: the served file holds a ticket
    assert shell.main(["disarm"]) == 0
    (folder / "served.tok").write_text((folder / "write.tok").read_text())    # a job's write token is served
    assert shell.main(["disarm"]) == 0
    assert [(r["action"], r["part"]) for r in _rows(folder)] == \
        [("arm", "ticket"), ("disarm", "ticket"), ("disarm", "token")]


def test_a_disarm_that_removes_a_ticket_says_ticket(folder, terminal, estate):
    assert shell.main(["arm"]) == 0
    estate.change(readonly_source=str(folder / "gone.tok"))               # no read-only token to put back
    assert shell.main(["disarm"]) == 0
    last = _rows(folder)[-1]
    assert (last["action"], last["part"], last["detail"]["removed"]) == ("disarm", "ticket", True)
