"""The claims of the README and of the other documents, held to the code.

`test_fact_*` pins what the code does: the evidence for a sentence. The other tests hold the
behaviour that a sentence promises.

Not here, because no test can state them: what a receipt keeps of a shell command, and the
webhook arguments.
"""

from __future__ import annotations

import json
import os
import pathlib
import re

import pytest

from proximo.core import engine, governance, ledger_row, target_state
from proximo.core import tools as door
from proximo.core.ledger import LedgerConfig
from proximo.core.ledger_open import open_ledger
from proximo.core.row import MUTATE, READ, Row
from proximo.doors import shell as shell
from proximo.vendor import arm, pct, wire

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent


def _text(name: str) -> str:
    """A file's words with every run of whitespace as one space: AGENTS.md and SECURITY.md are
    hard-wrapped, and a re-wrap must not turn a sentence test green or red."""
    return " ".join((ROOT / name).read_text(encoding="utf-8").split())


#: an open, tiered mutation the vendor publishes, with a concrete path
POOL = ("pve", "POST", "/pools", {"poolid": "claims-probe"})
URL = "https://pve.invalid:8006/api2/json"


class Recorder:
    """A wire that records and answers, never dials."""

    def __init__(self):
        self.calls: list[tuple[str, str, dict]] = []

    def call(self, method, path, params=None):
        self.calls.append((method, path, dict(params or {})))
        return [] if method == "GET" else None


@pytest.fixture
def wired(armed_remote, monkeypatch):
    """The armed pve remote of the sites file (`lab/pve`), whose wire is a recorder. The shell
    door reaches the same remote with `--remote pve`."""
    rec = Recorder()
    monkeypatch.setattr(engine, "_client", lambda product, c: rec)
    return armed_remote, rec


@pytest.fixture
def unarmed(tmp_path, monkeypatch, estate):
    """The pve remote of the sites file with a token and no arm pair at all: the real
    `arm_state` decides."""
    tok = tmp_path / "token"
    tok.write_text("t")
    os.chmod(tok, 0o600)
    for var in ("PROXIMO_ENABLE_AGENT", "PROXIMO_AGENT_ALLOWLIST", "PROXIMO_ENABLE_EXEC",
                "PROXIMO_CT_ALLOWLIST", "PROXIMO_CONTAIN_TRIP_PATH", "PROXIMO_CONSENT_DIR"):
        monkeypatch.delenv(var, raising=False)
    estate.change("pve", base_url=URL, token_path=str(tok))
    config = estate.remote("pve")
    assert config.arm_source is None and config.readonly_source is None       # the control: no arm pair
    return config


def _writes(rec: Recorder) -> list[tuple[str, str, dict]]:
    return [c for c in rec.calls if c[0] != "GET"]


def _served_mutations() -> list[Row]:
    """What an armed operator can reach: open, or behind a lane's switch."""
    return [r for r in governance.table().values()
            if r.access == MUTATE and not r.excluded and not r.held
            and (r.lane or not r.gate)]


# --- a first call with confirm runs ----------------------------------------------------------------

def test_fact_a_first_call_with_confirm_runs(wired):
    config, rec = wired
    product, method, path, args = POOL
    out = door.call(config, method, path, args, confirm=True)
    assert _writes(rec) == [("POST", "/pools", {"poolid": "claims-probe"})], (out, rec.calls)


def test_fact_the_same_call_without_confirm_touches_nothing(wired):
    config, rec = wired
    product, method, path, args = POOL
    out = door.call(config, method, path, args)
    assert out["status"] == "plan" and out["allowed"] is True and _writes(rec) == []


# --- the shell door plans a bare mutation ----------------------------------------------------------

def test_the_shell_door_plans_unless_told_to_run(wired, capsys):
    """The shell door plans by default, like the other four doors. A bare
    mutation prints its plan, runs nothing, and exits 3 with a line on stderr: a script that
    expects a bare call to run must not read exit 0 and believe that the change happened."""
    _, rec = wired
    bare = ["POST", "/pools", "poolid=claims-probe", "--remote", "pve"]
    assert shell.main(bare) == shell.EXIT_USAGE
    said = capsys.readouterr()
    assert json.loads(said.out)["allowed"] is True and "--confirm" in said.err
    assert _writes(rec) == [], "a bare shell call reached the wire"
    assert shell.main([*bare, "--plan"]) == shell.EXIT_OK
    assert json.loads(capsys.readouterr().out)["allowed"] is True and _writes(rec) == []
    assert shell.main([*bare, "--confirm"]) == shell.EXIT_OK
    assert len(_writes(rec)) == 1, "told to run, it did not"


def test_fact_a_read_on_the_shell_door_needs_no_flag(wired, capsys):
    _, rec = wired
    assert shell.main(["GET", "/pools", "--remote", "pve"]) == shell.EXIT_OK
    assert [c[0] for c in rec.calls] == ["GET"]


def test_plan_wins_over_confirm(wired, monkeypatch, capsys):
    """A line that asks for the plan mutates nothing, whatever else it says. This includes
    `undo <id> --plan --confirm`: the restore does not run."""
    _, rec = wired
    both = ["POST", "/pools", "poolid=claims-probe", "--plan", "--confirm", "--remote", "pve"]
    assert shell.main(both) == shell.EXIT_OK
    assert _writes(rec) == []
    seen: dict = {}
    monkeypatch.setattr(shell.undo, "restore", lambda ref, **kw: seen.update(kw) or {"status": "plan", "allowed": True})
    assert shell.main(["undo", "abcdef012345", "--plan", "--confirm", "--remote", "pve"]) == shell.EXIT_OK
    assert seen["confirm"] is False
    assert shell.main(["undo", "abcdef012345", "--confirm", "--remote", "pve"]) == shell.EXIT_OK
    assert seen["confirm"] is True


def test_a_refused_bare_mutation_is_the_spines_no_not_the_callers_mistake(unarmed, monkeypatch, capsys):
    """Exit 2, never 3: a script must still tell "the spine said no" from "you forgot --confirm"."""
    assert shell.main(["POST", "/pools", "poolid=claims-probe", "--remote", "pve"]) == shell.EXIT_REFUSED
    said = capsys.readouterr()
    assert json.loads(said.out)["needs"] == "arm" and "--confirm" not in said.err


def test_a_plan_greets_nobody_and_a_run_does(wired, monkeypatch, capsys):
    """A bare mutation is a plan: it must not write the grant row a run writes first."""
    from proximo.estate import reach
    greeted = []
    monkeypatch.setattr(reach, "greet", lambda prog, door: greeted.append(door) or True)
    shell.main(["POST", "/pools", "poolid=claims-probe", "--remote", "pve"])
    shell.main(["POST", "/pools", "poolid=claims-probe", "--plan", "--remote", "pve"])
    shell.main(["POST", "/pools", "poolid=claims-probe", "--plan", "--confirm", "--remote", "pve"])
    assert greeted == []
    shell.main(["POST", "/pools", "poolid=claims-probe", "--confirm", "--remote", "pve"])
    assert greeted == ["shell"]


# --- live state only where there is a read ---------------------------------------------------------

def test_fact_some_served_mutations_have_no_read_to_show_live_state():
    """By the engine's own rule for the read that shows a target (`_read_of`), not by `twin` alone:
    a parent's `/current` counts, a gated twin does not."""
    served = _served_mutations()
    cannot = [r for r in served if target_state._read_of(r)[0] is None]
    assert 0 < len(cannot) < len(served), (len(cannot), len(served))


# --- with no arm configured, nothing mutates -------------------------------------------------------

def test_fact_with_no_arm_configured_no_mutation_runs(unarmed):
    assert arm.arm_state(unarmed).armed is False
    verdict = governance.govern(engine.resolve("pve", "POST", "/pools"), config=unarmed, path="/pools",
                            args={"poolid": "x"})
    assert verdict.allowed is False and verdict.needs == "arm"


# --- the allowlist lists guests; the command is the caller's ---------------------------------------

EXEC = "/nodes/n1/lxc/105/exec"


def test_fact_an_allowed_guest_takes_any_command(armed_remote, monkeypatch):
    monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1")
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "105")
    row = engine.resolve("pve", "POST", EXEC)
    anything = {"command": ["sh", "-c", "anything at all; and more"]}
    assert governance.govern(row, config=armed_remote, path=EXEC, args=anything).allowed is True
    assert pct.argv_for("exec", anything) == anything["command"]
    other = "/nodes/n1/lxc/106/exec"
    refused = governance.govern(engine.resolve("pve", "POST", other), config=armed_remote, path=other,
                                args=anything)
    assert refused.allowed is False and "106" in refused.reason


# --- a lane's read is a read -----------------------------------------------------------------------

AGENT_READ = "/nodes/n1/qemu/105/agent/get-osinfo"


def test_fact_a_lanes_read_needs_its_switch_and_no_arm(unarmed, monkeypatch):
    row = engine.resolve("pve", "GET", AGENT_READ)
    assert row.lane == "agent" and row.access == READ
    assert governance.govern(row, config=unarmed, path=AGENT_READ).allowed is False          # the lane is off
    monkeypatch.setenv("PROXIMO_ENABLE_AGENT", "1")
    monkeypatch.setenv("PROXIMO_AGENT_ALLOWLIST", "105")
    assert arm.arm_state(unarmed).armed is False
    assert governance.govern(row, config=unarmed, path=AGENT_READ).allowed is True


def test_fact_every_lane_has_reads():
    lanes = {r.lane for r in governance.table().values() if r.lane and r.access == READ}
    assert lanes == {"agent", "download", "shell", "node"}, lanes


# --- the shell door verifies and reads the ledger --------------------------------------------------

def _two_rows(tmp_path) -> pathlib.Path:
    log = tmp_path / "claims-audit.log"
    led = open_ledger(LedgerConfig(ledger_log_path=str(log)))
    led.record("claims.one", path="/x", change=False, outcome="ok", detail={})
    led.record("claims.two", path="/y", change=False, outcome="ok", detail={})
    return log


def test_the_shell_door_verifies_the_chain_and_catches_an_edit(tmp_path, monkeypatch, capsys):
    log = _two_rows(tmp_path)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(log))
    assert shell.main(["ledger", "verify"]) == shell.EXIT_OK
    out = json.loads(capsys.readouterr().out)
    assert out["ok"] is True and out["entries"] == 2
    log.write_text(log.read_text().replace("/x", "/z", 1))
    assert shell.main(["ledger", "verify"]) == shell.EXIT_REFUSED
    assert json.loads(capsys.readouterr().out)["ok"] is False


def test_a_ledger_that_cannot_be_read_does_not_verify(tmp_path, monkeypatch, capsys):
    """One byte that is not text is a chain that does not hold: exit 2, and no traceback with exit 1.
    A script that branches on 2 must not read a tampered ledger as a crash."""
    log = _two_rows(tmp_path)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(log))
    with open(log, "ab") as f:
        f.write(b"\xff\n")
    assert shell.main(["ledger", "verify"]) == shell.EXIT_REFUSED
    assert json.loads(capsys.readouterr().out)["ok"] is False
    assert shell.main(["ledger", "entries"]) == shell.EXIT_REFUSED
    folder = tmp_path / "a-directory"
    folder.mkdir()
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(folder))
    assert shell.main(["ledger", "verify"]) == shell.EXIT_REFUSED


@pytest.mark.parametrize("argv", [[], ["verify", "--nope"], ["entries", "--limit", "-1"], ["entries", "--limit", "0"],
                                  ["entries", "--limit"], ["entries", "--limit", "9999"], ["sideways"]])
def test_what_the_ledger_verb_does_not_take_is_the_callers_mistake(argv, capsys):
    assert shell.main(["ledger", *argv]) == shell.EXIT_USAGE
    assert capsys.readouterr().err.count("usage:") == 1


def test_the_ledger_verb_reads_and_makes_nothing(tmp_path, monkeypatch, capsys):
    """It says it is a read: on a machine with no ledger it must not mint the key or write a row."""
    home = tmp_path / "fresh"
    home.mkdir()
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(home / "audit.log"))
    monkeypatch.delenv("PROXIMO_LEDGER_EXPECTED_HEAD", raising=False)
    shell.main(["ledger", "verify"])
    shell.main(["ledger", "entries"])
    capsys.readouterr()
    assert list(home.iterdir()) == []


def test_the_shell_door_reads_the_entries(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(_two_rows(tmp_path)))
    assert shell.main(["ledger", "entries"]) == shell.EXIT_OK
    assert "claims.two" in capsys.readouterr().out


# --- the numbers and the checks that the README states ---------------------------------------------

def _run_lines(workflow: pathlib.Path) -> list[str]:
    """The command lines of a workflow's `run:` steps: comments and step names are not commands."""
    out, block = [], None
    for raw in workflow.read_text(encoding="utf-8").splitlines():
        line = raw.split(" #", 1)[0].rstrip()
        indent = len(line) - len(line.lstrip())
        if block is not None:
            if line.strip() and indent <= block:
                block = None
            elif line.strip() and not line.lstrip().startswith("#"):
                out.append(line.strip())
                continue
        m = re.match(r"\s*(?:- )?run:\s*(.*)$", line)
        if m:
            if m.group(1) in ("|", ">", "|-", ">-"):
                block = indent
            elif m.group(1):
                out.append(m.group(1))
    return out


def test_public_ci_runs_pyright():
    """The README says "pyright clean", so the public CI checks it where a reader can see the result."""
    assert any("pyright" in c for c in _run_lines(ROOT / ".github" / "workflows" / "ci.yml"))


# --- the arm source must be private to its owner ---------------------------------------------------

def _pair(tmp_path, source_mode: int) -> wire.Remote:
    served, source, readonly = tmp_path / "served", tmp_path / "arm-source", tmp_path / "ro"
    served.write_text("write-token\n")
    source.write_text("write-token\n")
    readonly.write_text("read-token\n")
    for f in (served, readonly):
        os.chmod(f, 0o600)
    os.chmod(source, source_mode)
    return wire.Remote("pve", URL, str(served), arm_source=str(source), readonly_source=str(readonly))


def test_fact_a_private_arm_source_arms(tmp_path):
    assert arm.arm_state(_pair(tmp_path, 0o600)).armed is True


def test_a_directory_as_arm_source_is_not_told_to_chmod(tmp_path):
    config = _pair(tmp_path, 0o600)
    os.unlink(config.arm_source)
    os.mkdir(config.arm_source, 0o755)
    state = arm.arm_state(config)
    assert state.armed is False and "chmod" not in state.reason, state


@pytest.mark.parametrize("mode", [0o644, 0o640, 0o604])
def test_an_arm_source_others_can_read_does_not_arm(tmp_path, mode):
    state = arm.arm_state(_pair(tmp_path, mode))
    assert state.armed is False and "chmod 600" in state.reason, state


# --- which lane has an allowlist -------------------------------------------------------------------

def test_fact_the_guest_lanes_have_an_allowlist_and_the_other_two_do_not():
    from proximo.core import gates
    listed = {lane: entry[1] is not None for lane, entry in gates._LANES.items()}
    assert listed == {"shell": True, "agent": True, "node": False, "download": False}, listed


# --- the same-user boundary, said by the doctor ----------------------------------------------------

def test_the_doctor_says_what_its_own_user_can_write_and_names_no_path(tmp_path, monkeypatch):
    from proximo.doctor import doctor, same_user
    log = _two_rows(tmp_path)                         # makes the ledger key beside it, owned by this user
    for var in ("PROXIMO_INSTRUCTIONS", "PROXIMO_RUNBOOKS_DIR"):
        monkeypatch.delenv(var, raising=False)
    flags: list[str] = []
    kinds = same_user.station(LedgerConfig(ledger_log_path=str(log)), flags)
    assert kinds == ["the ledger key"] and len(flags) == 1
    words_file = tmp_path / "site.txt"
    words_file.write_text("site rules")
    monkeypatch.setenv("PROXIMO_INSTRUCTIONS", str(words_file))
    assert "the operator's words" in doctor.same_user.station(LedgerConfig(ledger_log_path=str(log)), [],
                                                             doctor.text_file.held())
    assert flags[0].startswith(same_user.ADVISORY[0]) and str(tmp_path) not in flags[0]
    assert flags[0].startswith(doctor._ADVISORY), "the flag must sort as advice, never as a fault"


def test_a_door_that_holds_none_of_them_is_told_nothing(tmp_path, monkeypatch):
    from proximo.doctor import same_user
    for var in ("PROXIMO_INSTRUCTIONS", "PROXIMO_RUNBOOKS_DIR"):
        monkeypatch.delenv(var, raising=False)
    flags: list[str] = []
    assert same_user.station(LedgerConfig(ledger_log_path=str(tmp_path / "no" / "audit.log")), flags) == []
    assert flags == []
    monkeypatch.setattr(same_user, "_mine", lambda path: False)       # a door run as another user
    assert same_user.station(LedgerConfig(ledger_log_path=str(_two_rows(tmp_path))), flags) == [] and flags == []


# --- a missing ledger answers ok: null -------------------------------------------------------------

@pytest.fixture
def no_ledger(monkeypatch, tmp_path):
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "never-written.log"))
    for var in ("PROXIMO_LEDGER_EXPECTED_HEAD", "PROXIMO_LEDGER_ANCHOR_SINK"):
        monkeypatch.delenv(var, raising=False)


def test_an_emptied_ledger_is_not_called_ok_either(tmp_path, monkeypatch):
    """A ledger that is cut to nothing is not ok, the same as a ledger that is deleted."""
    log = tmp_path / "emptied.log"
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(log))
    for var in ("PROXIMO_LEDGER_EXPECTED_HEAD", "PROXIMO_LEDGER_ANCHOR_SINK"):
        monkeypatch.delenv(var, raising=False)
    from proximo.doctor import doctor
    for emptied in ("", "\n", "  \n\n \n", "\r\n"):       # a check of the size alone misses a newline
        log.write_text(emptied)
        assert door.ledger_verify()["ok"] is None, repr(emptied)
        section, _ = doctor._ledger(LedgerConfig(ledger_log_path=str(log)), [])
        assert section["chain"] == "no rows", (repr(emptied), section)
    log.write_text("")
    monkeypatch.setenv("PROXIMO_LEDGER_EXPECTED_HEAD", "ab" * 32)  # a pin names a row the ledger must hold
    assert door.ledger_verify()["ok"] is False


def test_an_archive_with_no_rows_is_not_called_ok(tmp_path, monkeypatch):
    log = _two_rows(tmp_path)
    (tmp_path / "claims-audit.log.unkeyed-empty").write_text("")
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(log))
    out = door.ledger_verify(archive="claims-audit.log.unkeyed-empty")
    assert out["ok"] is None and out["entries"] == 0


def test_the_doctor_does_not_call_a_fresh_host_ok(tmp_path):
    from proximo.doctor import doctor
    section, chain_ok = doctor._ledger(LedgerConfig(ledger_log_path=str(tmp_path / "none.log")), [])
    assert section["chain"] == "no rows" and chain_ok is True


def test_a_missing_ledger_is_not_called_ok(no_ledger, capsys):
    out = door.ledger_verify()
    assert out["ok"] is None and out["entries"] == 0 and "nothing was verified" in out["note"]
    assert shell.main(["ledger", "verify"]) == shell.EXIT_REFUSED          # the shell: only a plain yes exits 0
    assert json.loads(capsys.readouterr().out)["ok"] is None


# --- an outcome row that cannot be written ---------------------------------------------------------

class _LosesTheOutcome:
    """The real ledger, except that the row written AFTER the wire cannot be written."""

    def __init__(self, real, rec):
        self._real, self._rec = real, rec

    def record(self, action, **kw):
        if _writes(self._rec):
            raise OSError("no space left on device")
        return self._real.record(action, **kw)

    def __getattr__(self, name):
        return getattr(self._real, name)


def test_fact_a_healthy_answer_says_nothing_about_a_lost_record(wired):
    config, rec = wired
    product, method, path, args = POOL
    out = door.call(config, method, path, args, confirm=True)
    assert len(_writes(rec)) == 1 and "not recorded" not in json.dumps(out)


def test_the_answer_says_when_its_outcome_was_not_recorded(wired, monkeypatch):
    config, rec = wired
    real_open = ledger_row.open_ledger
    monkeypatch.setattr(ledger_row, "open_ledger", lambda c: _LosesTheOutcome(real_open(c), rec))
    product, method, path, args = POOL
    out = door.call(config, method, path, args, confirm=True)
    assert len(_writes(rec)) == 1, "the mutation itself must still have run"
    assert "outcome not recorded" in out["receipt"], out


# --- log-shaped reads carry the untrusted label ----------------------------------------------------

_LOG_SHAPED = re.compile(r"/(log|logs|syslog|journal|changelog)$")


def test_fact_the_label_is_already_on_most_log_shaped_reads():
    logs = [r for r in governance.table().values()
            if r.method == "GET" and not r.excluded and _LOG_SHAPED.search(r.path)]
    assert sum(1 for r in logs if r.untrusted) > len(logs) / 2


def test_every_log_shaped_read_carries_the_untrusted_label():
    logs = [r for r in governance.table().values()
            if r.method == "GET" and not r.excluded and _LOG_SHAPED.search(r.path)]
    bare = sorted(f"{r.product} {r.path}" for r in logs if not r.untrusted)
    assert bare == [], bare
