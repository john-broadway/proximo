"""DOCTOR: Proximo checks itself.

The doctor is the operator's verb at setup, on the shell door only. It reads:

- the record;
- each remote of the sites file, with its arm state and its reach;
- the ledger's chain;
- which of the six pillars stand, with the line that would raise an empty one.

The reach is the vendor's own `/version` and `/access/permissions`, never translated: nothing does Proxmox's
RBAC again. Stations report yes, NEVER where: no switch's path, no secret's path, no token byte in the answer.
Flags are advisory and move no exit code. The exit codes are the shell door's contract:

- 0: the doctor ran whole.
- 3: no remote is usable.
- 4: a remote is unreachable, or the chain cannot be judged.

The exit code is never 2, which is the spine's own refusal.
"""
from __future__ import annotations

import json
import os

import httpx
import pytest

from proximo.core import engine, governance, ledger_row
from proximo.core.ledger import LedgerConfig
from proximo.core.row import Row
from proximo.doctor import doctor
from proximo.doors import shell as shell
from proximo.errors import ProximoError
from proximo.operator import settings
from proximo.vendor import arm

MARK = "zq9x-secret-marker"                 # rides in every path a doctor must never print


class Wire:
    """Answers the two reads the doctor makes; `fail` names a path whose read raises."""

    def __init__(self, fail: str | None = None):
        self.calls: list[tuple[str, str]] = []
        self.fail = fail

    def call(self, method, path, params=None):
        self.calls.append((method, path))
        if self.fail and path.startswith(self.fail):
            req = httpx.Request(method, "https://pve.invalid:8006/api2/json" + path)
            raise httpx.HTTPStatusError("401", request=req, response=httpx.Response(401, request=req))
        if path == "/version":
            return {"version": "9.2.2", "release": "9.2", "repoid": "b9984c6d90a4bd80"}
        if path == "/access/permissions":
            return {"/": {"Sys.Audit": 1}, "/vms/101": {"VM.Audit": 1, "VM.PowerMgmt": 1},
                    "/storage/local": {"Datastore.Audit": 1}}
        raise AssertionError(f"the doctor read {method} {path}, which it must not")


def _rows():
    log = os.environ["PROXIMO_LEDGER_LOG"]
    if not os.path.exists(log):
        return []
    with open(log, encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


@pytest.fixture
def proxmox(armed_remote, monkeypatch, tmp_path, estate):
    """The sites file has one remote, `lab/pve`: the armed one. Doctor reads it as a door does."""
    estate.write({"lab": {"pve": dict(estate.tables["lab"]["pve"])}})
    monkeypatch.delenv("PROXIMO_RESTORE_DIR", raising=False)
    w = Wire()
    monkeypatch.setattr(engine, "_client", lambda product, c: w)
    return w


def _pve(report):
    """The section of the remote `lab/pve`."""
    return report["sites"]["lab"]["pve"]


def _report(**kw):
    return doctor.run(**kw)


# --- the record ----------------------------------------------------------------------------------

def test_the_record_section_counts_what_the_table_holds(proxmox):
    r = _report()
    rec = r["record"]
    assert rec["rows"] > 1500 and rec["mutations"] > 500 and rec["held"] == 21 and rec["creates"] == 5
    # held: 20 changes and one GET that destroys
    assert rec["held"] < rec["mutations"]
    assert rec["untrusted"] > 0 and "refused" not in rec


def test_a_record_that_does_not_parse_is_the_first_thing_the_doctor_says(proxmox, monkeypatch):
    """When `table()` raises, every mutation is refused. The test plants the refusal of a record
    that does not parse: the
    doctor reports the words and keeps going, never a traceback, never silence."""
    def boom():
        raise ProximoError("held.toml is not a readable TOML table (TOMLDecodeError): every mutation is refused")
    monkeypatch.setattr(governance, "table", boom)
    r = _report()
    assert r["record"] == {"refused": "held.toml is not a readable TOML table (TOMLDecodeError): every mutation "
                                      "is refused"}
    assert any("record" in f and "refused" in f for f in r["flags"]) and r["complete"] is False
    assert "sites" in r and "ledger" in r                                   # it went on


def test_a_bad_undo_record_refuses_the_build_and_the_report_counts_the_judged_creates(proxmox, records):
    """A create line that is not `true` never ships: the build refuses it by name, so the report has
    no undo.toml of its own to flag; it counts the judged creates the rows carry."""
    with pytest.raises(ProximoError, match="undo.toml: create line .* takes `true`"):
        records(**{"undo.toml": '[create]\n"pve:POST /access/users/{userid}/token/{tokenid}" = false\n'})
    r = _report()
    assert r["record"]["creates"] == 5 and not any("undo.toml" in f for f in r["flags"])


# --- the remotes ---------------------------------------------------------------------------

def test_the_remote_is_usable_armed_and_reached_through_receipted_reads(proxmox):
    r = _report()
    pve = _pve(r)
    assert pve["product"] == "pve" and pve["usable"] is True
    assert pve["base_url"] == "https://pve.invalid:8006/api2/json"
    assert pve["arm"] == {"enforced": True, "armed": True, "reason": "armed"}
    assert pve["reach"]["version"] == "9.2.2"
    assert pve["reach"]["permissions"] == {"paths": 3, "listed": ["/", "/storage/local", "/vms/101"]}
    assert proxmox.calls == [("GET", "/version"), ("GET", "/access/permissions")]
    reads = [x for x in _rows() if x["action"] == "execute" and x["outcome"] == "ok"]
    assert [x.get("path", "") for x in reads] == ["/version", "/access/permissions"]     # receipted like any read
    assert [(x["site"], x["remote"]) for x in reads] == [("lab", "pve")] * 2       # and on that remote
    assert r["complete"] is True and r["exit"] == shell.EXIT_OK


def test_the_report_has_only_the_remotes_of_the_sites_file(proxmox):
    """A product with no remote in the file has no section: the file is the whole estate."""
    r = _report()
    assert r["sites"].keys() == {"lab"} and r["sites"]["lab"].keys() == {"pve"}


def test_a_remote_that_lacks_a_field_is_named_with_the_field_and_the_others_are_read(proxmox, estate):
    """A table with no `token_path` cannot be used. The report says which remote and which field, and
    reads each other remote."""
    tables = {"lab": {**estate.tables["lab"], "backup": {"product": "pbs", "base_url": "https://pbs.invalid:8007"}}}
    estate.write(tables)
    r = _report()
    backup = r["sites"]["lab"]["backup"]
    assert backup["product"] == "pbs" and backup["usable"] is False and "token_path" in backup["error"]
    assert any(f.startswith("lab/backup (pbs) cannot be used: ") for f in r["flags"]), r["flags"]
    assert _pve(r)["usable"] is True and _pve(r)["reach"]["version"] == "9.2.2"
    assert r["complete"] is False and r["exit"] == shell.EXIT_OK      # one remote can be used, and was reached


def test_pmg_publishes_no_permissions_read_and_the_section_says_so(proxmox, estate, tmp_path):
    cred = tmp_path / f"{MARK}-pmg.cred"
    cred.write_text("api@pmg\nhunter2\n")
    cred.chmod(0o600)
    estate.write({"lab": {**estate.tables["lab"], "pmg": {
        "product": "pmg", "base_url": "https://pmg.invalid:8006/api2/json", "credential_path": str(cred)}}})
    r = _report()
    pmg = r["sites"]["lab"]["pmg"]
    assert pmg["usable"] is True and pmg["reach"]["version"] == "9.2.2"
    assert pmg["reach"]["permissions"] == {"skipped": "pmg publishes no GET /access/permissions"}
    assert MARK not in json.dumps(r)


def test_a_remote_the_vendor_refuses_is_a_flag_an_incomplete_report_and_exit_4(proxmox):
    proxmox.fail = "/version"
    r = _report()
    assert _pve(r)["reach"]["version"] == {"error": "HTTPStatusError", "status": 401}
    assert "permissions" not in _pve(r)["reach"]                             # nothing read past a closed door
    assert any(f.startswith("lab/pve (pve): no reach") for f in r["flags"]), r["flags"]
    assert r["complete"] is False and r["exit"] == shell.EXIT_VENDOR


def test_no_sites_file_is_exit_3_with_the_variable_named(proxmox, estate):
    estate.none()
    r = _report()
    assert r["sites"] == {}
    assert r["exit"] == shell.EXIT_USAGE
    assert any(f.startswith("no remote can be used: set PROXIMO_SITES") for f in r["flags"]), r["flags"]


def test_no_remote_that_can_be_used_is_exit_3_also(proxmox, estate):
    estate.write({"lab": {"pve": {"product": "pve", "base_url": "https://pve.invalid:8006/api2/json"}}})
    r = _report()
    assert _pve(r)["usable"] is False and r["exit"] == shell.EXIT_USAGE
    assert any(f.startswith("no remote can be used") for f in r["flags"]), r["flags"]


def test_the_arm_reason_names_file_conditions_never_a_path(proxmox, monkeypatch, estate, tmp_path):
    write_token = tmp_path / f"{MARK}-write.token"
    write_token.write_text("write-token-bytes")
    write_token.chmod(0o600)
    estate.change("pve", arm_source=str(write_token))
    monkeypatch.setattr(arm, "arm_state",
                        lambda config: arm.ArmGateState(True, False, "arm source present, token not swapped"))
    r = _report()
    assert _pve(r)["arm"]["armed"] is False and MARK not in json.dumps(r)


def test_the_real_arm_reason_for_a_token_that_is_not_swapped_holds_no_path(proxmox, monkeypatch, estate, tmp_path):
    """The same, with the real predicate. The arm source of the remote exists and its served token is a
    different one, so it is not armed. The reason does not say where either file is."""
    monkeypatch.undo()                                     # the real `arm_state` (the shared fixture replaces it)
    w = Wire()
    monkeypatch.setattr(engine, "_client", lambda product, c: w)
    arm = tmp_path / f"{MARK}-write.token"
    arm.write_text("write-token-bytes")
    arm.chmod(0o600)
    estate.change("pve", arm_source=str(arm))
    r = _report()
    assert _pve(r)["arm"]["enforced"] is True and _pve(r)["arm"]["armed"] is False
    assert MARK not in json.dumps(r)


def test_a_sites_file_is_named_by_its_sites_never_located(proxmox, monkeypatch, estate, tmp_path):
    """The report gives the names of the file (the operator chose them) and the URL of each remote. It
    never gives the path of the file or of a secret."""
    east = dict(estate.tables["lab"]["pve"], base_url="https://east.invalid:8006/api2/json",
                token_path=f"/nonexistent/{MARK}/tok")
    text = __import__("conftest").sites_toml({"lab": dict(estate.tables["lab"]), "edge": {"east": east}})
    reg = tmp_path / f"{MARK}-sites.toml"
    reg.write_text(text)
    reg.chmod(0o600)
    monkeypatch.setenv("PROXIMO_SITES", str(reg))
    r = _report()
    assert r["sites"]["edge"]["east"]["base_url"] == "https://east.invalid:8006/api2/json"
    assert MARK not in json.dumps(r)


# --- the ledger (PROVE) --------------------------------------------------------------------------

def test_the_ledger_section_reads_the_chain_keyed_and_whole(proxmox):
    r = _report()
    led = r["ledger"]
    assert led["keyed"] is True and led["key_readable"] is True and led["chain"] == "ok"
    assert led["rows"] >= 2 and led["in_flight"] == 0
    assert r["pillars"]["PROVE"]["standing"] is True


def test_an_unkeyed_log_is_sealed_at_the_doctors_own_arrival_and_the_archive_is_named(proxmox):
    """The ledger is always keyed. A LOG can still be unkeyed: a writer that bypassed the door wrote it
    with no key. The doctor arrives through the door like every verb, so the door seals that log and
    starts the keyed one before the report reads it: the report says so, by the archive's name, and
    PROVE stands on the live chain. The archive is evidence too; the flag says how to verify it."""
    from proximo.core.ledger import Ledger
    log = os.environ["PROXIMO_LEDGER_LOG"]
    Ledger(log).record("legacy", path="/x")                          # a bare SHA-256 row, with no key
    r = _report()
    led = r["ledger"]
    assert led["mode"] == "keyed" and led["keyed"] is True and led["chain"] == "ok"
    assert led["sealed_archive"].startswith("proximo-test-audit.log.unkeyed-")
    assert any("sealed rotation archive" in f and "proximo_ledger_verify(archive=" in f for f in r["flags"])
    assert r["pillars"]["PROVE"]["standing"] is True
    assert _report()["ledger"]["sealed_archive"] == led["sealed_archive"]


def test_a_tampered_row_breaks_the_chain_and_prove_falls_with_exit_4(proxmox):
    _report()                                                               # two rows on the chain
    log = os.environ["PROXIMO_LEDGER_LOG"]
    lines = open(log, encoding="utf-8").read().splitlines(keepends=True)
    i = next(n for n, x in enumerate(lines) if '"outcome":"ok"' in x)
    lines[i] = lines[i].replace('"outcome":"ok"', '"outcome":"OK"', 1)     # one byte of history rewritten
    open(log, "w", encoding="utf-8").writelines(lines)
    r = _report()
    assert r["ledger"]["chain"].startswith("broken at ") and r["pillars"]["PROVE"]["standing"] is False
    assert r["complete"] is False and r["exit"] == shell.EXIT_VENDOR and any("chain" in f for f in r["flags"])


def test_an_open_executing_row_is_counted_in_flight_and_flagged(proxmox, monkeypatch):
    row = engine.resolve("pve", "PUT", "/nodes/pve1/qemu/101/config")
    ledger_row.write(LedgerConfig.from_environment(), "execute", Row(**{**row.__dict__}),
                   outcome="executing", detail={"intent": "deadbeef", "undo": {"captured": False}},
                   called="/nodes/pve1/qemu/101/config")
    r = _report()
    assert r["ledger"]["in_flight"] == 1 and any("in flight" in f for f in r["flags"])
    assert r["ledger"]["not_known"] == 0 and r["ledger"]["not_known_calls"] == []      # no outcome row at all


def _lost(intent: str, vmid: int = 101) -> None:
    """One confirmed call whose request was sent and no status came back: its executing row, then its error row
    with `delivery: unknown`, as the engine writes them."""
    row = engine.resolve("pve", "PUT", "/nodes/pve1/qemu/101/config")
    tiered = Row(**{**row.__dict__})
    called = f"/nodes/pve1/qemu/{vmid}/config"
    ledger_row.write(LedgerConfig.from_environment(), "execute", tiered, outcome="executing",
                   detail={"intent": intent, "undo": {"captured": False}}, called=called)
    ledger_row.write(LedgerConfig.from_environment(), "error", tiered, outcome="error",
                   detail={"intent": intent, "path": called, "delivery": "unknown", "error": "ReadTimeout"},
                   called=called)


def test_a_call_that_ended_not_known_is_not_in_flight_and_is_said_as_not_known(proxmox):
    """Its error row ended it; whether the vendor took it is not known. It is not running now."""
    _lost("feedface")
    r = _report()
    assert r["ledger"]["in_flight"] == 0 and not any("in flight" in f for f in r["flags"]), r["flags"]
    assert r["ledger"]["not_known"] == 1
    assert r["ledger"]["not_known_calls"] == [{"intent": "feedface", "method": "PUT",
                                               "published_path": "/nodes/{node}/qemu/{vmid}/config",
                                               "path": "/nodes/pve1/qemu/101/config",
                                               "ts": r["ledger"]["not_known_calls"][0]["ts"]}]
    assert any(f.startswith("1 mutation(s) ended not known") for f in r["flags"]), r["flags"]


def test_ten_lost_answers_are_ten_not_known_and_none_in_flight(proxmox):
    for n in range(10):
        _lost(f"cafe{n:04d}", vmid=101 + n)
    r = _report()
    assert r["ledger"]["in_flight"] == 0 and r["ledger"]["not_known"] == 10
    assert [c["intent"] for c in r["ledger"]["not_known_calls"]] == [f"cafe{n:04d}" for n in range(10)]


# --- the pillars ---------------------------------------------------------------------------------

def test_the_six_pillars_are_reported_and_an_empty_one_carries_the_line_that_raises_it(proxmox):
    r = _report()
    p = r["pillars"]
    assert set(p) == {"PLAN", "CONSENT", "PROVE", "UNDO", "DIAGNOSE", "CONTAIN"}
    assert p["PLAN"]["standing"] is True and p["UNDO"] == {"standing": True, "creates_judged": 5}
    assert p["CONSENT"]["standing"] is False and "PROXIMO_CONSENT_DIR=" in p["CONSENT"]["raise"]
    assert p["CONTAIN"]["trip"] == {"configured": False, "tripped": False}
    assert "PROXIMO_CONTAIN_TRIP_PATH=" in p["CONTAIN"]["raise"]
    assert p["CONTAIN"]["rate"] == {"max": None, "window": 60} and p["CONTAIN"]["forbid"] == 0
    assert p["CONTAIN"]["taint"] == {"track": False, "forbid": False, "require_consent": False, "fence": False}
    assert p["DIAGNOSE"]["lanes"] == {"agent": {"open": False}, "shell": {"open": False}, "node": {"open": False},
                                      "download": {"open": False}}
    assert any("CONSENT" in f for f in r["flags"]) and any("CONTAIN" in f for f in r["flags"])


def test_a_raised_pillar_reports_standing_through_the_spines_own_readers(proxmox, monkeypatch, tmp_path):
    consent = tmp_path / f"{MARK}-consent"
    consent.mkdir()
    trip = tmp_path / f"{MARK}-trip"
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(consent))
    monkeypatch.setenv("PROXIMO_CONSENT_TTL_SECONDS", "120")
    monkeypatch.setenv("PROXIMO_CONTAIN_TRIP_PATH", str(trip))
    monkeypatch.setenv("PROXIMO_RATE_MAX", "5")
    monkeypatch.setenv("PROXIMO_RATE_WINDOW", "600")
    monkeypatch.setenv("PROXIMO_FORBID", "purge=1,DELETE /nodes")
    monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")
    monkeypatch.setenv("PROXIMO_TAINT_FENCE", "1")
    monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1")
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "101,102")
    monkeypatch.setenv("PROXIMO_ENABLE_NODE_SHELL", "1")
    r = _report()
    p = r["pillars"]
    assert p["CONSENT"] == {"standing": True, "ttl_seconds": 120}
    assert p["CONTAIN"]["trip"] == {"configured": True, "tripped": False}
    assert p["CONTAIN"]["rate"] == {"max": 5, "window": 600} and p["CONTAIN"]["forbid"] == 2
    assert p["CONTAIN"]["taint"]["track"] is True and p["CONTAIN"]["taint"]["fence"] is True
    assert p["DIAGNOSE"]["lanes"]["shell"] == {"open": True, "allowlist": 2}
    assert p["DIAGNOSE"]["lanes"]["node"] == {"open": True}
    assert not any("CONSENT" in f for f in r["flags"])
    trip.write_text("stopped by the operator at 03:00")
    r = _report()
    assert r["pillars"]["CONTAIN"]["trip"] == {"configured": True, "tripped": True,
                                               "reason": "stopped by the operator at 03:00"}
    assert any("tripped" in f for f in r["flags"])
    assert MARK not in json.dumps(r)


def test_a_retired_switch_is_flagged_with_the_spines_own_sentence(proxmox, monkeypatch):
    monkeypatch.setenv("PROXIMO_SCOPE_PATH", "/x/scope.toml")
    r = _report()
    assert r["retired"] == [settings.retired_refusal().reason] and any("PROXIMO_SCOPE_PATH" in f for f in r["flags"])
    assert "/x/scope.toml" not in json.dumps(r)


# --- disclosure: yes, never where ------------------------------------------------------------------

def test_no_path_of_a_switch_or_a_secret_and_no_token_byte_reaches_the_answer(proxmox, monkeypatch, estate, tmp_path):
    """THE RULE IS A TEST. Every path the operator could set carries the marker; the token file's
    bytes are distinctive; the whole JSON must carry neither. The control plants one path."""
    tok = tmp_path / f"{MARK}-token"
    tok.write_text(f"root@pam!x={MARK}-TOKEN-BYTES")
    tok.chmod(0o600)
    estate.change("pve", token_path=str(tok), arm_source=str(tmp_path / f"{MARK}-arm_source"),
                  readonly_source=str(tmp_path / f"{MARK}-readonly_source"))
    for var in ("PROXIMO_CONSENT_DIR", "PROXIMO_CONTAIN_TRIP_PATH", "PROXIMO_RESTORE_DIR", "PROXIMO_LEDGER_KEY_PATH"):
        monkeypatch.setenv(var, str(tmp_path / f"{MARK}-{var.lower()}"))
    (tmp_path / f"{MARK}-proximo_consent_dir").mkdir()
    r = _report()
    text = json.dumps(r)
    assert _pve(r)["usable"] is True and _pve(r)["reach"]["version"] == "9.2.2"   # the token file was read and used
    assert MARK not in text and "TOKEN-BYTES" not in text, text
    assert os.environ["PROXIMO_LEDGER_LOG"] not in text                       # the ledger's path stays out too
    planted = {**r, "where": os.environ["PROXIMO_CONSENT_DIR"]}
    assert MARK in json.dumps(planted)                                      # the control: a path would be seen


# --- the door ------------------------------------------------------------------------------------

def test_the_shell_door_dispatches_doctor_like_mint_and_prints_only_json(proxmox, capsys):
    rc = shell.main(["doctor"])
    out = capsys.readouterr()
    r = json.loads(out.out)
    assert rc == shell.EXIT_OK and r["complete"] is True and "exit" not in r    # the code is the process's, not a field
    assert out.err == ""


def test_the_shell_door_exit_follows_the_report(proxmox, capsys):
    proxmox.fail = "/version"
    assert shell.main(["doctor"]) == shell.EXIT_VENDOR
    json.loads(capsys.readouterr().out)


def test_doctor_takes_no_arguments(proxmox, capsys):
    assert shell.main(["doctor", "pve"]) == shell.EXIT_USAGE
    assert "doctor takes no arguments" in capsys.readouterr().err


def test_the_module_stays_small():
    """The doctor module stays small: 282 lines that are not blank, at most."""
    import inspect
    # The doctor reports what each station says. The words and the logic of a station are in the module of
    # that station (core/anchor.py, core/ledger.py, estate/memory.py, doctor/same_user.py, vendor/arm.py).
    assert len([x for x in inspect.getsource(doctor).splitlines() if x.strip()]) <= 282


def test_the_refusal_of_a_readable_secret_is_said_without_its_path(proxmox, estate, tmp_path):
    """The check of the secret file names the file and the chmod for the terminal of the operator. In a report
    that could be pasted anywhere, the path is a locator: the report says the fix and not the path."""
    tok = tmp_path / f"{MARK}-loose.token"
    tok.write_text("root@pam!x=abc")
    tok.chmod(0o644)
    estate.change("pve", token_path=str(tok))
    r = _report()
    pve = _pve(r)
    assert pve["usable"] is False and "other users on this machine can read the file of its secret" in pve["error"]
    assert "chmod 600" in pve["error"] and MARK not in json.dumps(r)


# --- whole reads, and the trip file --------------------------------------

def test_an_oversize_answer_under_a_set_cap_is_read_whole_and_the_report_is_complete(proxmox, monkeypatch):
    """The doctor's reads are whole: an answer longer than a set `PROXIMO_RAW_MAX_BYTES` gives the version and the
    paths, and the report is complete with no flag of a cut. A cut envelope would read as version None
    and "0 permissions"."""
    monkeypatch.setattr(proxmox, "call", lambda m, p, params=None: {"version": "9.2.2", "pad": "x" * 5000})
    monkeypatch.setenv("PROXIMO_RAW_MAX_BYTES", "2048")
    r = _report()
    reach = _pve(r)["reach"]
    assert reach["version"] == "9.2.2"
    assert reach["permissions"] == {"paths": 2, "listed": ["pad", "version"]}   # the stand-in answers every path alike
    assert not any("pve" in f and "cut" in f for f in r["flags"]), r["flags"]
    named = [f for f in r["flags"] if not f.startswith(doctor._ADVISORY)]
    assert named == ["PROXIMO_RAW_MAX_BYTES is set and is not read: every answer is whole"], r["flags"]


def test_a_300_path_permission_map_under_a_set_cap_is_read_whole(proxmox, monkeypatch):
    """300 paths, longer than a set `PROXIMO_RAW_MAX_BYTES`: the map is read whole, no flag says
    that what it holds is not known, and the report is complete."""
    big = {f"/vms/{n}": {"VM.Audit": 1} for n in range(100, 400)}
    monkeypatch.setattr(proxmox, "call",
                        lambda m, p, params=None: big if p == "/access/permissions" else {"version": "9.2.2"})
    monkeypatch.setenv("PROXIMO_RAW_MAX_BYTES", "2000")
    r = _report()
    reach = _pve(r)["reach"]
    assert reach["version"] == "9.2.2" and reach["permissions"]["paths"] == 300
    assert not any("cut by the door" in f or "not known" in f for f in r["flags"])
    named = [f for f in r["flags"] if not f.startswith(doctor._ADVISORY)]
    assert named == ["PROXIMO_RAW_MAX_BYTES is set and is not read: every answer is whole"], r["flags"]


def test_the_trip_files_text_is_one_bounded_line_with_no_path(proxmox, monkeypatch, tmp_path):
    """The report never gives the whole content of the trip file. A trip path that points wrong is
    any file, a token file too. The reason is bounded, scrubbed, one line."""
    trip = tmp_path / f"{MARK}-trip"
    # (a fake path shape: the release leak audit refuses a root-path literal anywhere in the tree)
    trip.write_text("stopped: see /opt/lab/secret.key and " + "x" * 500 + "\nline two")
    monkeypatch.setenv("PROXIMO_CONTAIN_TRIP_PATH", str(trip))
    r = _report()
    reason = r["pillars"]["CONTAIN"]["trip"]["reason"]
    assert "/opt/lab/secret.key" not in json.dumps(r) and "\n" not in reason and len(reason) <= 220
    assert "line two" not in reason or len(reason) <= 220


def test_a_tripped_host_is_not_a_complete_report(proxmox, monkeypatch, tmp_path):
    """"CONTAIN is tripped" is not advice: a Proximo that refuses every mutation does not report
    complete."""
    trip = tmp_path / f"{MARK}-trip"
    trip.write_text("halt")
    monkeypatch.setenv("PROXIMO_CONTAIN_TRIP_PATH", str(trip))
    r = _report()
    assert r["pillars"]["CONTAIN"]["trip"]["tripped"] is True and r["complete"] is False and r["exit"] == shell.EXIT_OK


# --- every refusal the report repeats goes out scrubbed -----------------------------
#
# The report repeats a refusal of the record, of undo.toml, of the sites file and of a read. No raise
# text that reaches these four places carries a path. The records (held/undo/taint/secrets) name their
# file by bare name, and the sites file names its env var. The ledger's `no ledger at <path>` does carry
# one, and `_ledger` drops it. So these tests drive a ProximoError that carries a path. The rule: a
# refusal that the report repeats can locate a thing, and it goes through the one scrubber.

_LOCATED = f"refused: /opt/{MARK}/record.toml is not readable, see 'C:\\lab\\{MARK}\\x' and https://box.invalid:8006/x"


def _raises(*_a, **_k):
    raise ProximoError(_LOCATED)


def test_a_located_record_refusal_is_repeated_without_the_locator(proxmox, monkeypatch):
    monkeypatch.setattr(governance, "table", _raises)
    r = _report()
    assert MARK not in json.dumps(r) and "box.invalid" not in json.dumps(r)
    assert r["record"] == {"refused": "refused: <path> is not readable, see <path> and <url>"}
    assert any("the record is refused" in f and "<path>" in f for f in r["flags"])


def test_a_located_sites_refusal_is_repeated_without_the_locator(proxmox, monkeypatch):
    monkeypatch.setattr(doctor.sites, "load", _raises)
    r = _report()
    assert MARK not in json.dumps(r)
    assert r["sites"] == {"refused": "refused: <path> is not readable, see <path> and <url>"}
    assert any(f.startswith("the sites file is set and cannot be read: ") and "<path>" in f for f in r["flags"])
    assert r["exit"] == shell.EXIT_USAGE


def test_a_sites_file_that_is_missing_is_said_without_its_path(proxmox, monkeypatch, tmp_path):
    """The same with the real loader: `PROXIMO_SITES` names a file that is not there."""
    monkeypatch.setenv("PROXIMO_SITES", str(tmp_path / f"{MARK}-sites.toml"))
    r = _report()
    assert MARK not in json.dumps(r) and "refused" in r["sites"]
    assert any(f.startswith("the sites file is set and cannot be read: ") for f in r["flags"]), r["flags"]


def test_a_located_spine_refusal_of_a_read_is_repeated_without_the_locator(proxmox, monkeypatch):
    monkeypatch.setattr(engine, "execute", _raises)
    r = _report()
    assert MARK not in json.dumps(r)
    assert _pve(r)["reach"]["version"] == {"error": "refused",
                                           "reason": "refused: <path> is not readable, see <path> and <url>"}


def test_an_advisory_consent_says_so_in_the_health_report(proxmox, monkeypatch, tmp_path):
    # the exception is visible everywhere it could be mistaken for a lock, DIAGNOSE included
    consent = tmp_path / f"{MARK}-consent"
    consent.mkdir()
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(consent))
    monkeypatch.setenv("PROXIMO_CONSENT_SAME_USER", "advisory")
    r = _report()
    assert r["pillars"]["CONSENT"]["advisory"] is True
    assert any("advisory" in f and "speed bump" in f for f in r["flags"]), r["flags"]


# --- the arm and the ssh destinations, as the engine enforces them ---------------------------------

@pytest.fixture
def bare(monkeypatch, tmp_path, estate):
    """The real arm gate (the shared fixture patches it): one remote with a token and NO arm source."""
    keep = ("PROXIMO_LEDGER_LOG", "PROXIMO_ENV_FILE", "PROXIMO_SITES")
    for var in [v for v in os.environ if v.startswith("PROXIMO_") and v not in keep]:
        monkeypatch.delenv(var)
    tok = tmp_path / "token"
    tok.write_text("secret-token")
    os.chmod(tok, 0o600)
    estate.write({"lab": {"pve": {"product": "pve", "base_url": "https://pve.invalid:8006/api2/json",
                                  "token_path": str(tok)}}})
    w = Wire()
    monkeypatch.setattr(engine, "_client", lambda product, c: w)
    return w


def test_doctor_says_the_arm_is_enforced_when_none_is_configured_for_the_engine_refuses_every_mutation(bare, capsys):
    """No arm source means NO mutation runs (`engine.verdict` refuses on `not armed`): doctor must not say
    `enforced: false` of a gate that is refusing."""
    arm_says = _pve(_report())["arm"]
    assert arm_says["enforced"] is True and arm_says["armed"] is False
    assert shell.main(["POST", "/pools", "poolid=x", "--confirm"]) == 2            # the same gate, refusing
    assert "not armed" in capsys.readouterr().err


def test_doctor_says_that_disarm_has_no_read_only_token_to_put_back(bare, estate, tmp_path, capsys):
    """A remote made by hand with a served token, no `readonly_source` and no arm record: each
    mutation is refused, `disarm` refuses too, and the served file stays as it is.
    Doctor says it, as advice: the report is still complete. With a `readonly_source` it says nothing."""
    report = _report()
    said = [f for f in report["flags"] if f.startswith(arm.NO_READONLY)]
    assert said == ["`disarm` has no read-only token to put back on lab/pve (pve): the remote has no "
                    "`readonly_source`; it has no `arm_source` and no `arm_sha256` either, so `disarm` "
                    "refuses and leaves a served token as it is"]
    assert all(f.startswith(doctor._ADVISORY) for f in said)
    assert shell.main(["disarm", "--site", "lab", "--remote", "pve"]) == 3     # what the line says
    assert "refusing to disarm" in capsys.readouterr().err

    read = tmp_path / "read.token"
    read.write_text("root@pam!read=00000000-0000-0000-0000-000000000000")
    os.chmod(read, 0o600)
    estate.write({"lab": {"pve": {"product": "pve", "base_url": "https://pve.invalid:8006/api2/json",
                                  "token_path": str(tmp_path / "token"), "readonly_source": str(read)}}})
    assert not [f for f in _report()["flags"] if f.startswith(arm.NO_READONLY)]
    # With an arm record and no `readonly_source`, the line says only what is absent: `disarm` is not said to refuse.
    estate.write({"lab": {"pve": {"product": "pve", "base_url": "https://pve.invalid:8006/api2/json",
                                  "token_path": str(tmp_path / "token"), "arm_sha256": "0" * 64}}})
    assert [f for f in _report()["flags"] if f.startswith(arm.NO_READONLY)] == [
        "`disarm` has no read-only token to put back on lab/pve (pve): the remote has no `readonly_source`"]


def test_doctor_names_the_nodes_that_have_an_ssh_destination_and_never_the_destination(proxmox, estate):
    """A command over SSH goes to the destination that `nodes` of the remote gives for the node. The
    report says which nodes have one. The destination itself (a user and a host) is not in the report."""
    assert "ssh_nodes" not in _pve(_report())
    estate.change("pve", nodes={"pve1": f"root@{MARK}-lab", "pve2": "pve-two"})
    r = _report()
    assert _pve(r)["ssh_nodes"] == ["pve1", "pve2"] and MARK not in json.dumps(r)


def test_doctor_does_not_echo_an_ssh_destination_that_is_not_one(proxmox, estate):
    estate.change("pve", nodes={"pve1": "-oProxyCommand=" + MARK})
    r = _report()
    assert _pve(r)["usable"] is False and "must be a safe SSH destination" in _pve(r)["error"]
    assert MARK not in json.dumps(r)
