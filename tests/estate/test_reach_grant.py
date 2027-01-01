"""The reach grant, observable.

`PROXIMO_CT_ALLOWLIST` and `PROXIMO_AGENT_ALLOWLIST` are the perimeter of the one channel a
Proxmox ACL cannot scope (ssh -> pct exec). A door compares the grant it starts with against the
last grant the ledger recorded. When the grant moved, the door writes a `reach_grant` row. So "who widened
what the agent can reach, and when" is provable from the chain. Doctor reads it back, and
optionally tells which allowlisted guests the served token holds a chosen privilege on.
"""
from __future__ import annotations

import json
import os

import httpx
import pytest

from conftest import give_door_tokens
from proximo.core import engine, gates
from proximo.core import ledger as L
from proximo.doctor import doctor
from proximo.doors.mcp import stdio
from proximo.estate import reach
from proximo.operator import settings

MARK = "zq9x-secret-marker"


@pytest.fixture
def lane(monkeypatch, tmp_path):
    """A clean reach environment: no allowlist, no switch; a ledger under tmp. The sites file of
    the test stays: a door does not start with none."""
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_LEDGER_LOG", "PROXIMO_SITES"):
            monkeypatch.delenv(var)
    give_door_tokens(monkeypatch, tmp_path)          # a network door does not start without a token
    settings._STATE.update(settings._fresh_state())

    def set_(ct=None, agent=None, exec_on=None, agent_on=None):
        for name, val in (("PROXIMO_CT_ALLOWLIST", ct), ("PROXIMO_AGENT_ALLOWLIST", agent)):
            if val is not None:
                monkeypatch.setenv(name, val)
        if exec_on is not None:
            monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1" if exec_on else "0")
        if agent_on is not None:
            monkeypatch.setenv("PROXIMO_ENABLE_AGENT", "1" if agent_on else "0")
    return set_


def _rows():
    log = os.environ["PROXIMO_LEDGER_LOG"]
    if not os.path.exists(log):
        return []
    with open(log, encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


def _reach_rows():
    return [r for r in _rows() if r["action"] == "reach_grant"]


def _greet(door="mcp-stdio"):
    return reach.greet("proximo-test", door)


# --- the row: first seen, widened, narrowed, unchanged --------------------------------------------

def test_the_first_start_records_the_grant_as_first_seen(lane):
    lane(ct="105, 101", exec_on=True)
    assert _greet() is True
    (row,) = _reach_rows()
    d = row["detail"]
    assert d["change"] == "first" and d["door"] == "mcp-stdio"
    assert d["lanes"]["shell"] == {"enabled": True, "ids": ["101", "105"], "garbled": False, "grants": True}
    assert d["lanes"]["agent"] == {"enabled": False, "ids": [], "garbled": False, "grants": False}
    assert set(d["lanes"]) == set(gates._LANES)          # every opt-in lane the spine keeps, node and download too


def test_an_unchanged_restart_records_nothing(lane):
    lane(ct="101,105", exec_on=True)
    _greet()
    _greet()
    assert len(_reach_rows()) == 1


def test_the_same_ids_in_another_order_are_the_same_grant(lane, monkeypatch):
    lane(ct="101,105", exec_on=True)
    _greet()
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", " 105 ,101,, 105")
    _greet()
    assert len(_reach_rows()) == 1


def test_ids_added_are_a_widening_and_name_exactly_what_was_added(lane, monkeypatch):
    lane(ct="101", exec_on=True)
    _greet()
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "101,110,105")
    _greet()
    d = _reach_rows()[-1]["detail"]
    assert d["change"] == "widened"
    assert d["added"] == {"shell": ["105", "110"]} and d["removed"] == {}


def test_a_star_appearing_is_a_widening(lane, monkeypatch):
    lane(ct="101", exec_on=True)
    _greet()
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "101, *")
    _greet()
    d = _reach_rows()[-1]["detail"]
    assert d["change"] == "widened" and d["lanes"]["shell"]["ids"] == ["*"]
    assert d["added"] == {"shell": ["*"]}


def test_ids_removed_are_a_narrowing(lane, monkeypatch):
    lane(ct="101,105,110", exec_on=True)
    _greet()
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "101")
    _greet()
    d = _reach_rows()[-1]["detail"]
    assert d["change"] == "narrowed" and d["removed"] == {"shell": ["105", "110"]} and d["added"] == {}


def test_a_star_leaving_is_a_narrowing(lane, monkeypatch):
    lane(ct="*", exec_on=True)
    _greet()
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "101")
    _greet()
    d = _reach_rows()[-1]["detail"]
    assert d["change"] == "narrowed" and d["removed"] == {"shell": ["*"]}


def test_switching_a_lane_on_is_a_widening_though_the_ids_did_not_move(lane, monkeypatch):
    lane(ct="101", exec_on=False)
    _greet()
    monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1")
    _greet()
    d = _reach_rows()[-1]["detail"]
    assert d["change"] == "widened" and d["added"] == {"shell": ["enabled"]}


def test_the_agent_lane_is_a_grant_too(lane, monkeypatch):
    lane(agent="100", agent_on=True)
    _greet()
    monkeypatch.setenv("PROXIMO_AGENT_ALLOWLIST", "100,200")
    _greet()
    d = _reach_rows()[-1]["detail"]
    assert d["change"] == "widened" and d["added"] == {"agent": ["200"]}


def test_a_widening_and_a_removal_together_is_a_widening_naming_both(lane, monkeypatch):
    lane(ct="101,105", exec_on=True)
    _greet()
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "101,300")
    _greet()
    d = _reach_rows()[-1]["detail"]
    assert d["change"] == "widened" and d["added"] == {"shell": ["300"]} and d["removed"] == {"shell": ["105"]}


def test_a_garbled_grant_is_recorded_as_denying_everything(lane):
    lane(exec_on=True)
    os.environ["PROXIMO_CT_ALLOWLIST"] = "101"
    _greet()
    # the list shape is unreachable from a process env; the parser's own garbled answer is what the row carries
    assert reach.current()["shell"]["garbled"] is False
    assert reach._lane_of(frozenset(), False, True, True) == {
        "enabled": True, "ids": [], "garbled": True, "grants": False}


def test_the_row_carries_ids_and_a_source_in_words_never_a_path_or_a_value_of_another_key(
        lane, tmp_path, monkeypatch, estate):
    f = tmp_path / f"{MARK}.env"
    f.write_text("PROXIMO_CT_ALLOWLIST=101\nPROXIMO_ENABLE_EXEC=1\n")
    monkeypatch.setenv("PROXIMO_ENV_FILE", str(f))
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", f"/etc/{MARK}-consent")       # a different key, and its value
    estate.change("pve", token_path=f"/etc/{MARK}-token")                    # and a field of a remote
    settings.load(announce=False)
    _greet()
    raw = json.dumps(_reach_rows()[0])
    assert MARK not in raw and "/" not in json.dumps(_reach_rows()[0]["detail"]["lanes"])
    assert _reach_rows()[0]["detail"]["source"]["shell"] == "the env file"


# --- a ledger that cannot be compared against -----------------------------------------------------

def _tamper_the_first_row():
    log = os.environ["PROXIMO_LEDGER_LOG"]
    rows = open(log, encoding="utf-8").read().splitlines()
    first = json.loads(rows[0])
    first["part"] = "forged"
    rows[0] = json.dumps(first, separators=(",", ":"))
    open(log, "w", encoding="utf-8").write("\n".join(rows) + "\n")


def _unreadable_ledger():
    """A ledger the door cannot read or open: the path is a directory."""
    log = os.environ["PROXIMO_LEDGER_LOG"]
    if os.path.exists(log):
        os.remove(log)
    os.mkdir(log)


def test_a_chain_that_will_not_verify_does_not_brick_the_door_it_is_loud_and_still_names_a_widening(
        lane, capsys, monkeypatch):
    lane(ct="101", exec_on=True)
    _greet()
    _tamper_the_first_row()
    capsys.readouterr()
    assert _greet() is True                                    # the engine keeps receipting on such a chain
    err = capsys.readouterr().err
    assert "not proven" in err and "proximo_ledger_verify" in err and os.environ["PROXIMO_LEDGER_LOG"] not in err
    assert len(_reach_rows()) == 1                             # unchanged: loud, but no heartbeat row
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "101,999")
    assert _greet() is True
    last = _reach_rows()[-1]
    assert last["detail"]["change"] == "widened" and last["detail"]["added"] == {"shell": ["999"]}
    assert last["outcome"] == "unproven" and "does not verify" in last["detail"]["reason"]


def test_doctor_flags_an_unprovable_baseline_and_the_report_is_not_complete(proxmox, lane):
    lane(ct="101", exec_on=True)
    _greet()
    _tamper_the_first_row()
    r = doctor.run()
    assert any(f.startswith("reach: the grant's record cannot be proven") for f in r["flags"])
    assert r["complete"] is False


def test_a_ledger_that_cannot_be_read_refuses_the_start_when_a_lane_is_open(lane, capsys):
    lane(ct="101", exec_on=True)
    _unreadable_ledger()
    assert _greet() is False
    err = capsys.readouterr().err
    assert "could not be compared" in err and "refuses to start" in err and os.environ["PROXIMO_LEDGER_LOG"] not in err


def test_with_every_lane_closed_an_unreadable_ledger_is_said_and_the_door_starts(lane, capsys):
    lane(ct="101", exec_on=False)
    _unreadable_ledger()
    assert _greet() is True
    assert "every lane is closed" in capsys.readouterr().err


def test_a_row_that_cannot_be_written_refuses_the_start_when_a_lane_is_open(lane, monkeypatch):
    from proximo.core.ledger import Ledger  # noqa: PLC0415

    def boom(self, *a, **k):
        raise OSError("disk full")
    monkeypatch.setattr(Ledger, "record", boom)
    lane(ct="101", exec_on=True)
    assert _greet() is False


def test_a_node_shell_or_download_lane_open_counts_as_open_when_the_grant_cannot_be_written(lane, monkeypatch):
    monkeypatch.setenv("PROXIMO_ENABLE_DOWNLOAD", "1")
    _unreadable_ledger()
    assert _greet() is False


@pytest.mark.parametrize("env,lane_name", [("PROXIMO_ENABLE_NODE_SHELL", "node"),
                                           ("PROXIMO_ENABLE_DOWNLOAD", "download")])
def test_switching_a_lane_with_no_allowlist_on_is_a_widening(lane, monkeypatch, env, lane_name):
    lane(ct="101", exec_on=True)
    _greet()
    monkeypatch.setenv(env, "1")
    _greet()
    d = _reach_rows()[-1]["detail"]
    assert d["change"] == "widened" and d["added"] == {lane_name: ["enabled"]}


def test_a_lane_switched_on_with_an_empty_allowlist_is_open_for_the_record_and_grants_nothing(proxmox, lane, capsys):
    lane(exec_on=True)
    _greet()
    assert _reach_rows()[0]["detail"]["lanes"]["shell"]["grants"] is False
    r = doctor.run()
    assert any("shell lane is switched on and grants nothing" in f for f in r["flags"])
    _unreadable_ledger()
    capsys.readouterr()
    assert _greet() is False and "shell grant(s) nothing" in capsys.readouterr().err


# --- per door: two deployments with different env must not hide behind each other ------------------

def test_a_door_is_compared_with_its_own_last_row_not_the_newest_row_of_another_door(lane, monkeypatch):
    lane(ct="101", exec_on=True)
    _greet("mcp-stdio")
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "*")
    _greet("rest")                                   # another deployment, wide: its own first row
    _greet("mcp-stdio")                                  # stdio widened 101 -> *: hidden if the baseline were rest's
    d = _reach_rows()[-1]["detail"]
    assert d["door"] == "mcp-stdio" and d["change"] == "widened" and d["added"] == {"shell": ["*"]}


def test_two_doors_with_different_env_do_not_flap_widened_narrowed_every_start(lane, monkeypatch):
    for _ in range(3):
        monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1")
        monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "101")
        _greet("mcp-stdio")
        monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "101,105,110")
        _greet("rest")
    rows = [(r["detail"]["door"], r["detail"]["change"]) for r in _reach_rows()]
    assert rows == [("mcp-stdio", "first"), ("rest", "first")]


# --- a wiped, replaced or rotated ledger does not read as a clean first ---------------------------

def test_a_wiped_ledger_with_the_key_left_behind_is_first_with_history_and_unproven_with_a_lane_open(
        lane, capsys):
    lane(ct="101", exec_on=True)
    _greet()
    os.remove(os.environ["PROXIMO_LEDGER_LOG"])                  # the key stays beside it
    capsys.readouterr()
    assert _greet() is True
    row = _reach_rows()[-1]
    assert row["detail"]["change"] == "first_with_history" and row["outcome"] == "unproven"
    assert "not proven" in capsys.readouterr().err


def test_first_with_history_with_every_lane_closed_is_recorded_but_not_unproven(lane):
    lane(ct="101", exec_on=False)
    _greet()
    os.remove(os.environ["PROXIMO_LEDGER_LOG"])
    _greet()
    row = _reach_rows()[-1]
    assert row["detail"]["change"] == "first_with_history" and row["outcome"] == "ok"


def test_a_ledger_that_held_receipts_but_no_reach_row_is_first_with_history(lane):
    """The upgrade case, and the same shape as a wipe that kept some rows: said, not assumed clean."""
    from proximo.core.ledger import LedgerConfig  # noqa: PLC0415
    from proximo.core.ledger_open import open_ledger  # noqa: PLC0415
    open_ledger(LedgerConfig.from_environment()).record("door_start", part="door/mcp-stdio", detail={})
    lane(ct="101", exec_on=True)
    _greet()
    assert _reach_rows()[0]["detail"]["change"] == "first_with_history"


def test_a_sealed_rotation_archive_is_followed_for_the_last_reach_row(lane, monkeypatch):
    """An unkeyed ledger is sealed and rotated by open_ledger at the start: the live log is then
    empty of reach rows, and the widening must still be named against the archive's last row."""
    from proximo.core.ledger import Ledger  # noqa: PLC0415
    lane(ct="101", exec_on=True)
    lanes = reach.current()
    Ledger(os.environ["PROXIMO_LEDGER_LOG"]).record(           # an unkeyed chain with a reach row
        reach.ACTION, part=reach.PART, detail={"door": "mcp-stdio", "change": "first", "lanes": lanes})
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "101,105")
    _greet()
    d = _reach_rows()[-1]["detail"]
    assert d["change"] == "widened" and d["added"] == {"shell": ["105"]}


def test_the_operators_pin_makes_a_rolled_back_ledger_unprovable(lane, monkeypatch, capsys):
    lane(ct="101", exec_on=True)
    _greet()
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "101,105")
    _greet()
    log = os.environ["PROXIMO_LEDGER_LOG"]
    rows = open(log, encoding="utf-8").read().splitlines()
    monkeypatch.setenv("PROXIMO_LEDGER_EXPECTED_HEAD", json.loads(rows[-1])["entry_hash"])   # the widening is pinned
    open(log, "w", encoding="utf-8").write(rows[0] + "\n")                                  # ...then cut away
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "101,105,110")
    capsys.readouterr()
    _greet()
    last = _reach_rows()[-1]
    assert last["outcome"] == "unproven" and "pinned row not in the chain" in last["detail"]["reason"]
    assert "not proven" in capsys.readouterr().err


def test_concurrent_starts_write_one_row_for_one_change(lane, monkeypatch):
    import threading
    import time
    lane(ct="101", exec_on=True)
    real = reach.baseline
    inside, calls = threading.Event(), []

    def slow(ledger_config, **k):
        got = real(ledger_config, **k)
        calls.append(1)
        if len(calls) == 1:
            inside.set()
            time.sleep(0.4)                      # the first start has read "none" and is about to write
        return got
    monkeypatch.setattr(reach, "baseline", slow)
    t1 = threading.Thread(target=_greet)
    t1.start()
    inside.wait(5)
    t2 = threading.Thread(target=_greet)
    t2.start()
    t1.join(10)
    t2.join(10)
    assert len(_reach_rows()) == 1


# --- the doors -------------------------------------------------------------------------------------

def test_the_stdio_door_records_the_grant_before_door_start_and_refuses_when_it_cannot_read_the_ledger(
        lane, monkeypatch):

    class _Server:
        def run(self):
            return None
    monkeypatch.setattr(stdio, "build_server", lambda *a, **k: _Server())
    monkeypatch.setattr("proximo.doors.mcp.sdk.run_stdio", lambda server: server.run())
    lane(ct="101", exec_on=True)
    assert stdio.main([]) == 0
    assert [r["action"] for r in _rows()] == ["reach_grant", "door_start", "door_end"]
    assert _reach_rows()[0]["detail"]["door"] == "mcp-stdio"
    _unreadable_ledger()
    ran = []
    monkeypatch.setattr(stdio, "build_server", lambda *a, **k: type("S", (), {"run": lambda s: ran.append(1)})())
    assert stdio.main([]) == 3
    assert ran == []


@pytest.mark.parametrize("modname,prefix", [("mcp.http", "MCP_HTTP"), ("rest", "REST"), ("a2a", "A2A")])
def test_every_network_door_records_the_grant_before_it_serves(lane, monkeypatch, modname, prefix):
    import importlib

    import uvicorn
    mod = importlib.import_module(f"proximo.doors.{modname}")
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: None)
    monkeypatch.setenv(f"PROXIMO_{prefix}_HOST", "127.0.0.1")
    lane(ct="101", exec_on=True)
    assert mod.main([]) == 0
    assert [r["action"] for r in _rows()] == ["reach_grant", "door_start", "door_end"]
    _unreadable_ledger()
    served = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: served.append(1))
    assert mod.main([]) == 3 and served == []


def test_the_shell_door_greets_before_a_call_that_can_mutate_and_not_before_a_read(proxmox, lane, monkeypatch):
    from proximo.doors import shell as shell  # noqa: PLC0415
    greeted, ran = [], []
    monkeypatch.setattr(reach, "greet", lambda prog, door: greeted.append(door) or True)
    monkeypatch.setattr(engine, "execute", lambda *a, **k: ran.append(a[0].method) or {})
    assert shell.main(["GET", "/version"]) == 0
    assert greeted == []
    assert shell.main(["POST", "/nodes/pve1/qemu/100/status/start", "--confirm"]) == 0
    assert greeted == ["shell"] and ran == ["GET", "POST"]
    refused = []
    monkeypatch.setattr(reach, "greet", lambda prog, door: refused.append(door) or False)
    assert shell.main(["POST", "/nodes/pve1/qemu/100/status/stop", "--confirm"]) == 3
    assert len(ran) == 2 and refused == ["shell"]            # the refusal is the greeting's: the call did not run


# --- doctor: the reach section ---------------------------------------------------------------------

class Wire:
    """Answers the doctor's reads and the per-guest permission query. `held` maps a guest path to
    the privileges the served token holds there, as PVE's per-path query answers them."""

    def __init__(self, held=None, fail=False):
        self.calls = []
        self.held = held or {}
        self.fail = fail

    def call(self, method, path, params=None):
        self.calls.append((method, path, dict(params or {})))
        if path == "/version":
            return {"version": "9.2.2"}
        if path == "/access/permissions":
            if params and params.get("path"):
                if self.fail:
                    req = httpx.Request(method, "https://pve.invalid:8006/api2/json" + path)
                    raise httpx.HTTPStatusError("403", request=req, response=httpx.Response(403, request=req))
                p = params["path"]
                return {p: {k: 1 for k in self.held.get(p, ())}} if self.held.get(p) else {}
            return {"/": {"Sys.Audit": 1}}
        raise AssertionError(f"unexpected read {method} {path}")


@pytest.fixture
def proxmox(lane, armed_remote, monkeypatch, estate):
    """The sites file has one remote, `lab/pve`: the armed one."""
    estate.write({"lab": {"pve": dict(estate.tables["lab"]["pve"])}})
    w = Wire()
    monkeypatch.setattr(engine, "_client", lambda product, c: w)
    return w


def test_doctor_reach_reads_back_the_grant_its_source_and_the_last_change(proxmox, lane, monkeypatch):
    lane(ct="101,105", exec_on=True)
    _greet()
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "101,105,110")
    _greet()
    r = doctor.run()
    sec = r["reach"]
    assert sec["lanes"]["shell"] == {"enabled": True, "ids": ["101", "105", "110"], "garbled": False,
                                     "grants": True, "source": "the process environment"}
    assert sec["doors"]["mcp-stdio"]["change"] == "widened"
    assert sec["last_change"]["change"] == "widened" and sec["last_change"]["added"] == {"shell": ["110"]}
    assert sec["last_change"]["ts"] and sec["recorded_matches_current"] is True
    assert not any("reach grant" in f for f in r["flags"])


def test_doctor_flags_a_grant_no_door_has_recorded_yet(proxmox, lane):
    lane(ct="101,105", exec_on=True)
    r = doctor.run()                                # nothing greeted the ledger: a door has not started
    assert r["reach"]["recorded_matches_current"] is False and r["reach"]["last_change"] is None
    assert any(f.startswith("the reach grant") for f in r["flags"])
    assert r["complete"] is True                    # advisory: it moves no exit code


def test_doctor_names_a_widening_not_yet_recorded(proxmox, lane, monkeypatch):
    lane(ct="101", exec_on=True)
    _greet()
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "*")
    r = doctor.run()
    assert r["reach"]["recorded_matches_current"] is False
    assert any(f.startswith("the reach grant") and "differs" in f for f in r["flags"])


def test_the_grant_of_a_door_from_before_its_new_name_is_the_grant_of_that_door(lane, monkeypatch):
    """An old ledger can hold the grant of a door under its old name: `stdio`, `http` or `cli`. The
    door compares its grant with that row. With no such rule, the first start of the door on that ledger
    would record `first`. The door would then not say that the grant is wider than the row."""
    lane(ct="101", exec_on=True)
    for old, now in (("stdio", "mcp-stdio"), ("http", "rest"), ("cli", "shell")):
        assert L.door_name(old) == now
        monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "101")
        reach.greet("proximo-test", old)                      # a row with the old name of the door
        assert _reach_rows()[-1]["detail"]["door"] == old
        monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "101,105")
        reach.greet("proximo-test", now)
        d = _reach_rows()[-1]["detail"]
        assert (d["door"], d["change"], d["added"]) == (now, "widened", {"shell": ["105"]})
