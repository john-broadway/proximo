"""A snapshot before a container command, fail-closed, and its rollback by receipt.

UNDO captures a GET twin before a mutation, and `pct exec` has none. So the receipt of a shell call
without the flag says `captured: false`. `snapshot=true` takes the snapshot first as a governed
mutation of its own (the vendor's `POST .../lxc/{vmid}/snapshot`, armed, tiered, receipted,
waited). It records a capture that names the snapshot. The command does not run when the snapshot does not
land. `undo <id>` rolls back through the vendor's own rollback.
"""
from __future__ import annotations

import json
import os
import re

import pytest

from proximo.core import engine, gates, governance, ledger_row, planner, safety_net, task_wait, undo
from proximo.errors import ProximoError
from proximo.vendor import pct

NODE, CT = "pve1", "101"
EXEC = f"/nodes/{NODE}/lxc/{CT}/exec"
EXEC_KEY = ("pve", "POST", "/nodes/{node}/lxc/{vmid}/exec")
UPID = f"UPID:{NODE}:000A1B2C:0D3E4F50:68DA0000:vzsnapshot:{CT}:root@pam!proximo:"


class Api:
    """The vendor's HTTP side: a snapshot POST answers a task id, the task's status answers
    `exitstatus` (OK unless told otherwise), a rollback POST answers a task id too."""

    def __init__(self, exitstatus="OK", fail=None):
        self.exitstatus, self.fail, self.calls, self.snaps = exitstatus, fail, [], []
        self.rollback_exitstatus = None        # when set, the task of the last ROLLBACK ends this way

    def call(self, method, path, params=None):
        self.calls.append((method, path, dict(params or {})))
        if method == "GET" and path.endswith("/snapshot"):       # the rollback's own net checks its target is there
            return [{"name": n} for n in self.snaps]
        if method == "POST" and path.endswith("/snapshot"):
            self.snaps.append((params or {}).get("snapname"))
        if self.fail is not None and method == "POST":
            raise self.fail
        if method == "GET" and path.endswith("/status"):
            posts = [p for m, p, _ in self.calls if m == "POST"]
            ended = self.rollback_exitstatus if self.rollback_exitstatus and posts[-1].endswith("/rollback") \
                else self.exitstatus
            return {"status": "stopped", "exitstatus": ended, "upid": UPID}
        return UPID


class Shell:
    """A host that reaches pct and runs the command (it echoes the per-call ran marker first)."""

    def __init__(self):
        self.calls = []

    def __call__(self, argv, timeout):
        self.calls.append(argv[-1])
        ran = re.search(r"proximo-ran-([0-9a-f]{32})", argv[-1]).group(1)
        return 0, "ok\n", f"proximo-ran-{ran}\n"


def _rows() -> list[dict]:
    log = os.environ["PROXIMO_LEDGER_LOG"]
    if not os.path.exists(log):
        return []
    with open(log, encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


@pytest.fixture
def remote(armed_remote, monkeypatch, estate):
    estate.change("pve", nodes={NODE: "pve"})          # the SSH destination of the node, in the sites file
    monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1")
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", CT)
    monkeypatch.setattr(task_wait, "_SLEEP", lambda s: None)
    return estate.remote("pve")


def _wire(monkeypatch, **kw):
    api, sh = Api(**kw), Shell()
    monkeypatch.setattr(engine, "_client", lambda product, c=None: api)
    monkeypatch.setattr(pct, "_run", sh)
    return api, sh


def _exec(remote, **args):
    return engine.execute(engine.resolve("pve", "POST", EXEC), {"command": ["id"], **args}, config=remote,
                          path=EXEC)


def test_the_flag_is_published_on_both_mutations_and_not_on_the_read():
    t = governance.table()
    for op in ("exec", "psql"):
        assert t[("pve", "POST", f"/nodes/{{node}}/lxc/{{vmid}}/{op}")].params["snapshot"]["type"] == "boolean"
    assert "snapshot" not in t[("pve", "GET", "/nodes/{node}/lxc/{vmid}/logs")].params


def test_without_the_flag_nothing_is_snapshotted_and_the_receipt_says_so(remote, monkeypatch):
    api, sh = _wire(monkeypatch)
    out = _exec(remote)
    assert api.calls == [] and len(sh.calls) == 1
    assert out["undo"]["captured"] is False and "snapshot" in out["undo"]["why"]


def test_the_snapshot_lands_first_then_the_command_runs_and_the_capture_names_it(remote, monkeypatch):
    api, sh = _wire(monkeypatch)
    out = _exec(remote, snapshot=True)
    post = [c for c in api.calls if c[0] == "POST"]
    assert post and post[0][1] == f"/nodes/{NODE}/lxc/{CT}/snapshot"
    name = post[0][2]["snapname"]
    assert re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{2,39}", name)
    assert len(sh.calls) == 1                                          # the command ran, once, after
    u = out["undo"]
    assert u["captured"] is True and u["snapshot"] == name
    assert u["rollback"] == f"POST /nodes/{NODE}/lxc/{CT}/snapshot/{name}/rollback" and len(u["id"]) == 12
    acts = [(r["action"], r["outcome"]) for r in _rows()]
    # the snapshot is its own governed mutation (executing + submitted + task), then the capture,
    # then the command's executing and terminal rows
    assert acts.index(("undo_point", "undo_point")) < acts.index(("execute", "executing"), 3)
    snap = [r for r in _rows() if r["action"] == "undo_point"][-1]
    assert snap["detail"]["snapshot"] == name and snap["detail"]["product"] == "pve"


def test_the_cli_spelling_true_is_the_flag(remote, monkeypatch):
    api, _ = _wire(monkeypatch)
    _exec(remote, snapshot="true")
    assert any(c[0] == "POST" and c[1].endswith("/snapshot") for c in api.calls)


@pytest.mark.parametrize("kw", [{"exitstatus": "snapshot feature is not available"},
                                {"fail": RuntimeError("HTTP 500")}])
def test_a_snapshot_that_does_not_land_refuses_the_command_fail_closed(remote, monkeypatch, kw):
    api, sh = _wire(monkeypatch, **kw)
    with pytest.raises(ProximoError, match="snapshot"):
        _exec(remote, snapshot=True)
    assert sh.calls == []                                              # NOTHING ran in the container
    refuse = [r for r in _rows() if r["action"] == "refuse"]
    assert refuse and refuse[-1]["detail"]["needs"] == "undo"
    assert not any(r["action"] == "execute" and r.get("path", "").endswith("/exec") for r in _rows())


def test_a_snapshot_is_refused_when_the_container_is_not_allowlisted_before_anything(remote, monkeypatch):
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "202")
    api, sh = _wire(monkeypatch)
    with pytest.raises(ProximoError, match="container 101 is not on PROXIMO_CT_ALLOWLIST"):
        _exec(remote, snapshot=True)
    assert api.calls == [] and sh.calls == []


def test_undo_by_receipt_plans_the_rollback_then_runs_it(remote, monkeypatch):
    api, _ = _wire(monkeypatch)
    out = _exec(remote, snapshot=True)
    ref, name = out["undo"]["id"], out["undo"]["snapshot"]
    rollback = f"/nodes/{NODE}/lxc/{CT}/snapshot/{name}/rollback"
    plan = undo.restore(ref, config=remote)
    assert plan["status"] == "plan" and plan["restores"] == ref and plan["path"] == rollback
    assert plan["arguments"] == {"start": True}                      # the plan says it comes back up
    assert not any(c[1] == rollback for c in api.calls)                # a plan writes nothing
    done = undo.restore(ref, config=remote, confirm=True)
    assert ("POST", rollback, {"start": True}) in api.calls and done["restores"] == ref   # back UP
    assert done.get("status") != "failed"


def test_a_rollback_whose_task_fails_says_failed_not_restored(remote, monkeypatch):
    api, _ = _wire(monkeypatch)
    ref = _exec(remote, snapshot=True)["undo"]["id"]
    api.rollback_exitstatus = "rollback failed: snapshot is locked"
    done = undo.restore(ref, config=remote, confirm=True)
    assert done["status"] == "failed"


# ---- refusals before the snapshot, and captures that roll nothing back ----

@pytest.mark.parametrize("flag", [1, {"x": 1}, "maybe"])
def test_a_snapshot_flag_that_is_not_a_boolean_refuses_before_anything(remote, monkeypatch, flag):
    api, sh = _wire(monkeypatch)                    # a JSON 1 must not skip the snapshot and RUN
    with pytest.raises(ProximoError, match="boolean"):
        _exec(remote, snapshot=flag)
    assert api.calls == [] and sh.calls == []
    assert _rows()[-1]["action"] == "refuse" and _rows()[-1]["detail"]["needs"] == "arguments"


def test_a_remote_without_a_node_route_is_refused_before_snapshot_or_shell(remote, monkeypatch):
    import dataclasses
    api, sh = _wire(monkeypatch)
    with pytest.raises(ProximoError, match="has no SSH destination for node 'pve1'"):
        _exec(dataclasses.replace(remote, nodes=()), snapshot=True)
    assert api.calls == [] and sh.calls == []


def test_a_snapshot_task_not_seen_to_finish_refuses_the_command(remote, monkeypatch):
    api, sh = _wire(monkeypatch)                    # submitted only: may land, is not a net yet
    monkeypatch.setattr(safety_net, "SNAPSHOT_WAIT", 0)
    with pytest.raises(ProximoError, match="snapshot"):
        _exec(remote, snapshot=True)
    assert sh.calls == [] and any(c[1].endswith("/snapshot") for c in api.calls)


def _forged(detail: dict, called: str = EXEC) -> str:
    """A capture written through the ledger's own function (so its chain VERIFIES) whose detail
    is not what this door would write: the checks after PROVE must refuse it on their own."""
    row = engine.resolve("pve", "POST", called)
    point = ledger_row.write(None, "undo_point", row, outcome="undo_point",
                           detail={"product": "pve", **detail}, called=called, required=True,
                           ran_on=("lab", "pve"))             # the site and the remote, as the door writes them
    return point["entry_hash"][:12]


@pytest.mark.parametrize("detail,called", [
    ({"snapshot": "proximo_a", "rollback": f"POST /nodes/{NODE}/lxc/999/snapshot/proximo_a/rollback"}, EXEC),
    ({"snapshot": "../../x", "rollback": f"POST /nodes/{NODE}/lxc/{CT}/snapshot/../../x/rollback"}, EXEC),
    ({"snapshot": "p" * 41, "rollback": f"POST /nodes/{NODE}/lxc/{CT}/snapshot/{'p' * 41}/rollback"}, EXEC),
    ({"snapshot": "9proximo", "rollback": f"POST /nodes/{NODE}/lxc/{CT}/snapshot/9proximo/rollback"}, EXEC),
    ({"snapshot": "proximo_a", "rollback": f"POST /nodes/{NODE}/lxc/{CT}/snapshot/proximo_a/rollback"},
     f"/nodes/{NODE}/lxc/{CT}/status/start"),
])
def test_a_capture_this_door_would_not_write_rolls_nothing_back(remote, monkeypatch, detail, called):
    api, _ = _wire(monkeypatch)
    ref = _forged(detail, called)
    with pytest.raises(ProximoError, match="roll back|refused"):
        undo.restore(ref, config=remote, confirm=True)
    assert not any("rollback" in c[1] for c in api.calls)


@pytest.mark.parametrize("called", [
    f"/nodes/{NODE}/lxc/abc/exec",            # the vendor's vmid is an integer, and this is a word
    f"/nodes/{NODE}/lxc/{CT}/exec/",          # not the row's own spelling (a trailing slash)
    f"/nodes/pv%65%31/lxc/{CT}/exec",         # not the row's own spelling (an encoded node)
    f"/nodes/{NODE}/lxc/0101/exec",           # int() takes it; the row's own spelling is 101
    f"/nodes/{NODE}/lxc/+101/exec",
    f"/nodes/{NODE}/lxc/1e2/exec",
])
def test_a_capture_whose_path_is_not_a_container_commands_own_spelling_rolls_nothing_back(
        remote, monkeypatch, called):
    """The path of the capture must be the row's template filled with its own bound values, the vmid
    the vendor's integer. If a template match is enough, a forged capture that verifies on the ledger
    at `/lxc/abc/exec` sends `POST .../lxc/abc/snapshot/p_a/rollback`.
    A real capture typed with an encoded node is refused too, by design."""
    api, _ = _wire(monkeypatch)
    vm = called.split("/")[4]
    ref = _forged({"snapshot": "p_a", "rollback": f"POST /nodes/{NODE}/lxc/{vm}/snapshot/p_a/rollback"}, called)
    with pytest.raises(ProximoError, match="roll back|refused"):
        undo.restore(ref, config=remote, confirm=True)
    assert not any("rollback" in c[1] for c in api.calls)


def test_a_rollback_on_a_ledger_that_does_not_verify_is_refused(remote, monkeypatch):
    api, _ = _wire(monkeypatch)
    ref = _exec(remote, snapshot=True)["undo"]["id"]
    log = os.environ["PROXIMO_LEDGER_LOG"]
    with open(log, encoding="utf-8") as f:
        lines = f.readlines()
    first = json.loads(lines[0])
    first["ts"] = "2000-01-01T00:00:00+00:00"       # one earlier row edited: the chain breaks
    lines[0] = json.dumps(first) + "\n"
    with open(log, "w", encoding="utf-8") as f:
        f.writelines(lines)
    with pytest.raises(ProximoError, match="the ledger's chain is broken"):
        undo.restore(ref, config=remote, confirm=True)
    assert not any("rollback" in c[1] for c in api.calls)


def test_a_gated_rollback_row_rolls_nothing_back(remote, monkeypatch):
    import dataclasses
    api, _ = _wire(monkeypatch)
    ref = _exec(remote, snapshot=True)["undo"]["id"]
    key = ("pve", "POST", "/nodes/{node}/lxc/{vmid}/snapshot/{snapname}/rollback")
    t = dict(governance.table())
    t[key] = dataclasses.replace(t[key], gate="held for the test")
    monkeypatch.setattr(governance, "table", lambda: t)
    with pytest.raises(ProximoError, match="not served"):
        undo.restore(ref, config=remote, confirm=True)
    assert not any("rollback" in c[1] for c in api.calls)


# ---- the snapshot rides the command's consent; undo brings the container back up ----

def _grants(monkeypatch, tmp_path):
    g = tmp_path / "grants"
    g.mkdir()
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(g))
    return g


def _grant_the_command(remote, g, **args):
    row = engine.resolve("pve", "POST", EXEC)
    cid = planner.plan(row, {"command": ["id"], **args}, EXEC, config=remote)["consent_id"]
    (g / os.path.basename(gates.grant_path(cid))).touch()
    return cid


def test_under_enforced_consent_one_grant_for_the_command_covers_its_snapshot(remote, monkeypatch, tmp_path):
    g = _grants(monkeypatch, tmp_path)
    api, sh = _wire(monkeypatch)
    cid = _grant_the_command(remote, g, snapshot=True)
    out = _exec(remote, snapshot=True)
    assert out["undo"]["captured"] is True and len(sh.calls) == 1
    assert list(g.iterdir()) == []                                     # the ONE grant, spent once
    snap_exec = [r for r in _rows() if r["outcome"] == "executing" and r.get("path", "").endswith("/snapshot")]
    assert snap_exec and snap_exec[0]["detail"]["consent_of"] == {"command": EXEC, "consent_id": cid}
    assert snap_exec[0]["detail"]["consent_id"] != cid                 # its own id was never granted


def test_under_enforced_consent_no_grant_for_the_command_snapshots_nothing(remote, monkeypatch, tmp_path):
    _grants(monkeypatch, tmp_path)
    api, sh = _wire(monkeypatch)
    with pytest.raises(ProximoError, match="consent"):
        _exec(remote, snapshot=True)
    assert api.calls == [] and sh.calls == []


@pytest.mark.parametrize("row_key,path", [
    (("pve", "POST", "/nodes/{node}/lxc/{vmid}/snapshot"), f"/nodes/{NODE}/lxc/202/snapshot"),       # another CT
    (("pve", "POST", "/nodes/{node}/lxc/{vmid}/snapshot"), f"/nodes/pve9/lxc/{CT}/snapshot"),        # another node
    (("pve", "POST", "/nodes/{node}/lxc/{vmid}/status/stop"), f"/nodes/{NODE}/lxc/{CT}/status/stop"),  # not a snapshot
    (("pve", "POST", "/nodes/{node}/qemu/{vmid}/snapshot"), f"/nodes/{NODE}/qemu/{CT}/snapshot"),    # a VM's
    (("pve", "POST", "/nodes/{node}/lxc/{vmid}/status/stop"), f"/nodes/{NODE}/lxc/{CT}/snapshot"),    # wrong row
    # the snapshot row dialled at another path of the same shape on the same container
    (("pve", "POST", "/nodes/{node}/lxc/{vmid}/snapshot"), f"/nodes/{NODE}/lxc/{CT}/config"),
])
def test_the_consent_exemption_covers_no_other_shape(remote, monkeypatch, tmp_path, row_key, path):
    _grants(monkeypatch, tmp_path)
    api, _ = _wire(monkeypatch)
    with pytest.raises(ProximoError, match="consent exemption"):
        engine.execute(governance.table()[row_key], {"snapname": "proximo_x"}, config=remote, path=path,
                       net_of=(governance.table()[EXEC_KEY], EXEC, None))
    assert api.calls == []


def test_a_net_of_that_is_not_a_container_command_covers_nothing(remote, monkeypatch, tmp_path):
    _grants(monkeypatch, tmp_path)
    api, _ = _wire(monkeypatch)
    row = governance.table()[("pve", "POST", "/nodes/{node}/lxc/{vmid}/snapshot")]
    with pytest.raises(ProximoError, match="consent exemption"):
        engine.execute(row, {"snapname": "proximo_x"}, config=remote, path=f"/nodes/{NODE}/lxc/{CT}/snapshot",
                       net_of=(governance.table()[("pve", "POST", "/nodes/{node}/lxc/{vmid}/status/stop")],
                               f"/nodes/{NODE}/lxc/{CT}/status/stop", None))
    assert api.calls == []


@pytest.mark.parametrize("flag,announced", [(True, True), ("true", True), (False, False), (None, False), (1, False)])
def test_the_plan_names_the_snapshot_its_one_grant_also_authorises(remote, monkeypatch, flag, announced):
    _wire(monkeypatch)
    args = {"command": ["id"], **({} if flag is None else {"snapshot": flag})}
    plan = planner.plan(engine.resolve("pve", "POST", EXEC), args, EXEC, config=remote)
    assert ("also" in plan) is announced
    if announced:
        assert (plan["also"]["method"], plan["also"]["published_path"]) == ("POST", "/nodes/{node}/lxc/{vmid}/snapshot")
        assert "covered" in plan["also"]["consent"]
