"""One answer, every door.

No door sets a limit on what the vendor answers. The tests drive each door through its real entry. The drivers are
those of `test_safety_holds_at_every_door.py`, read from there, never copied. What a door hands back, parsed, is the
core function's dict, compared as `json.dumps(sort_keys=True)` compares it.

A door adds one thing: `next`, its own spelling of how to ask for the rest of a plan's parameters. The door writes
`next` only where the core counts `parameters_more`. The tool doors spell it `fields=`, the shell `--fields`.
"""
from __future__ import annotations

import contextlib
import gzip
import io
import json
import pathlib
from typing import Any

import pytest

import test_safety_holds_at_every_door as s5
from proximo.core import diagnose, engine, planner, search, task_wait, undo
from proximo.core import tools as door
from proximo.core.ledger import LedgerConfig
from proximo.core.row import Row
from proximo.doors import shell as shell
from proximo.estate import memory
from proximo.operator import sites
from proximo.vendor import arm

DOORS, TOOL_DOORS = s5.DOORS, s5.TOOL_DOORS
env = s5.env          # the fixture of `test_safety_holds_at_every_door.py`, under its own name

#: what the stand-in vendor answers, by called path
GUESTS = [{"vmid": 100 + i, "name": f"guest-{100 + i}", "status": "running", "cpu": 0.0123 * i, "cpus": 4,
           "mem": 2147483648, "maxmem": 4294967296, "uptime": 1234567 + i, "tags": "prod;web"} for i in range(40)]
RESOURCES = [{"id": f"qemu/{g['vmid']}", "type": "qemu", "node": "pve1", **g} for g in GUESTS]
STATUS = {**{f"key{i:02d}": f"value-{i}-" + "v" * (20 * i) for i in range(28)}, "kversion": "Linux 6.8"}
CONFIG = {"memory": "4096", "cores": 2, "digest": "fedcba9876543210fedcba9876543210fedcba98",
          "description": "notes " * 300, "net0": "virtio=BC:24:11:00:00:03,bridge=vmbr1", "ostype": "l26",
          "scsi0": "local-lvm:vm-101-disk-0,size=32G", "boot": "order=scsi0", "onboot": 1}
TASKS = [{"upid": f"UPID:pve1:{i:08X}:0:0:qmstart:{i}:root@pam:", "type": "qmstart",
          "status": "OK" if i % 2 else f"command 'qm start {i}' failed: exit code 1",
          "starttime": 1_700_000_000 + i, "endtime": 1_700_000_005 + i, "node": "pve1", "user": "root@pam"}
         for i in range(50)]
UPID = "UPID:pve1:000A1B2C:0D3E4F50:68DA0000:qmstart:100:root@pam:"
EXIT_WORDS = "command 'qm start 100' failed: " + " ".join(["the vendor's own long reason"] * 30)
#: the vendor's published parameters of a qemu create, as `records/vendor.json.gz` holds them
VENDOR_CREATE = next(r["params"] for r in json.loads(gzip.decompress(
    (pathlib.Path(__file__).resolve().parent.parent.parent / "records" / "vendor.json.gz").read_bytes()))
    if (r["product"], r["method"], r["path"]) == ("pve", "POST", "/nodes/{node}/qemu"))
ANSWERS: dict[str, Any] = {
    "/cluster/resources": RESOURCES, "/nodes/pve1/qemu": GUESTS, "/nodes/pve1/status": STATUS,
    "/nodes/pve1/qemu/101/config": CONFIG, "/nodes/pve1/tasks": TASKS, "/nodes/pve1/storage": [],
    f"/nodes/pve1/tasks/{UPID}/status": {"status": "stopped", "exitstatus": EXIT_WORDS},
}


class _Estate:
    def call(self, method, path, params=None):
        return json.loads(json.dumps(ANSWERS.get(path, [])))


@pytest.fixture
def armed_estate(env, monkeypatch):
    monkeypatch.setattr(engine, "_client", lambda product, c: _Estate())
    monkeypatch.setattr(arm, "arm_state", lambda config: arm.ArmGateState(True, True, "armed"))
    monkeypatch.setattr(memory.time, "time", lambda: 1_800_000_000.0)
    monkeypatch.setattr(task_wait, "_SLEEP", lambda s: None)
    return env


def _same(got: dict[str, Any] | None, core: dict[str, Any], which: str) -> None:
    want = json.loads(json.dumps(core, default=str))
    if "parameters_more" in want:
        n = want["parameters_more"]
        want["next"] = f"{n} more: --fields a,b or --fields all" if which == "shell" else \
            f"{n} more: fields='a,b' or 'all'"
    assert got is not None
    if which == "a2a":            # an A2A data part is a protobuf Struct: every number in it is a float
        assert got == want
    else:
        assert json.dumps(got, sort_keys=True, default=str) == json.dumps(want, sort_keys=True), which


PLAN_ARGS = {"vmid": "100", "name": "web", "memory": "4096", "description": "a long note " * 200}


def _pve():
    """The remote that each door's `remote="pve"` names: `lab/pve` of the sites file."""
    return sites.remote("lab", "pve")


def _plan_core() -> dict[str, Any]:
    return planner.plan(engine.resolve("pve", "POST", "/nodes/{node}/qemu"), dict(PLAN_ARGS), "/nodes/pve1/qemu",
                       config=_pve())


def _read_core(path: str, **kw: Any) -> dict[str, Any]:
    return engine.execute(engine.resolve("pve", "GET", path), {}, path=path, config=_pve(), **kw)


def _says_whole(got: dict[str, Any]) -> None:
    assert all(got["published"]["says"][n] == VENDOR_CREATE[n]["description"] for n in PLAN_ARGS)


def _record_whole(got: dict[str, Any]) -> None:
    assert {k: v for k, v in got["current"].items() if k not in ("untrusted", "channel")} == CONFIG


def _exit_whole(got: dict[str, Any]) -> None:
    assert got["task"]["exitstatus"] == EXIT_WORDS and got["data"] == {"status": "stopped", "exitstatus": EXIT_WORDS}


def _battery_whole(got: dict[str, Any]) -> None:
    b = got["battery"]
    assert b["status"]["data"] == STATUS and b["tasks"]["data"] == TASKS and b["storage"]["data"] == []
    assert [r["upid"] for r in b["tasks"]["failed"]] == [t["upid"] for t in TASKS if t["status"] != "OK"]


#: (case, tool, its arguments, the core's dict, a check of the answer against the vendor stand-in's own
#: bytes, or None). The check sees a core trim, which moves the core's dict and every door's alike.
#: The shell is driven with the same call.
CASES = [
    ("a plan with long arguments", "proximo_plan",
     {"remote": "pve", "method": "POST", "path": "/nodes/pve1/qemu", "args": PLAN_ARGS}, _plan_core, _says_whole),
    ("a config plan", "proximo_plan",
     {"remote": "pve", "method": "PUT", "path": "/nodes/pve1/qemu/101/config", "args": {"memory": "8192"}},
     lambda: planner.plan(engine.resolve("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config"), {"memory": "8192"},
                         "/nodes/pve1/qemu/101/config", config=_pve()), _record_whole),
    ("a 40-row list", "proximo_read", {"remote": "pve", "path": "/cluster/resources"},
     lambda: _read_core("/cluster/resources"), lambda got: _equal(got["data"], RESOURCES)),
    ("a 29-key record", "proximo_read", {"remote": "pve", "path": "/nodes/pve1/status"},
     lambda: _read_core("/nodes/pve1/status"), lambda got: _equal(got["data"], STATUS)),
    ("a task wait", "proximo_read", {"remote": "pve", "path": f"/nodes/pve1/tasks/{UPID}/status", "wait": 1},
     lambda: _read_core(f"/nodes/pve1/tasks/{UPID}/status", wait=1), _exit_whole),
    ("a fenced read", "proximo_read", {"remote": "pve", "path": "/nodes/pve1/qemu"},
     lambda: _read_core("/nodes/pve1/qemu"), None),
    ("a diagnosis", "proximo_read", {"remote": "pve", "path": "/nodes/pve1", "diagnose": True},
     lambda: diagnose.run("pve", "/nodes/pve1", config=_pve()), _battery_whole),
    ("audit entries", "proximo_ledger_entries", {"limit": 4}, lambda: door.ledger_entries(limit=4), None),
]


def _equal(got: Any, want: Any) -> None:
    assert got == want


def _argv(tool: str, args: dict[str, Any]) -> list[str]:
    which = ["--remote", args["remote"]] if "remote" in args else []
    if tool == "proximo_read" and args.get("diagnose"):
        return ["GET", args["path"], "--diagnose", *which]
    if tool == "proximo_read" and "since" in args:
        return ["GET", args["path"], "--since", args["since"], *which]
    if tool == "proximo_read" and "wait" in args:
        return ["GET", args["path"], "--wait", str(args["wait"]), *which]
    return s5._shell_argv(tool, args)


def _drive(which: str, tool: str, args: dict[str, Any]) -> dict[str, Any] | None:
    if which == "shell":
        return _shell_line(_argv(tool, args))
    return s5.drive(which, tool, args).answer


def _shell_line(argv: list[str]) -> dict[str, Any] | None:
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        shell.main(argv)
    return s5._parsed(out.getvalue())


_answer = _drive


@pytest.mark.parametrize("which", DOORS)
@pytest.mark.parametrize("case, tool, args, core, check", CASES, ids=[c[0] for c in CASES])
def test_every_door_hands_the_cores_answer(armed_estate, monkeypatch, which, case, tool, args, core, check):
    if case != "a fenced read":
        monkeypatch.delenv("PROXIMO_TAINT_FENCE")
    if tool == "proximo_ledger_entries":
        s5._a_ledger_exists()
    got = _answer(which, tool, args)
    _same(got, core(), which)
    if check is not None:
        assert got is not None
        check(got)                                   # and the core's dict carries the vendor's answer whole


def test_a_recall_is_the_cores_at_every_door(armed_estate, monkeypatch):
    monkeypatch.delenv("PROXIMO_TAINT_FENCE")
    monkeypatch.setenv("PROXIMO_STORE", "on")
    _read_core("/cluster/resources")                         # the snapshot a recall reads
    ANSWERS["/cluster/resources"] = RESOURCES[:30]
    try:
        _read_core("/cluster/resources")
        args = {"remote": "pve", "path": "/cluster/resources", "since": "1h"}
        for which in DOORS:
            _same(_answer(which, "proximo_read", args), _read_core("/cluster/resources", since="1h"), which)
    finally:
        ANSWERS["/cluster/resources"] = RESOURCES


@pytest.mark.parametrize("which", TOOL_DOORS)
def test_a_find_is_the_cores_at_every_tool_door(armed_estate, which):
    """The four tool doors hand `search.find`'s dict. Every match it returns is a path the door serves, so the
    door's capability filter leaves the dict as it is."""
    found = search.find("firewall rules", limit=30)
    assert len(found["matches"]) == 30 and all(engine.may_suggest(m["product"], m["method"], m["published_path"])
                                               for m in found["matches"])
    _same(_answer(which, "proximo_find", {"query": "firewall rules", "limit": 30}), found, which)


@pytest.mark.parametrize("which", DOORS)
def test_an_undo_plan_is_the_cores_at_every_door(armed_estate, monkeypatch, which):
    monkeypatch.delenv("PROXIMO_TAINT_FENCE")
    path = "/nodes/pve1/qemu/101/config"
    row = Row(**{**engine.resolve("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config").__dict__})
    monkeypatch.setattr(engine, "resolve", lambda *a, real=engine.resolve, **k: row if a[1] == "PUT" else real(*a, **k))
    captured = {**CONFIG, **{f"net{i}": f"virtio=BC:24:11:00:00:{i:02X},bridge=vmbr{i}" + ",tag=1" * 20
                             for i in range(1, 9)}}
    monkeypatch.setitem(ANSWERS, path, captured)
    done = engine.execute(row, {"memory": "8192"}, path=path, config=_pve())
    cid = done["undo"]["id"]
    monkeypatch.setitem(ANSWERS, path, {**captured, "memory": "8192", **{f"net{i}": "virtio=AA" for i in range(1, 9)}})
    got = _shell_line(["undo", cid, "--remote", "pve"]) if which == "shell" else \
        _answer(which, "proximo_call", {"remote": "pve", "method": "undo", "path": cid})
    _same(got, undo.restore(cid, config=_pve()), which)


def test_a_memory_verb_on_the_shell_is_the_cores(armed_estate, monkeypatch):
    monkeypatch.delenv("PROXIMO_TAINT_FENCE")
    monkeypatch.setenv("PROXIMO_MEMORY", "on")
    monkeypatch.setitem(ANSWERS, "/cluster/resources", [{**r, "name": "web"} for r in RESOURCES[:8]])
    _read_core("/cluster/resources")
    ledger = LedgerConfig.from_environment().ledger_log_path
    core = memory.where(ledger, "pve", "https://pve.invalid:8006/api2/json", "web")
    assert len(core["matches"]) == 8                       # eight guests named web: every one
    named = {"site": "lab", "remote": "pve", "product": "pve"}   # the shell names the remote it answers for
    _same(_shell_line(["where", "web", "--remote", "pve"]), {**core, **named}, "shell")


# --- shown whole, through the shell and through MCP's `call_tool` --------------------------------------

APLINFO = [{"template": f"debian-{i}-standard_{i}.0-1_amd64.tar.zst", "package": f"debian-{i}-standard",
            "os": "debian-12", "section": "system", "type": "lxc", "version": f"{i}.0-1", "sha512sum": "f" * 128,
            "headline": f"Debian {i} (standard)", "description": "A small Debian system " * 4,
            "infopage": "https://www.debian.org/", "location": f"http://download.proxmox.com/images/system/{i}",
            "source": "http://download.proxmox.com/images/", "architecture": "amd64"} for i in range(137)]
CONTENT = [{"volid": f"nas:backup/vzdump-qemu-{100 + i}-2026_11_01-00_00_00.vma.zst", "content": "backup",
            "format": "vma.zst", "size": 1234567890 + i, "ctime": 1_760_000_000 + i, "vmid": 100 + i,
            "notes": "nightly", "verification": {"state": "ok", "upid": "UPID:pve1:0:0:0:verify::root@pam:"}}
           for i in range(24)]
CONFIG29 = {**{f"opt{i:02d}": f"value {i} " * 10 for i in range(28)}, "digest": "d" * 40}
SEQ = "".join(f"{i}\n" for i in range(1, 601))
EXEC = "/nodes/pve1/qemu/101/agent/exec"


class _Agent(_Estate):
    def call(self, method, path, params=None):
        if path == EXEC:
            return {"pid": 7}
        if path == EXEC + "-status":
            return {"exited": 1, "exitcode": 0, "out-data": SEQ}
        return super().call(method, path, params)


def _mcp(tool: str, args: dict[str, Any]) -> dict[str, Any] | None:
    return s5.drive("mcp-stdio", tool, args).answer


@pytest.fixture
def shown(armed_estate, monkeypatch):
    monkeypatch.delenv("PROXIMO_TAINT_FENCE")
    monkeypatch.setitem(ANSWERS, "/nodes/pve1/aplinfo", APLINFO)
    monkeypatch.setitem(ANSWERS, "/nodes/pve1/storage/nas/content", CONTENT)
    monkeypatch.setitem(ANSWERS, "/nodes/pve1/qemu/102/config", CONFIG29)
    return armed_estate


@pytest.mark.parametrize("how", ["shell", "mcp"])
def test_shown_an_aplinfo_of_137_rows_returns_137(shown, how):
    args = {"remote": "pve", "path": "/nodes/pve1/aplinfo"}
    out = _shell_line(["GET", args["path"], "--remote", "pve"]) if how == "shell" else _mcp("proximo_read", args)
    assert out is not None and out["data"] == APLINFO and len(out["data"]) == 137


@pytest.mark.parametrize("how", ["shell", "mcp"])
def test_shown_a_24_row_storage_list_with_fields_volid_returns_24(shown, how):
    path = "/nodes/pve1/storage/nas/content"
    out = _shell_line(["GET", path, "--fields", "volid", "--remote", "pve"]) if how == "shell" else \
        _mcp("proximo_read", {"remote": "pve", "path": path, "fields": "volid"})
    assert out is not None and out["data"] == [{"volid": r["volid"]} for r in CONTENT]


@pytest.mark.parametrize("how", ["shell", "mcp"])
def test_shown_a_29_key_config_returns_29_keys(shown, how):
    path = "/nodes/pve1/qemu/102/config"
    out = _shell_line(["GET", path, "--remote", "pve"]) if how == "shell" else \
        _mcp("proximo_read", {"remote": "pve", "path": path})
    assert out is not None and out["data"] == CONFIG29 and len(out["data"]) == 29


@pytest.mark.parametrize("how", ["shell", "mcp"])
def test_shown_an_agent_exec_of_seq_600_returns_its_whole_out_data(shown, monkeypatch, how):
    assert len(SEQ) == 2292
    monkeypatch.setenv("PROXIMO_ENABLE_AGENT", "1")
    monkeypatch.setenv("PROXIMO_AGENT_ALLOWLIST", "101")
    monkeypatch.setattr(engine, "_client", lambda product, c: _Agent())
    argv = ["POST", EXEC, "command=seq", "--confirm", "--wait", "5", "--remote", "pve"]
    out = _shell_line(argv) if how == "shell" else \
        _mcp("proximo_call", {"remote": "pve", "method": "POST", "path": EXEC,
                              "args": {"command": ["seq", "600"]}, "confirm": True, "wait": 5})
    assert out is not None and out["exec"]["output"]["data"]["out-data"] == SEQ


@pytest.mark.parametrize("how", ["shell", "mcp"])
def test_shown_ledger_entries_with_limit_4_returns_4_rows_and_no_path_or_source(shown, how):
    for _ in range(6):
        s5._a_ledger_exists()
    out = _shell_line(["ledger", "entries", "--limit",
                       "4"]) if how == "shell" else _mcp("proximo_ledger_entries", {"limit": 4})
    assert out is not None and len(out["entries"]) == 4
    assert "path" not in out and "source" not in out
