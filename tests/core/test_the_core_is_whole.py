"""The core hands the vendor's answer whole, by content.

A caller judges on what Proxmox answered, so the core cuts nothing from it. Each test hands the core a
stand-in vendor answer and checks that the core's own answer carries it byte-equal. That holds after the
safety controls that run for every caller (`withhold` and, on a plan, `ledgered`).

The expected values never come from the code under test. They come from one of these:

- the stand-in itself
- `records/vendor.json.gz` (the four API trees as the vendor publishes them)
- a literal written here

Nothing here is a size: a cut under any name fails
because the content differs.
"""
from __future__ import annotations

import gzip
import json
import pathlib

import test_a_plan_reads_the_target_and_names_the_change as tlive
import test_doctor_reports_what_stands as tdoc
import test_undo_writes_back_what_the_receipt_captured as tundo
from proximo.core import diagnose, engine, envelope, governance, ledger_row, planner, task_wait

_REPO = pathlib.Path(__file__).resolve().parent.parent.parent
doctor_proxmox = tdoc.proxmox

#: the vendor's published parameters, by (product, method, path), as `records/vendor.json.gz` holds them
VENDOR = {(r["product"], r["method"], r["path"]): r["params"]
          for r in json.loads(gzip.decompress((_REPO / "records" / "vendor.json.gz").read_bytes()))}


class _Answers:
    """The vendor: each GET answered by path; a mutation answers nothing."""

    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def call(self, method, path, params=None):
        self.calls.append((method, path, dict(params or {})))
        return json.loads(json.dumps(self.answers.get(path, [])))


def _serve(monkeypatch, answers):
    a = _Answers(answers)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: a)
    return a


def _read(product, template, path, **kw):
    return engine.execute(engine.resolve("pve", "GET", template), {}, config=product, path=path, **kw)


#: 40 guests as `GET /cluster/resources` answers them: every key the vendor sends, long values included
RESOURCES = [{"id": f"qemu/{100 + i}", "type": "qemu", "vmid": 100 + i, "node": "pve1", "name": f"guest-{100 + i}",
              "status": "running" if i % 3 else "stopped", "cpu": 0.0123 * i, "maxcpu": 4, "mem": 2147483648 + i,
              "maxmem": 4294967296, "disk": 0, "maxdisk": 34359738368, "uptime": 1234567 + i, "netin": 123456789,
              "netout": 98765432, "diskread": 1234567, "diskwrite": 7654321, "template": 0,
              "tags": "prod;web;" + "t" * i} for i in range(40)]

#: a node's status record of 29 keys, one of them a long text
STATUS = {**{f"key{i:02d}": f"value-{i}-" + "v" * (20 * i) for i in range(28)}, "kversion": "Linux 6.8 " + "k" * 900}


def test_a_list_read_is_the_vendors_rows_whole(armed_remote, monkeypatch):
    """40 rows of every key arrive as the vendor sent them, not lean and not a summary."""
    _serve(monkeypatch, {"/cluster/resources": RESOURCES})
    env = _read(armed_remote, "/cluster/resources", "/cluster/resources")
    assert env["data"] == RESOURCES
    assert env["total"] == 40


def test_a_record_read_is_the_vendors_record_whole(armed_remote, monkeypatch):
    assert len(STATUS) == 29
    _serve(monkeypatch, {"/nodes/pve1/status": STATUS})
    env = _read(armed_remote, "/nodes/{node}/status", "/nodes/pve1/status")
    assert env["data"] == STATUS


def test_a_record_read_withholds_the_named_credential_and_hands_the_rest_whole(armed_remote, monkeypatch):
    """`records/secrets.toml` drops `key` on the subscription read; everything else arrives whole."""
    record = {"key": "pve4c-" + "0123456789", "status": "active", "message": "m" * 3000, "serverid": "S" * 64}
    _serve(monkeypatch, {"/nodes/pve1/subscription": record})
    env = _read(armed_remote, "/nodes/{node}/subscription", "/nodes/pve1/subscription")
    assert env["data"] == {k: v for k, v in record.items() if k != "key"}
    assert env["withheld"] == ["key"]


def test_a_tasks_exit_words_are_the_vendors_whole(armed_remote, monkeypatch):
    upid = "UPID:pve1:000A1B2C:0D3E4F50:68DA0000:qmstart:100:root@pam:"
    words = "command 'qm start 100' failed: " + " ".join(["the vendor's long reason"] * 40)
    status = {"status": "stopped", "exitstatus": words}
    _serve(monkeypatch, {f"/nodes/pve1/tasks/{upid}/status": status})
    monkeypatch.setattr(task_wait, "_SLEEP", lambda s: None)
    env = engine.execute(engine.resolve("pve", "GET", "/nodes/{node}/tasks/{upid}/status"), {},
                         config=armed_remote,
                         path=f"/nodes/pve1/tasks/{upid}/status", wait=1)
    assert env["data"] == status
    assert env["task"]["exitstatus"] == words


# --- a plan carries the vendor's words for every parameter in play ------------------------------------

def test_a_plans_parameters_are_the_vendors_spec_and_words_whole(armed_remote, monkeypatch):
    """A create given five arguments: every parameter in play (given, or required and lacking) carries the
    vendor's whole spec, its sentence and its allowed values; the rest are counted."""
    _serve(monkeypatch, {"/nodes/pve1/qemu": []})
    published = VENDOR[("pve", "POST", "/nodes/{node}/qemu")]
    given = {"vmid": "100", "name": "web", "memory": "4096", "ostype": "l26", "description": "d" * 2000}
    row = tlive._row_of("pve", "POST", "/nodes/{node}/qemu")
    out = planner.plan(row, given, "/nodes/pve1/qemu", config=armed_remote)
    in_play = {n for n, spec in published.items() if n in given or (spec.get("optional") is False and n != "node")}
    assert out["published_parameters"] == {n: published[n] for n in in_play}
    assert out["published"]["says"] == {n: published[n]["description"] for n in in_play
                                        if published[n].get("description")}
    assert out["published"]["allowed"] == {n: published[n]["enum"] for n in in_play
                                           if isinstance(published[n].get("enum"), list)}
    assert out["parameters_more"] == len(published) - len(in_play)
    assert out["arguments"] == given                    # no argument is secret-named: every value as sent


def test_a_plans_current_and_change_are_the_record_whole_ledgered(armed_remote, monkeypatch):
    """A config plan's `current` is the twin's record after `withhold` and `ledgered`, and
    `change` names each argument the record does not already hold."""
    record = {**tundo.QEMU, "description": "notes " * 400, "cipassword": "c" * 14}
    put = "/nodes/{node}/qemu/{vmid}/config"
    row = tundo._row_of("pve", "PUT", put)
    twin = governance.table()[("pve", "GET", row.twin)]
    tundo._wire(monkeypatch, record)
    plan = planner.plan(row, {"memory": "8192"}, config=armed_remote, path=tundo.QEMU_PATH)
    withheld, _ = envelope.withhold(dict(record), twin.secret)
    assert "cipassword" not in withheld                 # records/secrets.toml names it on this twin
    assert plan["current"]["untrusted"] is True          # records/taint.toml: a guest's config is guest-authored
    shown = {k: v for k, v in plan["current"].items() if k not in ("untrusted", "channel")}
    assert shown == ledger_row.ledgered(withheld, None, ledger_row._plan_rule(row))
    assert plan["change"] == {"memory": {"from": "4096", "to": "8192"}}


# --- doctor and a diagnosis ---------------------------------------------------------------------------

def test_doctor_lists_every_permission_path(doctor_proxmox, monkeypatch):
    perms = {"/": {"Sys.Audit": 1}, **{f"/vms/{1000 + i}": {"VM.Audit": 1} for i in range(32)}}
    real = doctor_proxmox.call
    monkeypatch.setattr(doctor_proxmox, "call",
                        lambda m, p, params=None: perms if p == "/access/permissions" else real(m, p, params))
    reach = tdoc._report()["sites"]["lab"]["pve"]["reach"]
    assert reach["permissions"]["paths"] == 33
    assert reach["permissions"]["listed"] == sorted(perms)


def test_a_diagnosis_section_carries_the_vendors_answer_whole(armed_remote, monkeypatch):
    status = {**STATUS, "cpu": 0.01, "memory": {"used": 1, "total": 100}, "rootfs": {"used": 1, "total": 100}}
    tasks = [{"upid": f"UPID:pve1:{i:08X}:0:0:qmstart:{i}:root@pam:", "type": "qmstart",
              "status": "OK" if i % 3 else f"command 'qm start {i}' failed: exit code 1",
              "starttime": 1_700_000_000 + i, "endtime": 1_700_000_001 + i, "node": "pve1",
              "user": "root@pam"} for i in range(50)]
    storage = [{"storage": f"s{i:02d}", "type": "dir", "active": 1, "enabled": 1, "used": 1, "total": 100,
                "used_fraction": 0.01, "content": "images," + "x" * 40} for i in range(30)]
    _serve(monkeypatch, {"/nodes/pve1/status": status, "/nodes/pve1/tasks": tasks, "/nodes/pve1/storage": storage})
    out = diagnose.run("pve", "/nodes/pve1", config=armed_remote)
    sections = {k: v for k, v in out["battery"].items() if isinstance(v, dict) and "data" in v}
    assert [s["data"] for s in sections.values()] == [status, storage, tasks]
    failed = [t["upid"] for t in tasks if t["status"] != "OK"]                       # 17 of the 50
    assert [r["upid"] for r in out["battery"]["tasks"]["failed"]] == failed and len(failed) == 17


def test_doctor_says_a_permission_map_that_was_not_read_whole_was_not_whole_never_that_it_failed(doctor_proxmox,
                                                                                               monkeypatch):
    """The permissions line uses the words of the reach line. A read that comes
    back not whole is said as that; a real failure keeps its own words (the second half)."""
    real = engine.execute

    def execute(row, args=None, **kw):
        env = real(row, args, **kw)
        return {**env, "truncated": True} if row.path == "/access/permissions" else env
    monkeypatch.setattr(engine, "execute", execute)
    flags = tdoc._report()["flags"]
    assert "lab/pve (pve): GET /access/permissions was not read whole; nothing was judged" in flags, flags
    assert not any("/access/permissions failed" in f for f in flags), flags

    def refused(row, args=None, **kw):
        if row.path == "/access/permissions":
            raise engine.ProximoError("refused by the spine")
        return real(row, args, **kw)
    monkeypatch.setattr(engine, "execute", refused)
    flags = tdoc._report()["flags"]
    assert any("GET /access/permissions failed (refused)" in f for f in flags), flags
