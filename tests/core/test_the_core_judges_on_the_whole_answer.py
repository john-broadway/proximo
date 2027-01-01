"""The core judges on the vendor's whole answer.

The core makes reads for its own judgement, and it hands each one to the judge whole:

- a plan's look at the record
- the rollback's safety net
- doctor
- the estate memory's learn

A judge that reads a part of an answer can miss the guest, the snapshot or the grant that decides.
Each of the first cases below is a large vendor answer (past 6 KiB, or past 1,152 B for learn). It is
judged as a small one is judged. Other tests hold the envelope of a judge's read, key for key.
"""
from __future__ import annotations

import dataclasses
import json
import sqlite3

import pytest

import estate_memory_remote as tmem
import test_a_plan_reads_the_target_and_names_the_change as tlive
import test_a_rollback_takes_a_safety_snapshot_first as tnet
import test_diagnose_reads_health_with_advisory_flags as tdiag
import test_doctor_reports_what_stands as tdoc
import test_reach_grant as treach
import test_undo_writes_back_what_the_receipt_captured as tundo
from proximo.core import diagnose, engine, gates, planner, safety_net, target_state, task_wait, undo
from proximo.doctor import doctor
from proximo.errors import ProximoError
from proximo.operator import settings

#: The fixtures the cases borrow from the modules that own them, under names of their own.
diagnose_remote = tdiag.remote
doctor_proxmox = tdoc.proxmox
reach_proxmox = treach.proxmox
lane = treach.lane
net_remote = tnet.remote_of


@pytest.fixture
def memory_config(tmp_path):
    return tmem._Config("pve", tmem.URL, "/dev/null", ledger_log_path=str(tmp_path / "audit.log"))


@pytest.fixture
def memory_vendor(monkeypatch):
    w = tmem._Wire(tmem.LISTS)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    return w


#: The sizes that the cases go past: 6 KiB for an `evaluating` read, and 1,152 B for a read of learn.
#: The core cuts at neither.
SMALL_JUDGE_BYTES = 6 * 1024
SMALL_ANSWER_BYTES = 1152


def _compact(value):
    return len(json.dumps(value, separators=(",", ":")))


@pytest.fixture(autouse=True)
def _no_cap(monkeypatch):
    monkeypatch.delenv("PROXIMO_RAW_MAX_BYTES", raising=False)
    monkeypatch.delenv("PROXIMO_RAW_MAX_TOKENS", raising=False)


# --- a create's plan ------------------------------------------------------------------------------

def test_a_create_plan_over_a_list_past_6_kib_finds_the_guest_at_every_position_on_one_read(armed_remote,
                                                                                             monkeypatch):
    """A restore planned over a guest that is there overwrites it, so the plan must say so. The guest list
    is read once, whole, and the guest is found wherever the vendor's row order puts it."""
    rows = tlive._guest_rows(40)
    assert _compact(rows) > SMALL_JUDGE_BYTES
    row = tlive._row_of("pve", "POST", "/nodes/{node}/qemu")
    said, reads = [], []
    for at in range(len(rows)):
        w = tlive.Twin(rows[at:] + rows[:at])
        monkeypatch.setattr(engine, "_client", lambda product, c=None, w=w: w)
        out = planner.plan(row, {"vmid": "100", "archive": "bs:backup/any.vma.zst", "force": 1},
                          "/nodes/pve1/qemu", config=armed_remote)
        said.append(out["current"].get("exists"))
        reads.append(len(w.calls))
    assert said == [True] * 40
    assert reads == [1] * 40


# --- doctor ---------------------------------------------------------------------------------------

#: The privileges a PVE 9 map names on a guest path a token administers (the vendor's
#: privilege names, `pveum role list`).
GUEST_PRIVS = ("VM.Audit", "VM.Backup", "VM.Clone", "VM.Config.CDROM", "VM.Config.CPU", "VM.Config.Cloudinit",
               "VM.Config.Disk", "VM.Config.HWType", "VM.Config.Memory", "VM.Config.Network",
               "VM.Config.Options", "VM.Console", "VM.Migrate", "VM.PowerMgmt", "VM.Snapshot",
               "VM.Snapshot.Rollback")


def test_doctor_with_a_33_path_permission_map_past_8_kib_is_complete(doctor_proxmox, monkeypatch):
    """A token with many ACL paths has a large permission map. Doctor reads it whole and says what the
    token holds. The map here is 33 paths, 9,909 B of compact JSON."""
    perms = {"/": {"Sys.Audit": 1}, **{f"/vms/{1000 + i}": dict.fromkeys(GUEST_PRIVS, 1) for i in range(32)}}
    assert len(perms) == 33 and _compact(perms) == 9909 and _compact(perms) >= 8510
    real = doctor_proxmox.call
    monkeypatch.setattr(doctor_proxmox, "call",
                        lambda m, p, params=None: perms if p == "/access/permissions" else real(m, p, params))
    r = tdoc._report()
    reach = r["sites"]["lab"]["pve"]["reach"]
    assert reach["version"] == "9.2.2"
    assert reach["permissions"]["paths"] == 33
    assert reach["permissions"]["listed"] == ["/", *(f"/vms/{1000 + i}" for i in range(32))]    # every path, whole
    assert not any("/access/permissions" in f for f in r["flags"]), r["flags"]
    assert r["complete"] is True, r["flags"]


# --- the rollback's safety net --------------------------------------------------------------------

def test_a_rollback_whose_snapshot_list_is_past_6_kib_finds_its_snapshot_and_runs(net_remote, monkeypatch):
    """The snapshot to roll back to is the last of 201 rows: read whole, it is there, the net is taken and the
    rollback runs behind it (two POSTs: the safety snapshot, then the rollback)."""
    names = tuple(f"autosnap-{i:04d}-{'d' * 40}" for i in range(200)) + ("before",)
    assert _compact([{"name": n} for n in names]) > SMALL_JUDGE_BYTES
    api = tnet._wire(monkeypatch, snaps=names)
    planned = tnet._plan(net_remote, "pve", "qemu", "/nodes/pve1/qemu/100")
    assert planned["safety_net"] == {"taken": True, "snapshot_exists": True}, planned["safety_net"]
    tnet._rollback(net_remote, "pve", "qemu", "/nodes/pve1/qemu/100")
    posts = tnet._posts(api)
    assert len(posts) == 2 and posts[0].endswith("/snapshot") and posts[1].endswith("/rollback"), posts


# --- the vendor's lock ----------------------------------------------------------------------------

def test_a_10_kib_twin_record_lends_its_digest_and_the_consent_id_is_the_locked_one(armed_remote, monkeypatch):
    """A config record of about 10 KiB (PVE allows 8 KiB of notes, and a guest's config carries more
    beside them): the plan reads it whole, carries its digest as an argument, and the consent id binds
    the approval to that version of the record."""
    record = {**tundo.QEMU, "description": "n" * 10_000}
    assert SMALL_JUDGE_BYTES < _compact(record) < gates.UNDO_MAX_BYTES
    tundo._wire(monkeypatch, record)
    put = "/nodes/{node}/qemu/{vmid}/config"
    plan = planner.plan(tundo._row_of("pve", "PUT", put), {"memory": "8192"}, config=armed_remote,
                        path=tundo.QEMU_PATH)
    assert plan["current"]["digest"] == tundo.QEMU["digest"]
    assert plan["arguments"] == {"memory": "8192", "digest": tundo.QEMU["digest"]}
    locked = gates.consent_id("pve", "PUT", put, tundo.QEMU_PATH, {"memory": "8192", "digest": tundo.QEMU["digest"]},
                              url=armed_remote.base_url)
    assert plan["consent_id"] == locked
    assert locked != gates.consent_id("pve", "PUT", put, tundo.QEMU_PATH, {"memory": "8192"},
                                      url=armed_remote.base_url)
    assert plan["change"] == {"memory": {"from": "4096", "to": "8192"}} and plan["noop"] is False


# --- the estate memory's learn --------------------------------------------------------------------

def _learn_sight(config):
    with sqlite3.connect(settings.memory_path(config.ledger_log_path)) as db:
        return db.execute("SELECT v FROM meta WHERE product='pve' AND k='learn_sight'").fetchone()[0]


def test_learn_with_a_permission_map_past_the_answer_cap_records_the_sight_a_small_map_does(memory_config,
                                                                                             memory_vendor):
    """What learn records for a small map that shows VM.Audit reaching every guest: the meta row
    `learn_sight` = "whole" and a complete pass. A map of the same meaning past 1,152 B records the same."""
    small = tmem.LISTS["/access/permissions"]
    assert _compact(small) <= SMALL_ANSWER_BYTES
    out = engine.learn("pve", config=memory_config, ledger_config=memory_config)
    assert (_learn_sight(memory_config), out["complete"]) == ("whole", True), out
    big = {**small, **{f"/vms/{1000 + i}": dict.fromkeys(GUEST_PRIVS, 1) for i in range(12)}}
    assert _compact(big) > SMALL_ANSWER_BYTES
    memory_vendor.bodies["/access/permissions"] = big
    out = engine.learn("pve", config=memory_config, ledger_config=memory_config)
    assert (_learn_sight(memory_config), out["complete"]) == ("whole", True), out


# --- the envelope of a judge's read, key for key -----------------------------------------------------

UPID = "UPID:pve1:000A1B2C:0D3E4F50:68DA0000:qmstart:100:root@pam:"
_STATUS = {"cpu": 0.5, "kversion": "6.x"}
_GUESTS = [{"id": "qemu/100", "type": "qemu", "vmid": 100, "node": "pve1", "status": "running"}]


def _head(template, called, **more):
    return {"method": "GET", "product": "pve", "access": "read", "derived": False,
            "published_path": template, "path": called, "untrusted": False, **more}


#: (case, template, path asked, vendor answers by path, execute's arguments, settings, the envelope).
#: A setting is a variable of the environment, or `default_node`: that field of the remote.
#: Each optional key of the header rides in one case: `total`, `withheld`, `task`,
#: `default_node`, and a fenced `data`.
CASES = [
    ("a record", "/nodes/{node}/status", "/nodes/pve1/status", {"/nodes/pve1/status": _STATUS}, {}, {},
     {**_head("/nodes/{node}/status", "/nodes/pve1/status"), "data": _STATUS}),
    ("a list with a withheld field", "/access/users", "/access/users",
     {"/access/users": [{"userid": "a@pve", "keys": "x"}]}, {}, {},
     {**_head("/access/users", "/access/users"), "total": 1, "withheld": ["keys"], "data": [{"userid": "a@pve"}]}),
    ("a task wait", "/nodes/{node}/tasks/{upid}/status", f"/nodes/pve1/tasks/{UPID}/status",
     {f"/nodes/pve1/tasks/{UPID}/status": {"status": "stopped", "exitstatus": "OK"}}, {"wait": 1}, {},
     {**_head("/nodes/{node}/tasks/{upid}/status", f"/nodes/pve1/tasks/{UPID}/status"),
      "task": {"upid": UPID, "finished": True, "succeeded": True, "status": "stopped", "exitstatus": "OK",
               "timed_out": False, "polls": 1, "seconds": 0},
      "data": {"status": "stopped", "exitstatus": "OK"}}),
    ("the default node", "/nodes/{node}/status", "/nodes/{node}/status", {"/nodes/pve1/status": _STATUS}, {},
     {"default_node": "pve1"},
     {**_head("/nodes/{node}/status", "/nodes/pve1/status"), "default_node": {"node": "pve1", "from": "default_node"},
      "data": _STATUS}),
    ("a fenced list", "/cluster/resources", "/cluster/resources", {"/cluster/resources": _GUESTS}, {},
     {"PROXIMO_TAINT_FENCE": "1"},
     {**_head("/cluster/resources", "/cluster/resources", untrusted=True), "total": 1,
      "data": gates.fence("pve:GET /cluster/resources", _GUESTS)}),
]


class _Answers:
    def __init__(self, answers):
        self.answers = answers

    def call(self, method, path, params=None):
        return self.answers[path]


def _judge_read(remote, monkeypatch, template, path, answers, extra, env, **kw):
    env = dict(env)
    if "default_node" in env:
        remote = dataclasses.replace(remote, default_node=env.pop("default_node"))
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(task_wait, "_SLEEP", lambda s: None)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: _Answers(answers))
    extra = dict(extra)
    return engine.execute(engine.resolve("pve", "GET", template), extra.pop("args", {}), config=remote, path=path,
                          **extra, **kw)


@pytest.mark.parametrize("case, template, path, answers, extra, env, expected", CASES, ids=[c[0] for c in CASES])
def test_a_judge_read_of_a_small_answer_has_exactly_its_envelope(armed_remote, monkeypatch, case, template, path,
                                                                 answers, extra, env, expected):
    """A judge's read (`evaluating`) of a small answer has exactly the envelope of its case: every header
    key and the data, fenced where the case says so."""
    got = _judge_read(armed_remote, monkeypatch, template, path, answers, extra, env, fields="all",
                      evaluating=True)
    assert _compact(got) < SMALL_JUDGE_BYTES
    assert sorted(got) == sorted(expected)
    assert got == expected
    if "proximo_untrusted" in got["data"]:              # the judge's unwrap still reads the fenced rows
        assert gates.unfenced(gates.whole_data(got)) == _GUESTS


# --- the vendor's lock: plan and write decide on the same measure --------------------------------------

#: The bound the write's read-back is kept under (`gates.bound`). The record's compact, key-sorted JSON
#: of at most this many bytes is held whole and lends its digest. One byte more is size and hash alone.
LOCK_BOUND = 65_536


def _bound_bytes(record):
    return len(json.dumps(record, sort_keys=True, separators=(",", ":"), default=str).encode())


def _sized(shape, size):
    """A config record of exactly `size` bytes as the bound measures it, in one of three shapes:

    - The QEMU fixture alone (string-heavy), padded with an ASCII `description`.
    - The fixture with 3,000 integer keys (number-heavy, 51,519 B before its description), padded the same.
    - The fixture padded with `é` (non-ASCII), which the bound's JSON escapes to six bytes. A measure of
      characters instead of bytes then lands on the wrong side.
    """
    base = {**tundo.QEMU, **({f"n{i:05d}": 1_000_000 + i for i in range(3000)} if shape == "numbers" else {}),
            "description": ""}
    pad = size - _bound_bytes(base)
    text = "\u00e9" * (pad // 6) + "n" * (pad % 6) if shape == "nonascii" else "n" * pad
    record = {**base, "description": text}
    assert _bound_bytes(record) == size
    return record


@pytest.mark.parametrize("shape, size", [
    ("strings", LOCK_BOUND), ("strings", LOCK_BOUND + 1), ("numbers", LOCK_BOUND), ("numbers", LOCK_BOUND + 1),
    ("nonascii", LOCK_BOUND), ("nonascii", LOCK_BOUND + 1),
    ("strings", 5 * 1024), ("strings", 10 * 1024), ("strings", 63 * 1024), ("strings", 65 * 1024),
    ("strings", 200 * 1024),
])
def test_the_plan_lends_the_vendors_lock_exactly_when_the_write_sends_it(armed_remote, monkeypatch, tmp_path,
                                                                         shape, size):
    """This holds for a twin that withholds and masks nothing (this record), with the fence off and UNDO on.
    When the caller sent no digest, the write sends the one its read-back holds whole (the record under the
    bound). The plan lends it on the same bytes and the same bound. So the plan shows a digest exactly when
    the caller's own arguments write one. The consent id it shows is the one execute checks. The cases where
    the two differ are pinned by the known-gap test below."""
    put = "/nodes/{node}/qemu/{vmid}/config"
    row = tundo._row_of("pve", "PUT", put)
    record = _sized(shape, size)
    tundo._wire(monkeypatch, record)
    plan = planner.plan(row, {"memory": "8192"}, config=armed_remote, path=tundo.QEMU_PATH)
    lent = "digest" in plan["arguments"]
    w = tundo._wire(monkeypatch, record)
    engine.execute(row, {"memory": "8192"}, config=armed_remote, path=tundo.QEMU_PATH)
    sent = "digest" in w.mutations()[0][2]
    assert (lent, sent) == (size <= LOCK_BOUND, size <= LOCK_BOUND)
    grants = tmp_path / "grants"
    grants.mkdir()
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(grants))
    tundo._wire(monkeypatch, record)
    plan = planner.plan(row, {"memory": "8192"}, config=armed_remote, path=tundo.QEMU_PATH)
    (grants / plan["consent_id"]).write_text("")                         # the operator approves what was shown
    w = tundo._wire(monkeypatch, record)
    engine.execute(row, plan["arguments"], config=armed_remote, path=tundo.QEMU_PATH)
    assert w.mutations() == [("PUT", tundo.QEMU_PATH, plan["arguments"])]
    assert gates.consent_state(plan["consent_id"], str(tmp_path)) != "granted"     # the shown id was the one spent


# --- a judge never trusts an envelope that is not whole ------------------------------------------------

@pytest.mark.parametrize("method, template, path, args, env", [
    ("PUT", "/nodes/{node}/qemu/{vmid}/config", tlive.CONFIG, {"memory": "1"}, {"bytes": 9}),
    ("POST", "/nodes/{node}/qemu", "/nodes/pve1/qemu", {"vmid": "100"},
     {"data": [{"vmid": 100}], "returned": 1, "total": 40}),
    ("PUT", "/nodes/{node}/qemu/{vmid}/config", tlive.CONFIG, {"memory": "1"},
     {"data": {"memory": 2048}, "truncated": True}),
], ids=["no data", "a list cut by rows", "a truncated record"])
def test_a_plan_handed_an_envelope_that_is_not_whole_is_refused(armed_remote, monkeypatch, method, template, path,
                                                                args, env):
    monkeypatch.setattr(engine, "_client", lambda product, c=None: tlive.Twin({"memory": 2048}))
    with pytest.raises(ProximoError, match="not whole"):
        planner.plan(tlive._row_of("pve", method, template), args, path, config=armed_remote, env=env)


def _no_data(row, args=None, **kw):
    """A judge read whose envelope carries no `data`."""
    return {"method": row.method, "product": row.product, "access": "read", "derived": False}


def test_the_rollback_nets_read_with_no_data_is_refused(armed_remote, monkeypatch):
    monkeypatch.setattr(engine, "execute", _no_data)
    with pytest.raises(ProximoError, match="not whole"):
        safety_net._read_data("pve", "/storage", {}, armed_remote, None, engine.execute)


def test_doctors_read_with_no_data_is_a_refusal_in_the_report(armed_remote, monkeypatch):
    monkeypatch.setattr(engine, "execute", _no_data)
    got = doctor._read("pve", "/version", armed_remote, None)
    assert got["error"] == "refused" and "not whole" in got["reason"]


def test_a_diagnosis_whose_reads_carry_no_data_says_each_section_was_not_evaluated(diagnose_remote, monkeypatch):
    monkeypatch.setattr(engine, "execute", _no_data)
    out = diagnose.run("pve", tdiag.NODE, config=diagnose_remote)
    sections = {k: v for k, v in out["battery"].items() if isinstance(v, dict) and "published_path" in v}
    assert sections and all("not whole" in v["error"]["why"] for v in sections.values()), sections
    assert out["incomplete"] is True


# --- the lock's known gap, pinned as the code has it (not a statement of what is right) -----------------

CIPASSWORD = "c" * 14


@pytest.mark.parametrize("raw, lent, sent", [(65_536, True, True), (65_537, True, False), (65_566, True, False),
                                            (65_567, False, False)])
def test_a_withheld_field_still_parts_the_plans_lock_from_the_writes_known_gap(armed_remote, monkeypatch, raw,
                                                                                lent, sent):
    """RECORDS A KNOWN GAP, NOT A RULE: `PUT /nodes/{node}/qemu/{vmid}/config`'s twin withholds
    `cipassword`, so the plan measures the record without it and the write measures the raw record. With
    a 14-character `cipassword` the plan lends a digest the caller's own arguments do not write for
    a raw record of 65,537 to 65,566 B. Rewrite this test when the vendor's lock gets one owner."""
    base = {**tundo.QEMU, "cipassword": CIPASSWORD, "description": ""}
    record = {**base, "description": "n" * (raw - _bound_bytes(base))}
    assert _bound_bytes(record) == raw
    row = tundo._row_of("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config")
    tundo._wire(monkeypatch, record)
    plan = planner.plan(row, {"memory": "8192"}, config=armed_remote, path=tundo.QEMU_PATH)
    w = tundo._wire(monkeypatch, record)
    engine.execute(row, {"memory": "8192"}, config=armed_remote, path=tundo.QEMU_PATH)
    assert ("digest" in plan["arguments"], "digest" in w.mutations()[0][2]) == (lent, sent)


# --- the private lock record never leaves -------------------------------------------------------------

LOCK_MARK = 7_777_777_777_123          # a value of the record's own, so it is found where it is carried
#: the top-level keys a config write's plan publishes here, written out; an undo plan adds its own four
PLAN_KEYS = {"access", "method", "published_path", "allowed", "arguments", "change", "change_untrusted",
             "channel", "consent", "consent_id", "current", "needs", "noop", "parameters_more", "product", "published",
             "published_parameters", "reason", "untrusted", "description", "permissions"}
UNDO_KEYS = PLAN_KEYS | {"captured", "restores", "skipped", "status"}


def _only_under_current(answer):
    """The record's own value is carried in the answer exactly as many times as `current` carries it."""
    mark = str(LOCK_MARK)
    return json.dumps(answer, default=str).count(mark) == json.dumps(answer["current"], default=str).count(mark) == 1


def _ledger_text():
    import os
    log = os.environ["PROXIMO_LEDGER_LOG"]
    return open(log, encoding="utf-8").read() if os.path.exists(log) else ""


@pytest.mark.parametrize("size", [10 * 1024, 200 * 1024], ids=["a record that lends", "one that does not"])
def test_the_private_lock_record_never_leaves_a_plan_an_undo_plan_or_a_ledger_row(
        armed_remote, monkeypatch, size):
    import hashlib
    base = {**tundo.QEMU, "memory": "8192", "lockmark": LOCK_MARK, "description": ""}
    record = {**base, "description": "n" * (size - _bound_bytes(base))}
    blob = json.dumps(record, sort_keys=True, separators=(",", ":"), default=str).encode()
    marks = (target_state._LOCK_RECORD, hashlib.sha256(blob).hexdigest())     # the private key's name, its bytes' hash
    row = tundo._row_of("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config")
    tundo._wire(monkeypatch, record)
    plan = planner.plan(row, {"memory": "8192"}, config=armed_remote, path=tundo.QEMU_PATH)
    said = json.dumps(plan, default=str) + _ledger_text()
    assert not [m for m in marks if m in said]
    assert set(plan) == PLAN_KEYS and _only_under_current(plan)
    if size > LOCK_BOUND:
        return                                         # its capture is size and hash: no restore plan to read
    out = tundo._mutate(armed_remote, monkeypatch, tundo.QEMU_PATH, {"memory": "8192"}, tundo.QEMU)
    before = len(_ledger_text())
    tundo._wire(monkeypatch, record)
    restore = undo.restore(out["undo"]["id"], config=armed_remote)
    assert restore["status"] == "plan"
    said = json.dumps(restore, default=str) + _ledger_text()[before:]
    assert not [m for m in marks if m in said]
    assert set(restore) == UNDO_KEYS and _only_under_current(restore)


# --- the guard at every judge that reads an envelope ---------------------------------------------------

@pytest.mark.parametrize("env", [{"address": "x"}, {"data": [1], "truncated": True}, {"data": [1], "summarized": True},
                                 {"data": [1], "returned": 1, "total": 2}],
                         ids=["no data", "truncated", "summarized", "returned"])
def test_whole_data_refuses_every_envelope_that_is_not_whole(env):
    with pytest.raises(ProximoError, match="not whole"):
        gates.whole_data(env)


def test_unfenced_gives_back_what_the_fence_holds():
    assert gates.unfenced(gates.fence("pve:GET /x", [{"a": 1}])) == [{"a": 1}] and gates.unfenced([1]) == [1]
    with pytest.raises(ProximoError, match="not whole"):
        gates.unfenced({"proximo_untrusted": True, "data": "[1"})


def _marked(**marks):
    """The real `execute`, but an envelope carrying `marks` answers each GET of a judge's own read.
    The envelope has no `data` when `marks` asks for that."""
    real = engine.execute

    def execute(row, args=None, **kw):
        env = real(row, args, **kw)
        if row.method != "GET" or not (kw.get("evaluating") or kw.get("own")):
            return env
        env = {**env, **marks}
        return {k: v for k, v in env.items() if k != "data"} if marks.get("no_data") else env
    return execute


CUTS = [{"no_data": True}, {"truncated": True}]


@pytest.mark.parametrize("marks", CUTS, ids=["no data", "truncated"])
def test_a_restore_whose_record_read_is_not_whole_is_refused(armed_remote, monkeypatch, marks):
    out = tundo._mutate(armed_remote, monkeypatch, tundo.QEMU_PATH, {"memory": "8192"}, tundo.QEMU)
    w = tundo._wire(monkeypatch, tundo.QEMU)
    monkeypatch.setattr(engine, "execute", _marked(**marks))
    with pytest.raises(ProximoError, match="not whole"):
        undo.restore(out["undo"]["id"], config=armed_remote)
    assert w.mutations() == []


# --- doctor says what happened when a read was not whole ------------------------------------------------

def test_doctor_says_a_version_read_that_was_not_whole_was_not_whole_never_that_it_failed(doctor_proxmox, monkeypatch):
    monkeypatch.setattr(engine, "execute", _marked(truncated=True))
    r = tdoc._report()
    assert "lab/pve (pve): no reach: GET /version was not read whole; nothing was judged" in r["flags"], r["flags"]
    assert not any("GET /version failed" in f or "check base URL" in f for f in r["flags"])
