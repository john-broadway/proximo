"""The core judges on the vendor's whole answer (Part One, Phase 1 of the core on the vendor's floor).

The reads the core makes for its own judgement (a plan's look at its target, the rollback's safety
net, the consult, doctor, the estate memory's learn) are handed to the judge whole. Before this
phase they were sized like an answer handed to a caller: 6 KiB for the `evaluating` reads, the
answer cap (1,152 B by default) for learn's reads. Each case below is a vendor answer over that old
size, judged as the same answer under it is judged. The last tests hold the envelope of a judge's
read under the old size to what it was, key for key: only the size law moved.
"""
from __future__ import annotations

import json
import sqlite3

import pytest

import test_consult as tcon
import test_core_diagnose as tdiag
import test_core_doctor as tdoc
import test_core_pdm_rollback_net as tnet
import test_core_undo as tundo
import test_memory as tmem
import test_plan_live_state as tlive
import test_reach_grant as treach
from proximo.core.engine import consult, diagnose, doctor, engine, memory, spine, undo
from proximo.core.engine.errors import ProximoError

#: The fixtures the cases borrow from the modules that own them, under names of their own.
diagnose_box = tdiag.box
doctor_box = tdoc.box
reach_box = treach.box
lane = treach.lane
net_plane = tnet.plane
memory_cfg = tmem.cfg
memory_vendor = tmem.vendor

#: The size the core's `evaluating` reads were cut at before this phase (6 KiB, with
#: PROXIMO_RAW_MAX_BYTES unset), and the answer cap learn's reads were cut at (1,152 B).
OLD_JUDGE_BYTES = 6 * 1024
OLD_ANSWER_BYTES = 1152


def _compact(value):
    return len(json.dumps(value, separators=(",", ":")))


@pytest.fixture(autouse=True)
def _no_cap_knob(monkeypatch):
    monkeypatch.delenv("PROXIMO_RAW_MAX_BYTES", raising=False)
    monkeypatch.delenv("PROXIMO_RAW_MAX_TOKENS", raising=False)


# --- a create's plan ------------------------------------------------------------------------------

def test_a_create_plan_over_a_list_past_6_kib_finds_the_guest_at_every_position_on_one_read(armed_plane,
                                                                                             monkeypatch):
    """GHSA-qpqv-jwjc-w64q: a restore planned over a guest that is there. The guest list is read once,
    whole, and the guest is found wherever the vendor's row order puts it."""
    rows = tlive._guest_rows(40)
    assert _compact(rows) > OLD_JUDGE_BYTES
    row = tlive._tiered("pve", "POST", "/nodes/{node}/qemu")
    said, reads = [], []
    for at in range(len(rows)):
        w = tlive.Twin(rows[at:] + rows[:at])
        monkeypatch.setattr(engine, "_client", lambda product, c=None, w=w: w)
        out = engine.plan(row, {"vmid": "100", "archive": "bs:backup/any.vma.zst", "force": 1},
                          "/nodes/pve1/qemu", cfg=armed_plane)
        said.append(out["current"].get("exists"))
        reads.append(len(w.calls))
    assert said == [True] * 40
    assert reads == [1] * 40


# --- doctor (#142 item 24) ------------------------------------------------------------------------

#: The privileges a live PVE 9 map names on a guest path a token administers (the vendor's
#: privilege names, `pveum role list`).
GUEST_PRIVS = ("VM.Audit", "VM.Backup", "VM.Clone", "VM.Config.CDROM", "VM.Config.CPU", "VM.Config.Cloudinit",
               "VM.Config.Disk", "VM.Config.HWType", "VM.Config.Memory", "VM.Config.Network",
               "VM.Config.Options", "VM.Console", "VM.Migrate", "VM.PowerMgmt", "VM.Snapshot",
               "VM.Snapshot.Rollback")


def test_doctor_with_a_33_path_permission_map_past_8_kib_is_complete(doctor_box, monkeypatch):
    """#142 item 24: a token with 33 ACL paths had its permission map cut and the report said what it
    holds is not known. The map here is 33 paths, 9,909 B of compact JSON."""
    perms = {"/": {"Sys.Audit": 1}, **{f"/vms/{1000 + i}": dict.fromkeys(GUEST_PRIVS, 1) for i in range(32)}}
    assert len(perms) == 33 and _compact(perms) == 9909 and _compact(perms) >= 8510
    real = doctor_box.call
    monkeypatch.setattr(doctor_box, "call",
                        lambda m, p, params=None: perms if p == "/access/permissions" else real(m, p, params))
    r = tdoc._report()
    reach = r["planes"]["pve"]["reach"]
    assert reach["version"] == "9.2.2"
    assert reach["permissions"]["paths"] == 33
    assert reach["permissions"]["listed"] == ["/", *(f"/vms/{1000 + i}" for i in range(32))]    # every path, whole
    assert not any("/access/permissions" in f for f in r["flags"]), r["flags"]
    assert r["complete"] is True, r["flags"]


# --- the rollback's safety net --------------------------------------------------------------------

def test_a_rollback_whose_snapshot_list_is_past_6_kib_finds_its_snapshot_and_runs(net_plane, monkeypatch):
    """The target snapshot is the last of 201 rows: read whole, it is there, the net is taken and the
    rollback runs behind it (two POSTs: the safety snapshot, then the rollback)."""
    names = tuple(f"autosnap-{i:04d}-{'d' * 40}" for i in range(200)) + ("before",)
    assert _compact([{"name": n} for n in names]) > OLD_JUDGE_BYTES
    api = tnet._wire(monkeypatch, snaps=names)
    planned = tnet._plan(net_plane, "pve", "qemu", "/nodes/pve1/qemu/100")
    assert planned["safety_net"] == {"taken": True, "snapshot_exists": True}, planned["safety_net"]
    tnet._rollback(net_plane, "pve", "qemu", "/nodes/pve1/qemu/100")
    posts = tnet._posts(api)
    assert len(posts) == 2 and posts[0].endswith("/snapshot") and posts[1].endswith("/rollback"), posts


# --- the consult ----------------------------------------------------------------------------------

def test_a_consult_whose_resources_read_is_past_6_kib_is_complete(armed_plane, monkeypatch):
    """90 guests: the resources read the judge asks for (`type,vmid,node,status`) is 6,840 B, over
    the old 6 KiB, and the consult's 92 reads are under its read budget. Judged whole, the volume's
    owner is named and nothing raises the tier for a gap."""
    node = "pve-cluster-node-01"
    guests = [{"id": f"qemu/{i}", "type": "qemu", "vmid": i, "node": node, "name": f"g{i}", "status": "running"}
              for i in range(1000, 1089)] + [{"id": "qemu/101", "type": "qemu", "vmid": 101, "node": node,
                                              "name": "web", "status": "running"}]
    asked = [{k: g[k] for k in ("type", "vmid", "node", "status")} for g in guests]
    assert len(guests) == 90 and OLD_JUDGE_BYTES < _compact(asked) == 6840
    assert 1 + 1 + len(guests) <= consult.MAX_READS
    configs = {f"/nodes/{node}/qemu/{g['vmid']}/config": {"scsi0": f"local-lvm:vm-{g['vmid']}-disk-0"}
               for g in guests}
    vol = "/nodes/pve1/storage/local-lvm/content/vm-101-disk-0"
    w = tcon._serve(monkeypatch, tcon._estate_answers(guests=guests, configs=configs))
    c = consult.run(tcon._delete_row(), vol, {}, armed_plane, None)
    assert c["complete"] is True, c.get("why")
    assert c["reads"] == 92 and len([x for x in w.calls if x[0] == "GET"]) == 92
    assert [a["guest"] for a in c["affects"]] == ["qemu/101"]


# --- the vendor's lock ----------------------------------------------------------------------------

def test_a_10_kib_twin_record_lends_its_digest_and_the_consent_id_is_the_locked_one(armed_plane, monkeypatch):
    """A config record of about 10 KiB (PVE allows 8 KiB of notes, and a guest's config carries more
    beside them): the plan reads it whole, carries its digest as an argument, and the consent id binds
    the approval to that version of the record."""
    record = {**tundo.QEMU, "description": "n" * 10_000}
    assert OLD_JUDGE_BYTES < _compact(record) < spine.UNDO_MAX_BYTES
    tundo._wire(monkeypatch, record)
    put = "/nodes/{node}/qemu/{vmid}/config"
    plan = engine.plan(tundo._tiered("pve", "PUT", put), {"memory": "8192"}, cfg=armed_plane, path=tundo.QEMU_PATH)
    assert plan["current"]["digest"] == tundo.QEMU["digest"]
    assert plan["arguments"] == {"memory": "8192", "digest": tundo.QEMU["digest"]}
    locked = spine.consent_id("pve", "PUT", put, tundo.QEMU_PATH, {"memory": "8192", "digest": tundo.QEMU["digest"]},
                              box=armed_plane.base_url)
    assert plan["consent_id"] == locked
    assert locked != spine.consent_id("pve", "PUT", put, tundo.QEMU_PATH, {"memory": "8192"}, box=armed_plane.base_url)
    assert plan["change"] == {"memory": {"from": "4096", "to": "8192"}} and plan["noop"] is False


# --- the estate memory's learn --------------------------------------------------------------------

def _learn_sight(cfg):
    with sqlite3.connect(memory.path(cfg.audit_log_path)) as db:
        return db.execute("SELECT v FROM meta WHERE plane='pve' AND k='learn_sight'").fetchone()[0]


def test_learn_with_a_permission_map_past_the_answer_cap_records_the_sight_a_small_map_does(memory_cfg,
                                                                                             memory_vendor):
    """What learn records today for a small map that shows VM.Audit reaching every guest: the meta row
    `learn_sight` = "whole" and a complete pass. A map of the same meaning past 1,152 B records the same."""
    small = tmem.LISTS["/access/permissions"]
    assert _compact(small) <= OLD_ANSWER_BYTES
    out = memory.learn("pve", cfg=memory_cfg, ledger_cfg=memory_cfg)
    assert (_learn_sight(memory_cfg), out["complete"]) == ("whole", True), out
    big = {**small, **{f"/vms/{1000 + i}": dict.fromkeys(GUEST_PRIVS, 1) for i in range(12)}}
    assert _compact(big) > OLD_ANSWER_BYTES
    memory_vendor.bodies["/access/permissions"] = big
    out = memory.learn("pve", cfg=memory_cfg, ledger_cfg=memory_cfg)
    assert (_learn_sight(memory_cfg), out["complete"]) == ("whole", True), out


# --- the envelope of a judge's read under the old size: unchanged, key for key -----------------------

UPID = "UPID:pve1:000A1B2C:0D3E4F50:68DA0000:qmstart:100:root@pam:"
_STATUS = {"cpu": 0.5, "kversion": "6.x"}
_GUESTS = [{"id": "qemu/100", "type": "qemu", "vmid": 100, "node": "pve1", "status": "running"}]
_BACKUPS = [{"volid": "nas:backup/vzdump-qemu-100.vma.zst", "content": "backup"}]
_SIGHT_SAYS = ("partial: these rows are the token's own (Proxmox filters backup volumes by its grants); all of "
               "them needs Datastore.Allocate on /storage/{storage} or Datastore.AllocateSpace on /storage/{storage} "
               "and VM.Backup on any path.")


def _head(template, called, **more):
    return {"address": f"GET {template}", "plane": "pve", "access": "read", "derived": False,
            "matched_path": template, "called_path": called, "tier": None, "untrusted": False, **more}


#: (case, template, path asked, vendor answers by path, execute's arguments, environment, the envelope).
#: Each optional key of the header rides in one case: `total`, `withheld`, the sight line, `task`,
#: `default_node`, and a fenced `data`.
CASES = [
    ("a record", "/nodes/{node}/status", "/nodes/pve1/status", {"/nodes/pve1/status": _STATUS}, {}, {},
     {**_head("/nodes/{node}/status", "/nodes/pve1/status"), "data": _STATUS}),
    ("a list with a withheld field", "/access/users", "/access/users",
     {"/access/users": [{"userid": "a@pve", "keys": "x"}]}, {}, {},
     {**_head("/access/users", "/access/users"), "total": 1, "withheld": ["keys"], "data": [{"userid": "a@pve"}]}),
    ("a list with its sight line", "/nodes/{node}/storage/{storage}/content", "/nodes/pve1/storage/nas/content",
     {"/nodes/pve1/storage/nas/content": _BACKUPS, "/access/permissions": {"/": {"Sys.Audit": 1}}},
     {"args": {"content": "backup"}}, {},
     {**_head("/nodes/{node}/storage/{storage}/content", "/nodes/pve1/storage/nas/content", untrusted=True),
      "total": 1, "sight": "partial", "sight_says": _SIGHT_SAYS, "data": _BACKUPS}),
    ("a task wait", "/nodes/{node}/tasks/{upid}/status", f"/nodes/pve1/tasks/{UPID}/status",
     {f"/nodes/pve1/tasks/{UPID}/status": {"status": "stopped", "exitstatus": "OK"}}, {"wait": 1}, {},
     {**_head("/nodes/{node}/tasks/{upid}/status", f"/nodes/pve1/tasks/{UPID}/status"),
      "task": {"upid": UPID, "finished": True, "succeeded": True, "status": "stopped", "exitstatus": "OK",
               "timed_out": False, "polls": 1, "seconds": 0},
      "data": {"status": "stopped", "exitstatus": "OK"}}),
    ("the default node", "/nodes/{node}/status", "/nodes/{node}/status", {"/nodes/pve1/status": _STATUS}, {},
     {"PROXIMO_NODE": "pve1"},
     {**_head("/nodes/{node}/status", "/nodes/pve1/status"), "default_node": {"node": "pve1", "from": "PROXIMO_NODE"},
      "data": _STATUS}),
    ("a fenced list", "/cluster/resources", "/cluster/resources", {"/cluster/resources": _GUESTS}, {},
     {"PROXIMO_TAINT_FENCE": "1"},
     {**_head("/cluster/resources", "/cluster/resources", untrusted=True), "total": 1,
      "data": spine.fence("pve:GET /cluster/resources", _GUESTS)}),
]


class _Answers:
    def __init__(self, answers):
        self.answers = answers

    def call(self, method, path, params=None):
        return self.answers[path]


def _judge_read(plane, monkeypatch, template, path, answers, extra, env, **kw):
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(spine, "_SLEEP", lambda s: None)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: _Answers(answers))
    extra = dict(extra)
    return engine.execute(engine.resolve("pve", "GET", template), extra.pop("args", {}), cfg=plane, path=path,
                          **extra, **kw)


@pytest.mark.parametrize("case, template, path, answers, extra, env, expected", CASES, ids=[c[0] for c in CASES])
def test_a_judge_read_under_the_old_size_has_the_envelope_it_had(armed_plane, monkeypatch, case, template, path,
                                                                 answers, extra, env, expected):
    """The guard on this phase: for an answer the old size law left whole, a judge's read (`evaluating`)
    is the same envelope it was, every header key and the data, fenced as it was."""
    got = _judge_read(armed_plane, monkeypatch, template, path, answers, extra, env, fields="all", evaluating=True)
    assert _compact(got) < OLD_JUDGE_BYTES
    assert sorted(got) == sorted(expected)
    assert got == expected
    if "proximo_untrusted" in got["data"]:              # the judge's unwrap still reads the fenced rows
        assert consult._data_of(got) == (True, _GUESTS)


# --- the vendor's lock: plan and write decide on the same measure --------------------------------------

#: The bound the write's read-back is kept under (`spine.bound`): the record's compact, key-sorted JSON
#: of at most this many bytes is held whole and lends its digest; one byte more is size and hash alone.
LOCK_BOUND = 65_536


def _bound_bytes(record):
    return len(json.dumps(record, sort_keys=True, separators=(",", ":"), default=str).encode())


def _sized(shape, size):
    """A config record of exactly `size` bytes as the bound measures it: the QEMU fixture alone
    (string-heavy), or with 3,000 integer keys (number-heavy, 51,519 B before its description), padded
    with an ASCII `description`; or (non-ASCII) padded with `é`, which the bound's JSON escapes to six
    bytes, so a measure of characters instead of bytes lands on the wrong side."""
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
def test_the_plan_lends_the_vendors_lock_exactly_when_the_write_sends_it(armed_plane, monkeypatch, tmp_path,
                                                                         shape, size):
    """For a twin that withholds and masks nothing (this record), fence off and UNDO on: the write sends
    the digest its read-back holds whole (the record under the bound) when the caller sent none, the plan
    lends it on the same bytes and the same bound, so the plan shows a digest exactly when the caller's own
    arguments write one, and the consent id it shows is the one execute checks. The cases where the two
    still differ are pinned by the characterisation test below."""
    put = "/nodes/{node}/qemu/{vmid}/config"
    row = tundo._tiered("pve", "PUT", put)
    record = _sized(shape, size)
    tundo._wire(monkeypatch, record)
    plan = engine.plan(row, {"memory": "8192"}, cfg=armed_plane, path=tundo.QEMU_PATH)
    lent = "digest" in plan["arguments"]
    w = tundo._wire(monkeypatch, record)
    engine.execute(row, {"memory": "8192"}, cfg=armed_plane, path=tundo.QEMU_PATH)
    sent = "digest" in w.mutations()[0][2]
    assert (lent, sent) == (size <= LOCK_BOUND, size <= LOCK_BOUND)
    grants = tmp_path / "grants"
    grants.mkdir()
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(grants))
    tundo._wire(monkeypatch, record)
    plan = engine.plan(row, {"memory": "8192"}, cfg=armed_plane, path=tundo.QEMU_PATH)
    (grants / plan["consent_id"]).write_text("")                         # the operator approves what was shown
    w = tundo._wire(monkeypatch, record)
    engine.execute(row, plan["arguments"], cfg=armed_plane, path=tundo.QEMU_PATH)
    assert w.mutations() == [("PUT", tundo.QEMU_PATH, plan["arguments"])]
    assert spine.consent_state(plan["consent_id"], str(tmp_path)) != "granted"     # the shown id was the one spent


# --- a judge never trusts an envelope that is not whole ------------------------------------------------

@pytest.mark.parametrize("method, template, path, args, env", [
    ("PUT", "/nodes/{node}/qemu/{vmid}/config", tlive.CONFIG, {"memory": "1"}, {"bytes": 9}),
    ("POST", "/nodes/{node}/qemu", "/nodes/pve1/qemu", {"vmid": "100"},
     {"data": [{"vmid": 100}], "returned": 1, "total": 40}),
    ("PUT", "/nodes/{node}/qemu/{vmid}/config", tlive.CONFIG, {"memory": "1"},
     {"data": {"memory": 2048}, "truncated": True}),
], ids=["no data", "a list cut by rows", "a truncated record"])
def test_a_plan_handed_an_envelope_that_is_not_whole_is_refused(armed_plane, monkeypatch, method, template, path,
                                                                args, env):
    monkeypatch.setattr(engine, "_client", lambda product, c=None: tlive.Twin({"memory": 2048}))
    with pytest.raises(ProximoError, match="not whole"):
        engine.plan(tlive._tiered("pve", method, template), args, path, cfg=armed_plane, env=env)


def _no_data(row, args=None, **kw):
    """A judge read whose envelope carries no `data`."""
    return {"address": row.address, "plane": row.product, "access": "read", "derived": False}


def test_the_rollback_nets_read_with_no_data_is_refused(armed_plane, monkeypatch):
    monkeypatch.setattr(engine, "execute", _no_data)
    with pytest.raises(ProximoError, match="not whole"):
        engine._read_data("pve", "/storage", {}, armed_plane, None)


def test_doctors_read_with_no_data_is_a_refusal_in_the_report(armed_plane, monkeypatch):
    monkeypatch.setattr(engine, "execute", _no_data)
    got = doctor._read("pve", "/version", armed_plane, None)
    assert got["error"] == "refused" and "not whole" in got["reason"]


def test_a_diagnosis_whose_reads_carry_no_data_says_each_section_was_not_evaluated(diagnose_box, monkeypatch):
    monkeypatch.setattr(engine, "execute", _no_data)
    out = diagnose.run("pve", tdiag.NODE, cfg=diagnose_box)
    sections = {k: v for k, v in out["battery"].items() if isinstance(v, dict) and "address" in v}
    assert sections and all("not whole" in v["error"]["why"] for v in sections.values()), sections
    assert out["incomplete"] is True


# --- the lock's known gap, pinned as it is today (characterisation, not a statement of what is right) ---

CIPASSWORD = "c" * 14


@pytest.mark.parametrize("raw, lent, sent", [(65_536, True, True), (65_537, True, False), (65_566, True, False),
                                            (65_567, False, False)])
def test_a_withheld_field_still_parts_the_plans_lock_from_the_writes_known_gap(armed_plane, monkeypatch, raw,
                                                                                lent, sent):
    """RECORDS A KNOWN GAP, NOT A RULE: `PUT /nodes/{node}/qemu/{vmid}/config`'s twin withholds
    `cipassword`, so the plan measures the record without it and the write measures the raw record. With
    a 14-character `cipassword` the plan still lends a digest the caller's own arguments do not write for
    a raw record of 65,537 to 65,566 B. Rewrite this test when the vendor's lock gets one owner."""
    base = {**tundo.QEMU, "cipassword": CIPASSWORD, "description": ""}
    record = {**base, "description": "n" * (raw - _bound_bytes(base))}
    assert _bound_bytes(record) == raw
    row = tundo._tiered("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config")
    tundo._wire(monkeypatch, record)
    plan = engine.plan(row, {"memory": "8192"}, cfg=armed_plane, path=tundo.QEMU_PATH)
    w = tundo._wire(monkeypatch, record)
    engine.execute(row, {"memory": "8192"}, cfg=armed_plane, path=tundo.QEMU_PATH)
    assert ("digest" in plan["arguments"], "digest" in w.mutations()[0][2]) == (lent, sent)


# --- the private lock record never leaves -------------------------------------------------------------

LOCK_MARK = 7_777_777_777_123          # a value of the record's own, so it is found where it is carried
#: the top-level keys a config write's plan publishes here, written out; an undo plan adds its own four
PLAN_KEYS = {"access", "address", "allowed", "arguments", "change", "change_untrusted", "channel", "consent",
             "consent_id", "current", "needs", "noop", "parameters_more", "plane", "published",
             "published_parameters", "reason", "tier", "untrusted", "vendor_door", "why"}
UNDO_KEYS = PLAN_KEYS | {"captured", "restores", "skipped", "status"}


def _only_under_current(answer):
    """The record's own value is carried in the answer exactly as many times as `current` carries it."""
    mark = str(LOCK_MARK)
    return json.dumps(answer, default=str).count(mark) == json.dumps(answer["current"], default=str).count(mark) == 1


def _ledger_text():
    import os
    log = os.environ["PROXIMO_AUDIT_LOG"]
    return open(log, encoding="utf-8").read() if os.path.exists(log) else ""


@pytest.mark.parametrize("size", [10 * 1024, 200 * 1024], ids=["a record that lends", "one that does not"])
def test_the_private_lock_record_never_leaves_a_plan_an_undo_plan_or_a_ledger_row(armed_plane, monkeypatch, size):
    import hashlib
    base = {**tundo.QEMU, "memory": "8192", "lockmark": LOCK_MARK, "description": ""}
    record = {**base, "description": "n" * (size - _bound_bytes(base))}
    blob = json.dumps(record, sort_keys=True, separators=(",", ":"), default=str).encode()
    marks = (engine._LOCK_RECORD, hashlib.sha256(blob).hexdigest())     # the private key's name, its bytes' hash
    row = tundo._tiered("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config")
    tundo._wire(monkeypatch, record)
    plan = engine.plan(row, {"memory": "8192"}, cfg=armed_plane, path=tundo.QEMU_PATH)
    said = json.dumps(plan, default=str) + _ledger_text()
    assert not [m for m in marks if m in said]
    assert set(plan) == PLAN_KEYS and _only_under_current(plan)
    if size > LOCK_BOUND:
        return                                         # its capture is size and hash: no restore plan to read
    out = tundo._mutate(armed_plane, monkeypatch, tundo.QEMU_PATH, {"memory": "8192"}, tundo.QEMU)
    before = len(_ledger_text())
    tundo._wire(monkeypatch, record)
    restore = undo.restore(out["undo"]["id"], cfg=armed_plane)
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
        engine.whole_data(env)


@pytest.mark.parametrize("env", [{}, {"data": [1], "truncated": True}, {"data": [1], "summarized": True},
                                 {"data": [1], "returned": 1}, {"data": [1, 2]}, {"data": {"a": 1}}],
                         ids=["no data", "truncated", "summarized", "returned", "a whole list", "a whole record"])
def test_the_consults_copy_of_the_guard_gives_the_guards_answer(env):
    """`consult._data_of` keeps its own copy of the predicate until Phase 2 removes it: the two say the same."""
    try:
        guarded = (True, engine.whole_data(env))
    except ProximoError:
        guarded = (False, None)
    assert consult._data_of(env) == guarded


def _marked(**marks):
    """The real `execute`, with each GET of a judge's own read answered by an envelope carrying `marks`
    (and with no `data` when `marks` asks for that)."""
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
def test_maynever_reads_an_envelope_that_is_not_whole_as_unknown(monkeypatch, tmp_path, marks):
    import test_maynever as tmay
    from proximo.core.vendor import maynever
    env = {"data": {"/": {"Datastore.Audit": True}}, "truncated": True} if marks.get("truncated") else {}
    monkeypatch.setattr(engine, "execute", lambda row, args, **kw: env)
    tok = tmp_path / "t"
    tok.write_bytes(b"x")
    assert maynever.Holdings(tmay._Box(str(tok), "pbs")).at("/") is None


@pytest.mark.parametrize("marks", CUTS, ids=["no data", "truncated"])
def test_the_reach_mirror_reads_an_envelope_that_is_not_whole_as_unanswered(reach_box, lane, monkeypatch, marks):
    lane(ct="101", exec_on=True)
    monkeypatch.setenv("PROXIMO_REACH_PRIVILEGE", "VM.Console")
    reach_box.held = {"/vms/101": ["VM.Console"]}
    monkeypatch.setattr(engine, "execute", _marked(**marks))
    m = doctor.run()["reach"]["mirror"]
    assert m["unanswered"] == ["101"] and m["without"] == []


@pytest.mark.parametrize("marks", CUTS, ids=["no data", "truncated"])
def test_a_restore_whose_record_read_is_not_whole_is_refused(armed_plane, monkeypatch, marks):
    out = tundo._mutate(armed_plane, monkeypatch, tundo.QEMU_PATH, {"memory": "8192"}, tundo.QEMU)
    w = tundo._wire(monkeypatch, tundo.QEMU)
    monkeypatch.setattr(engine, "execute", _marked(**marks))
    with pytest.raises(ProximoError, match="not whole"):
        undo.restore(out["undo"]["id"], cfg=armed_plane)
    assert w.mutations() == []


# --- doctor says what happened when a read was not whole ------------------------------------------------

def test_doctor_says_a_version_read_that_was_not_whole_was_not_whole_never_that_it_failed(doctor_box, monkeypatch):
    monkeypatch.setattr(engine, "execute", _marked(truncated=True))
    r = tdoc._report()
    assert "pve: no reach: GET /version was not read whole; nothing was judged" in r["flags"], r["flags"]
    assert not any("GET /version failed" in f or "check base URL" in f for f in r["flags"])
