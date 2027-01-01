"""Plan notes (records/notes.toml): a consequence the tier cannot say, shown by the plan and kept
on the receipt.

A restore from a backup without `unique` keeps the archive's MAC (and on QEMU its SMBIOS UUID):
right for a rebuild in place, two guests with one identity for a copy. Proximo does not change
what the vendor's call does, so the plan says it. On PVE 9.2.2 a QEMU restore without `unique`
gives the source's MAC and SMBIOS UUID, and `unique=1` gives new ones.

A note's condition reads the call's own arguments, nothing else: it never reads, never gates,
and is judged the same armed, unarmed or with no credential at all.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

from proximo.core import arguments, engine, governance, planner
from proximo.errors import ProximoError

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent / "scripts"))
import build_proximo_json as bj  # noqa: E402

QEMU, LXC = "/nodes/{node}/qemu", "/nodes/{node}/lxc"
ARCHIVE = "local:backup/vzdump-qemu-100-2026_10_24-00_00_00.vma.zst"


class Wire:
    """Every GET answers the node's guest list (the create's twin); every POST answers nothing."""

    def __init__(self, guests=()):
        self.guests = list(guests)
        self.calls: list[tuple[str, str, dict]] = []

    def call(self, method, path, params=None):
        self.calls.append((method, path, dict(params or {})))
        return self.guests if method == "GET" else None


def _rows() -> list[dict]:
    log = os.environ["PROXIMO_LEDGER_LOG"]
    if not os.path.exists(log):
        return []
    with open(log, encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


def _says(out) -> list[str]:
    return [n["says"] for n in out.get("notes", [])]


# --- the shipped lines -------------------------------------------------------------------------

def test_the_shipped_line_of_a_restore_is_the_qemu_restore():
    q, x = engine.resolve("pve", "POST", "/nodes/n/qemu"), engine.resolve("pve", "POST", "/nodes/n/lxc")
    assert [(n["given"], n["not_given"]) for n in q.notes] == [(("archive",), ("unique",))]
    assert "MAC and SMBIOS UUID" in q.notes[0]["says"] and not x.notes
    # every other row carries none but the four rollbacks
    # (tests/core/test_a_rollback_plan_says_what_is_not_reverted.py):
    # a note is judged by name, one path at a time
    assert sum(bool(r.notes) for r in governance.table().values()) == 1 + 4


# --- the plan --------------------------------------------------------------------------------

@pytest.mark.parametrize("args,shown", [
    ({"vmid": 10001, "archive": ARCHIVE}, True),
    ({"vmid": 10001, "archive": ARCHIVE, "unique": 0}, True),
    ({"vmid": 10001, "archive": ARCHIVE, "unique": "0"}, True),
    ({"vmid": 10001, "archive": ARCHIVE, "unique": False}, True),
    ({"vmid": 10001, "archive": ARCHIVE, "unique": ""}, True),
    ({"vmid": 10001, "archive": ARCHIVE, "unique": "off"}, True),
    ({"vmid": 10001, "archive": ARCHIVE, "unique": "No"}, True),
    ({"vmid": 10001, "archive": ARCHIVE, "unique": 1}, False),
    ({"vmid": 10001, "archive": ARCHIVE, "unique": "1"}, False),
    ({"vmid": 10001, "archive": ARCHIVE, "unique": True}, False),
    ({"vmid": 10001, "archive": ARCHIVE, "force": 1}, True),        # in place or onto another id: it names both
    ({"vmid": 10001, "archive": ""}, False),                         # no archive: a create, not a restore
    ({"vmid": 10001, "memory": 512}, False),
])
def test_a_qemu_restore_without_unique_carries_the_note(armed_remote, monkeypatch, args, shown):
    monkeypatch.setattr(engine, "_client", lambda product, c=None: Wire())
    row = engine.resolve("pve", "POST", QEMU)
    out = planner.plan(row, args, "/nodes/pve1/qemu", config=armed_remote)
    assert ("notes" in out) is shown
    if shown:
        assert out["notes"] == [{"says": row.notes[0]["says"]}]
        assert "unique=1" in out["notes"][0]["says"]


def test_the_note_is_the_same_unarmed_and_with_no_credential(estate, tmp_path):
    """A plan is never quieter for knowing less: the condition reads the arguments alone. The
    remote has no arm pair, and its token file is not there."""
    estate.change("pve", token_path=str(tmp_path / "absent.token"))
    row = engine.resolve("pve", "POST", QEMU)
    out = planner.plan(row, {"vmid": 10001, "archive": ARCHIVE}, "/nodes/pve1/qemu", config=estate.remote("pve"))
    assert out["allowed"] is False and out["needs"] == "arm"              # refused: not armed
    # and nothing read: no token file
    assert out["current"] == {"why": "remote lab/pve cannot be called: the file of its secret is not there, "
                                     "or this process cannot read it (FileNotFoundError)"}
    assert _says(out) == [row.notes[0]["says"]]


def test_the_note_is_the_same_when_the_read_of_the_record_is_refused(armed_remote, monkeypatch):
    class Down(Wire):
        def call(self, method, path, params=None):
            raise OSError("no route")

    monkeypatch.setattr(engine, "_client", lambda product, c=None: Down())
    row = engine.resolve("pve", "POST", QEMU)
    out = planner.plan(row, {"vmid": 10001, "archive": ARCHIVE}, "/nodes/pve1/qemu", config=armed_remote)
    assert _says(out) == [row.notes[0]["says"]]


def test_a_template_path_plan_still_carries_the_note(estate):
    row = engine.resolve("pve", "POST", QEMU)
    assert _says(planner.plan(row, {"archive": ARCHIVE}, config=estate.remote("pve"))) == [row.notes[0]["says"]]


def test_a_note_gates_nothing(armed_remote, monkeypatch):
    """Advice, not a verdict: with and without the note, the same answer to may-it-run."""
    monkeypatch.setattr(engine, "_client", lambda product, c=None: Wire())
    row = engine.resolve("pve", "POST", QEMU)
    a = planner.plan(row, {"vmid": 10001, "archive": ARCHIVE}, "/nodes/pve1/qemu", config=armed_remote)
    b = planner.plan(row, {"vmid": 10001, "archive": ARCHIVE, "unique": 1}, "/nodes/pve1/qemu",
                     config=armed_remote)
    assert a["allowed"] is True
    assert (a["allowed"], a["reason"], a["needs"]) == (b["allowed"], b["reason"], b["needs"])


# --- one reading: the plan and the receipt judge the same call the same way ----------------------
# Both read a boolean string through `bool_word`. `coerce_args` sends the vendor `unique=False` for
# `unique=n`. If the plan read `unique=n` as given, it would show no note. The guest would keep its
# identity with no word of it.

_SPELLINGS = [  # (unique, the note shows)
    ("n", True), ("f", True), (" N ", True), ("off", True), ("0", True), ("", True), ("no", True),
    ("false", True), (False, True), (0, True),
    ("y", False), ("t", False), ("1 ", False), (" TRUE", False), ("on", False), ("yes", False), ("true", False),
    ("1", False), (True, False), (1, False),
    (2, True), (-1, True), (1.0, True), ([1], True), ("0.0", True), ("maybe", True),   # cannot be told: shown
]


@pytest.mark.parametrize("unique,shown", _SPELLINGS)
def test_the_plan_and_the_receipt_read_unique_the_same_way(armed_remote, monkeypatch, unique, shown):
    w = Wire()
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    row = engine.resolve("pve", "POST", QEMU)
    args = {"vmid": 10001, "archive": ARCHIVE, "unique": unique}
    planned = "notes" in planner.plan(row, args, "/nodes/pve1/qemu", config=armed_remote)
    assert planned is shown
    try:
        engine.execute(row, args, config=armed_remote, path="/nodes/pve1/qemu")
    except ProximoError:
        # refused before the wire, and ONLY for a value nobody reads as a boolean (so a word
        # dropped from the vocabulary fails here)
        assert isinstance(unique, list) or (isinstance(unique, str) and arguments.bool_word(unique) is None)
        assert shown
        return
    executing = [r for r in _rows() if r["action"] == "execute" and r["outcome"] == "executing"]
    assert ("notes" in executing[0]["detail"]) is planned               # the receipt agrees with the plan
    sent = next(a for m, _, a in w.calls if m == "POST")
    if planned:      # every call the plan stayed quiet on sends the vendor a true unique
        return
    assert sent.get("unique") in (True, 1)


@pytest.mark.parametrize("archive,shown", [("0", True), ("false", True), ("-", True), (" ", False), ("", False)])
def test_archive_is_a_string_any_value_is_a_restore(armed_remote, monkeypatch, archive, shown):
    monkeypatch.setattr(engine, "_client", lambda product, c=None: Wire())
    out = planner.plan(engine.resolve("pve", "POST", QEMU), {"vmid": 10001, "archive": archive}, "/nodes/pve1/qemu",
                      config=armed_remote)
    assert ("notes" in out) is shown


def test_notes_come_back_in_authored_order(records):
    first, second = _line(given=["archive"], not_given=[], says="the first note says this"), \
        _line(given=["archive", "force"], not_given=[], says="the second note says this")
    lines = f"{first[:-1]}, {second[second.index('[') + 1:]}"
    row = records(**{"notes.toml": f"[note]\n{lines}\n"})[("pve", "POST", QEMU)]
    held = governance.notes_held(row, {"archive": ARCHIVE, "force": 1})
    assert [n["says"] for n in held] == ["the first note says this", "the second note says this"]


def test_every_given_name_must_be_there(records):
    """`given` is each name, not any: a two-name condition with one name given shows nothing."""
    line = _line(given=["archive", "force"], not_given=[])
    row = records(**{"notes.toml": f"[note]\n{line}\n"})[("pve", "POST", QEMU)]
    assert governance.notes_held(row, {"archive": ARCHIVE}) == []
    assert governance.notes_held(row, {"archive": ARCHIVE, "force": "1"}) == [{"says": _SAYS}]


# --- the receipt -----------------------------------------------------------------------------

def test_the_executing_row_carries_the_note_that_held(armed_remote, monkeypatch):
    monkeypatch.setattr(engine, "_client", lambda product, c=None: Wire())
    row = engine.resolve("pve", "POST", QEMU)
    engine.execute(row, {"vmid": 10001, "archive": ARCHIVE}, config=armed_remote, path="/nodes/pve1/qemu")
    executing = [r for r in _rows() if r["action"] == "execute" and r["outcome"] == "executing"]
    assert [r["detail"].get("notes") for r in executing] == [[row.notes[0]["says"]]]


def test_a_call_with_no_note_writes_no_key(armed_remote, monkeypatch):
    monkeypatch.setattr(engine, "_client", lambda product, c=None: Wire())
    row = engine.resolve("pve", "POST", QEMU)
    engine.execute(row, {"vmid": 10001, "archive": ARCHIVE, "unique": 1}, config=armed_remote,
                   path="/nodes/pve1/qemu")
    executing = [r for r in _rows() if r["action"] == "execute" and r["outcome"] == "executing"]
    assert len(executing) == 1 and "notes" not in executing[0]["detail"]


# --- the build ---------------------------------------------------------------------------------

_SAYS = "a sentence that says it"


def _line(addr="pve:POST /nodes/{node}/qemu", **fields):
    """One notes.toml line: the good note, with `fields` changed (a value of ... drops the key)."""
    note = {"given": ["archive"], "not_given": ["unique"], "says": _SAYS, **fields}
    body = ", ".join(f"{k} = {json.dumps(v)}" for k, v in note.items() if v is not ...)
    return f'"{addr}" = [{{ {body} }}]'


@pytest.mark.parametrize("line,words", [
    (_line("pve:POST /nodes/{node}/nowhere"), "matches no published path"),
    (_line("pve:GET /nodes/{node}/qemu"), "is not a mutation the door serves"),
    (_line("pve:POST /nodes/{node}/qemu/{vmid}/agent/exec"), "is not a mutation the door serves"),
    (_line(given=["nonesuch"]), "names nonesuch, which the path does not publish"),
    (_line(given=["unique"]), "names unique in both given and not_given"),
    (_line(not_given=...), "takes exactly given, not_given and says"),
    (_line(says="short"), "is without a says"),
    (_line(exists=False), "takes exactly given, not_given and says"),
    ('"pve:POST /nodes/{node}/qemu" = []', "is not a list of notes"),
    (_line(given="archive"), "given and not_given are lists of parameter names"),
    (_line(given=["archive", "archive"]), "names a parameter twice"),
    (_line("pve:PUT /nodes/{node}/qemu/{vmid}/config", given=["vmid"], not_given=[]),
     "names vmid, which the path binds"),
    (_line(says=" a sentence that says it"), "carries a says with space around it"),
    (f"{_line()[:-1]}, {_line()[_line().index('[') + 1:]}", "carries two notes with one condition"),
])
def test_the_build_refuses_a_note_that_would_do_nothing_or_mislead(records, line, words):
    with pytest.raises(ProximoError, match=f"notes.toml: .*{words}"):
        records(**{"notes.toml": f"[note]\n{line}\n"})


def _always(addr="pve:PUT /nodes/{node}/qemu/{vmid}/config", **fields):
    note = {"always": True, "says": _SAYS, **fields}
    body = ", ".join(f"{k} = {json.dumps(v)}" for k, v in note.items() if v is not ...)
    return f'"{addr}" = [{{ {body} }}]'


def test_a_note_that_says_always_is_on_for_every_call(records):
    """On for every call is written out, `always = true`, never left to an empty condition."""
    row = records(**{"notes.toml": f"[note]\n{_always()}\n"})[("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config")]
    assert governance.notes_held(row, {}) == [{"says": _SAYS}]
    assert governance.notes_held(row, {"memory": 512}) == [{"says": _SAYS}]
    assert row.notes[0]["always"] is True


@pytest.mark.parametrize("line,words", [
    (_line(given=[], not_given=[]), "has no condition; a note that holds for every call says `always = true`"),
    (_always(always=False), "says always but not `always = true`"),
    (_always(always="yes"), "says always but not `always = true`"),
    (_always(given=["memory"]), "takes exactly"),
    (_always(not_given=[]), "takes exactly"),
    (_always(says=...), "takes exactly"),
    (_always(says="short"), "is without a says"),
    (_always("pve:GET /nodes/{node}/qemu"), "is not a mutation the door serves"),
])
def test_the_build_refuses_an_always_note_that_is_not_written_out(records, line, words):
    with pytest.raises(ProximoError, match=f"notes.toml: .*{words}"):
        records(**{"notes.toml": f"[note]\n{line}\n"})


def test_two_always_notes_on_one_path_are_refused(records):
    one = _always()
    two = f"{one[:-1]}, {one[one.index('[') + 1:]}"
    with pytest.raises(ProximoError, match="notes.toml: .*carries two notes with one condition"):
        records(**{"notes.toml": f"[note]\n{two}\n"})


def test_an_always_note_beside_a_conditional_one_is_allowed(records):
    one, two = _always(), _line("pve:PUT /nodes/{node}/qemu/{vmid}/config", given=["memory"], not_given=[])
    row = records(**{"notes.toml": f"[note]\n{one[:-1]}, {two[two.index('[') + 1:]}\n"})[
        ("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config")]
    assert len(governance.notes_held(row, {"memory": 1})) == 2 and len(governance.notes_held(row, {})) == 1


def test_no_record_no_notes(records):
    table = records(**{"notes.toml": None})
    assert not any(r.notes for r in table.values())


def test_the_builds_notes_load_and_ride_the_row(records):
    line = _line("pve:PUT /nodes/{node}/qemu/{vmid}/config", given=["memory"], not_given=[])
    table = records(**{"notes.toml": f"[note]\n{line}\n"})
    row = table[("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config")]
    assert row.notes == ({"given": ("memory",), "not_given": (), "says": _SAYS},)


# --- the loader: no note the build would not write ---------------------------------------------

def _shipped():
    import gzip
    return json.loads(gzip.decompress(bj.OUT.read_bytes()))


def _restore(rows):
    return next(r for r in rows if (r["product"], r["method"], r["path"]) == ("pve", "POST", QEMU))


@pytest.mark.parametrize("damage", [
    lambda r: r.update(notes=None),                                                   # not a list
    lambda r: r["notes"][0].update(exists=False),                                     # a key no note has
    lambda r: r["notes"][0].update(given=["nonesuch"]),                               # an unpublished name
    lambda r: r["notes"][0].update(says=7),                                           # not a sentence
    lambda r: r["notes"][0].update(given=[], not_given=[]),                           # no condition, not always
    lambda r: r["notes"][0].update(always=True),                                      # both shapes at once
    lambda r: r["notes"][0].update(not_given=["archive"]),                            # a name on both sides
    lambda r: r["notes"][0].update(says=" " + r["notes"][0]["says"]),                  # padded: never built
    lambda r: r["notes"][0].update(given=["node"]),                                   # a name the path binds
    lambda r: r["notes"].append(dict(r["notes"][0])),                                 # two notes, one condition
])
def test_a_note_the_build_would_not_write_refuses_every_path(monkeypatch, damage):
    from conftest import _clear_data_caches
    from test_what_ships_is_what_the_records_build import _serve

    doc = _shipped()
    damage(_restore(doc["rows"]))
    _serve(monkeypatch, doc)
    try:
        with pytest.raises(ProximoError, match="proximo.json.gz"):
            engine.resolve("pve", "GET", "/version")
    finally:
        monkeypatch.undo()
        _clear_data_caches()


def test_a_note_on_a_read_refuses_every_path(monkeypatch):
    from conftest import _clear_data_caches
    from test_what_ships_is_what_the_records_build import _serve

    doc = _shipped()
    read = next(r for r in doc["rows"] if (r["product"], r["method"], r["path"]) == ("pve", "GET", QEMU))
    read["notes"] = [dict(_restore(doc["rows"])["notes"][0], given=[], not_given=["full"])]
    _serve(monkeypatch, doc)
    try:
        with pytest.raises(ProximoError, match="carries a note"):
            engine.resolve("pve", "GET", "/version")
    finally:
        monkeypatch.undo()
        _clear_data_caches()
