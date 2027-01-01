"""A ledger row says what it is about in one of two fields: `path` for a call, `part` for a part of Proximo.

A row from before these fields holds `target`. Such a row is not changed (its hash covers the name), and
`ledger.subject` reads it.
"""
from __future__ import annotations

import json

import pytest

from proximo.core import ledger as L
from proximo.core.ledger import Ledger


def _rows(path) -> list[dict]:
    return [json.loads(x) for x in open(path, encoding="utf-8") if x.strip()]


def _write_as_before(path, bodies: list[dict]) -> None:
    """An unkeyed ledger as Proximo wrote it before `path` and `part`: each row holds `target`."""
    prev, out = L.GENESIS_HASH, []
    for body in bodies:
        h = L._hash(body, prev, None)
        out.append({**body, "prev_hash": prev, "entry_hash": h})
        prev = h
    path.write_text("".join(json.dumps(r) + "\n" for r in out), encoding="utf-8")


def _before(action: str, subject: str) -> dict:
    return {"ts": "2026-06-01T00:00:00+00:00", "action": action, "target": subject, "mutation": False,
            "outcome": "ok", "detail": {}}


def test_a_row_holds_a_path_or_a_part_and_never_the_old_field(tmp_path):
    led = Ledger(str(tmp_path / "audit.log"))
    led.record("execute", path="/nodes/pve1/qemu/101/status/stop", change=True)
    led.record("door_start", part=L.door_part("stdio"))
    call, door = _rows(tmp_path / "audit.log")
    assert call["path"] == "/nodes/pve1/qemu/101/status/stop" and "part" not in call and "target" not in call
    assert door["part"] == "door/mcp-stdio" and "path" not in door and "target" not in door


@pytest.mark.parametrize("given", [{}, {"path": "/x", "part": "ledger"}])
def test_a_row_with_both_or_with_neither_is_not_written(tmp_path, given):
    led = Ledger(str(tmp_path / "audit.log"))
    with pytest.raises(ValueError, match="give exactly one"):
        led.record("execute", **given)
    assert not (tmp_path / "audit.log").exists()


def test_each_door_has_one_name_in_a_row():
    assert [L.door_part(n) for n in ("stdio", "http", "a2a", "mcp-http", " HTTP ")] == [
        "door/mcp-stdio", "door/rest", "door/a2a", "door/mcp-http", "door/rest"]


@pytest.mark.parametrize("subject,want", [
    ("/nodes/pve1/qemu/101/config", ("/nodes/pve1/qemu/101/config", None)),
    ("pve:POST /nodes/pve1/qemu/101/snapshot", ("pve:POST /nodes/pve1/qemu/101/snapshot", None)),
    ("face/stdio", (None, "door/mcp-stdio")),          # a door has the name that a row of today has
    ("face/http", (None, "door/rest")),
    ("face/a2a", (None, "door/a2a")),
    ("ledger", (None, "ledger")),
    ("ticket", (None, "ticket")),
    ("memory where", (None, "memory")),                # the verb is in `detail.verb`
])
def test_a_row_from_before_is_read_as_a_path_or_as_a_part(subject, want):
    assert L.subject(_before("x", subject)) == want


@pytest.mark.parametrize("action,subject,want", [
    ("http_rejected", "proximo_read", "door/rest"),
    ("http_rejected", "<none>", "door/rest"),
    ("http_rejected", "/not/a/tool", "door/rest"),      # the name of a tool, never a path
    ("a2a_rejected", "nosuch_tool", "door/a2a"),
])
def test_a_rejected_call_from_before_names_its_door_in_part(action, subject, want):
    """Release 0.59.0 wrote the name of the tool in `target`, and the door was in the action."""
    assert L.subject(_before(action, subject)) == (None, want)


def test_a_row_with_no_such_field_is_about_nothing():
    assert L.subject({"action": "x"}) == (None, None) and L.subject({"target": 5}) == (None, None)


def test_a_ledger_from_before_still_verifies_and_is_not_changed_by_a_read(tmp_path):
    log = tmp_path / "audit.log"
    _write_as_before(log, [_before("door_start", "face/stdio"), _before("execute", "/version"),
                           _before("execute", "/nodes/pve1/status")])
    bytes_before = log.read_bytes()
    assert L.verify_chain(str(log), None).ok is True
    read = L.read_entries(limit=10, file=str(log))
    assert log.read_bytes() == bytes_before
    assert [(r.get("path"), r.get("part")) for r in read["entries"]] == [
        ("/nodes/pve1/status", None), ("/version", None), (None, "door/mcp-stdio")]
    assert not any("target" in r for r in read["entries"])


def test_a_ledger_with_rows_from_before_and_new_rows_verifies_as_one_chain(tmp_path):
    log = tmp_path / "audit.log"
    _write_as_before(log, [_before("door_start", "face/stdio"), _before("execute", "/version")])
    led = Ledger(str(log))
    led.record("execute", path="/version")
    led.record("door_end", part=L.door_part("stdio"))
    rows = _rows(log)
    assert ["target" in r for r in rows] == [True, True, False, False]
    verdict = L.verify_chain(str(log), None)
    assert verdict.ok is True and verdict.entries == 4
    by_path = L.read_entries(limit=10, path="/version", file=str(log))
    assert by_path["matched"] == 2 and by_path["total"] == 4                    # one old row, one new row
    by_part = L.read_entries(limit=10, part="door/mcp-stdio", file=str(log))
    assert by_part["matched"] == 2                                             # the old row says `face/stdio`
    with pytest.raises(L.ProximoError) as refused:                             # an old name is not a filter
        L.read_entries(limit=10, part="face/stdio", file=str(log))
    assert str(refused.value) == "`face/stdio` is the old name of a part. The name is now `door/mcp-stdio`."


def test_a_changed_field_name_in_a_row_from_before_breaks_the_chain(tmp_path):
    """The reason a row from before is never rewritten: its hash covers the name `target`."""
    log = tmp_path / "audit.log"
    _write_as_before(log, [_before("execute", "/version"), _before("execute", "/nodes")])
    rows = _rows(log)
    rows[0]["path"] = rows[0].pop("target")
    log.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    assert L.verify_chain(str(log), None).ok is False


def test_the_shell_door_filters_rows_by_path_and_by_part(tmp_path, monkeypatch, capsys):
    from proximo.doors import shell
    assert shell._ledger_args(["entries", "--path", "/version", "--part", "ledger"]) == (
        "entries", {"path": "/version", "part": "ledger"})
    assert shell._ledger_args(["entries", "--target", "/version"]) is None      # the flag from before is refused
    log = tmp_path / "audit.log"
    led = Ledger(str(log))
    led.record("execute", path="/version")
    led.record("door_start", part=L.door_part("stdio"))
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(log))
    assert shell.ledger_main(["entries", "--part", "door/mcp-stdio"]) == shell.EXIT_OK
    out = json.loads(capsys.readouterr().out)
    assert out["matched"] == 1 and out["entries"][0]["part"] == "door/mcp-stdio"
