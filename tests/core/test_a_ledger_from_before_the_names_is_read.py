"""A ledger that release 0.59.0 wrote is read by its old names, and it is never changed.

`tests/data/ledger_0_59_0.jsonl` is the bytes that the writer of release 0.59.0 wrote: old-name rows.
A row there has `target`, `mutation`, `principal.face`, `detail.governed_as`, and an old-name action
(`core.execute`, `session_start`, `audit_anchor`, `http_rejected`). The hash of a row covers those names,
so the row stays as it is. Each reader gives the name that Proximo writes now.

How the fixture was made: a checkout of the tag of release 0.59.0, and its own writer.
`proximo.core.engine.ledger.AuditLedger(path).record(action, target=..., mutation=..., detail=...)` wrote
each row, with the arguments that the engine and the doors of that release gave it. The proposal of the
refused call has the id and the binding of that release's `gates.consent_id` and `gates.consent_binding`.
The ledger has no key, so that the tests keep no key file. A test that needs a keyed ledger signs the
same bodies with a key of its own (`_keyed_as_before`).
"""
from __future__ import annotations

import importlib.util
import json
import shutil
from pathlib import Path

import pytest

from proximo.core import ledger as L
from proximo.core.ledger import Ledger, LedgerConfig
from proximo.core.ledger_open import open_ledger
from proximo.doors import shell as shell
from proximo.estate import reach

ROOT = Path(__file__).resolve().parent.parent.parent
BEFORE = ROOT / "tests" / "data" / "ledger_0_59_0.jsonl"
CONFIG = "/nodes/pve1/qemu/100/config"
PUBLISHED = "/nodes/{node}/qemu/{vmid}/config"


def _script_verifies(path) -> bool:
    """The answer of `scripts/verify_ledger.py`, the checker that needs no Proximo, for an unkeyed ledger."""
    spec = importlib.util.spec_from_file_location("verify_ledger", ROOT / "scripts" / "verify_ledger.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.verify(Path(path).read_text(encoding="utf-8").splitlines(), None, None)[0]


def _rows(path) -> list[dict]:
    return [json.loads(x) for x in Path(path).read_text(encoding="utf-8").splitlines() if x.strip()]


@pytest.fixture
def log(tmp_path, monkeypatch):
    """A copy of the ledger of 0.59.0, as the ledger of this Proximo."""
    path = tmp_path / "audit.log"
    shutil.copy(BEFORE, path)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(path))
    return path


def _append_now(path) -> None:
    """Rows that this Proximo writes, after the rows from before, in the same chain."""
    led = Ledger(str(path))
    who = {"id": "agent-b", "via": "spawn", "door": "rest"}
    led.record("door_start", part=L.door_part("http"), detail={"door": "http"})
    led.record("refuse", path=CONFIG, method="PUT", published_path=PUBLISHED, change=True, outcome="refused",
               detail={"reason": "needs consent"}, site="home", remote="main", principal=who)
    led.record("execute", path="/version", method="GET", published_path="/version", site="home",
               remote="main", principal=who)
    led.record("call_rejected", part=L.door_part("http"), outcome="rejected", detail={"reason": "unknown tool"})
    led.record("ledger_anchor", part="ledger", detail={"rearmed": False})


def test_the_fixture_is_in_the_old_form():
    """The guard on this file: when the fixture has a name of today, each test below proves nothing."""
    rows = _rows(BEFORE)
    assert {r["action"] for r in rows} == {
        "session_start", "session_end", "core.reach_grant", "core.execute", "core.refuse", "core.undo_point",
        "core.error", "core.task", "http_rejected", "a2a_rejected", "audit_anchor"}
    for row in rows:
        assert "target" in row and "mutation" in row
        assert not {"path", "part", "change", "method", "published_path", "site", "remote"} & set(row)
    assert {r["principal"]["face"] for r in rows if "principal" in r} == {"stdio"}


def test_a_ledger_from_before_verifies_and_new_rows_go_on_the_same_chain(log):
    before = log.read_bytes()
    assert L.verify_chain(str(log), None).ok is True
    _append_now(log)
    after = L.verify_chain(str(log), None)
    assert after.ok is True and after.entries == 20
    assert log.read_bytes().startswith(before)                 # no row from before is written again


def test_the_script_that_stands_alone_verifies_the_two_forms_in_one_chain(log):
    _append_now(log)
    assert _script_verifies(log) is True


@pytest.mark.parametrize(("action", "before", "now"), [
    ("execute", 5, 1), ("refuse", 1, 1), ("error", 1, 0), ("undo_point", 1, 0), ("task", 1, 0),
    ("door_start", 1, 1), ("door_end", 1, 0), ("call_rejected", 2, 1), ("ledger_anchor", 1, 1),
    ("reach_grant", 1, 0)])
def test_a_name_of_today_finds_the_rows_of_the_two_forms(log, action, before, now):
    assert L.read_entries(limit=100, action=action)["matched"] == before
    _append_now(log)
    found = L.read_entries(limit=100, action=action)
    assert found["matched"] == before + now
    assert {e["action"] for e in found["entries"]} == {action}


@pytest.mark.parametrize(("old", "now"), [("core.execute", "execute"), ("session_start", "door_start"),
                                          ("audit_anchor", "ledger_anchor"), ("http_rejected", "call_rejected")])
def test_an_old_name_as_a_filter_is_refused_and_the_refusal_gives_the_name(log, old, now):
    """One name, one meaning. An old name that finds no row would read as "that did not occur"."""
    from proximo.errors import ProximoError
    with pytest.raises(ProximoError) as refused:
        L.read_entries(limit=100, action=old)
    assert str(refused.value) == f"`{old}` is the old name of an action. The name is now `{now}`."


def test_changes_only_finds_the_rows_of_the_two_forms(log):
    before = L.read_entries(limit=100, changes_only=True)
    assert before["matched"] == 8 and all(e["change"] is True for e in before["entries"])
    _append_now(log)
    after = L.read_entries(limit=100, changes_only=True)
    assert after["matched"] == 9
    assert all("mutation" not in e for e in after["entries"])


def test_a_row_from_before_is_shown_with_the_fields_of_today(log):
    newest_first = L.read_entries(limit=100)["entries"]
    refused = next(e for e in newest_first if e["action"] == "refuse")
    assert refused["path"] == CONFIG and refused["change"] is True
    assert refused["principal"] == {"id": "agent-a", "via": "spawn", "door": "stdio"}
    door = next(e for e in newest_first if e["action"] == "door_start")
    assert door["part"] == "door/mcp-stdio" and "path" not in door
    rejected = {e["part"] for e in newest_first if e["action"] == "call_rejected"}
    assert rejected == {"door/rest", "door/a2a"}                # the door, where the row holds the tool


@pytest.mark.parametrize(("part", "before", "now"), [
    ("door/mcp-stdio", 2, 0), ("door/rest", 1, 2), ("door/a2a", 1, 0), ("ledger", 1, 1), ("reach", 1, 0)])
def test_a_part_of_today_finds_the_rows_of_the_two_forms(log, part, before, now):
    assert L.read_entries(limit=100, part=part)["matched"] == before
    _append_now(log)
    assert L.read_entries(limit=100, part=part)["matched"] == before + now


def test_each_reader_of_a_row_reads_the_old_names():
    rows = _rows(BEFORE)
    refused = next(r for r in rows if r["action"] == "core.refuse")
    assert L.action_of(refused) == "refuse"
    assert L.changes(refused) is True and L.changes(rows[0]) is False
    assert L.published(refused) == ("PUT", PUBLISHED)
    assert L.asked_by(refused) == {"id": "agent-a", "via": "spawn", "door": "stdio"}
    assert L.asked_by(rows[0]) is None
    assert L.published(rows[0]) == (None, None)                 # a row about a door has no method


def test_each_reader_of_a_row_reads_the_names_of_today(tmp_path):
    path = tmp_path / "audit.log"
    _append_now(path)
    refused = next(r for r in _rows(path) if r["action"] == "refuse")
    assert not {"target", "mutation"} & set(refused) and "governed_as" not in refused["detail"]
    assert L.action_of(refused) == "refuse" and L.changes(refused) is True
    assert L.published(refused) == ("PUT", PUBLISHED)
    assert L.asked_by(refused) == {"id": "agent-b", "via": "spawn", "door": "rest"}


def test_a_call_in_flight_and_a_call_not_known_are_found_in_rows_from_before():
    rows = _rows(BEFORE)
    open_calls = L.in_flight(rows)
    # `i-done` ended. `i-lost` ended with an error. The task row of `i-open` does not end its call.
    assert [r["detail"]["intent"] for r in open_calls] == ["i-open"]
    assert L.not_known(rows) == [{"intent": "i-lost", "method": "PUT", "published_path": PUBLISHED, "path": CONFIG,
                                  "ts": next(r["ts"] for r in rows if r["action"] == "core.error")}]


def test_a_grant_row_from_before_is_the_baseline_of_its_door(log):
    b = reach.baseline(LedgerConfig.from_environment())
    assert list(b.doors) == ["mcp-stdio"] and b.any_reach is True      # the row says `stdio`: the same door


def test_no_row_follows_a_sealing_rotate_row_that_has_the_old_name(tmp_path):
    prev, out = L.GENESIS_HASH, []
    for body in ({"ts": "t", "action": "audit_rotate", "target": "ledger", "mutation": False, "outcome": "ok",
                  "detail": {"sealed": True}},
                 {"ts": "t", "action": "core.execute", "target": "/version", "mutation": False, "outcome": "ok",
                  "detail": {}}):
        h = L._hash(body, prev, None)
        out.append({**body, "prev_hash": prev, "entry_hash": h})
        prev = h
    path = tmp_path / "sealed.log"
    path.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in out), encoding="utf-8")
    v = L.verify_chain(str(path), None)
    assert v.ok is False and v.broken_at == 2
    assert _script_verifies(path) is False


def test_a_proposal_from_before_is_shown_with_the_names_of_today(log, capsys):
    """`consent show` reads a refused call that 0.59.0 wrote. Its proposal has `plane`, `published` and
    `called`. The answer has the names of today, and the id and the binding are those of the row."""
    proposed = next(r for r in _rows(BEFORE) if r["action"] == "core.refuse")["detail"]["proposed"]
    assert {"plane", "published", "called"} <= set(proposed)
    assert shell.main(["consent", "show", proposed["consent_id"][:16]]) == shell.EXIT_OK
    shown = json.loads(capsys.readouterr().out)
    assert (shown["product"], shown["method"], shown["published_path"], shown["path"]) == (
        "pve", "PUT", PUBLISHED, CONFIG)
    assert shown["consent_id"] == proposed["consent_id"]
    assert shown["reproduces_id"] is True and shown["binding_verified"] is True
    assert not {"plane", "published", "called", "address"} & set(shown)


@pytest.fixture
def sink(tmp_path, monkeypatch):
    """A file sink for the head of the ledger, with a publish at each write."""
    for name, value in (("SINK", "file"), ("FILE_PATH", str(tmp_path / "offbox" / "head.json")), ("INTERVAL", "0")):
        monkeypatch.setenv(f"PROXIMO_LEDGER_ANCHOR_{name}", value)
    (tmp_path / "offbox").mkdir()
    return tmp_path / "offbox" / "head.json"


def _keyed_as_before(path) -> None:
    """The rows of the ledger of 0.59.0, each with its own body, signed with the key of this ledger.
    A real ledger of 0.59.0 is keyed; the fixture is not, so that the tests keep no key file."""
    key = L.load_or_create_key(str(path.parent / "audit.key"))
    prev, out = L.GENESIS_HASH, []
    for row in _rows(BEFORE):
        body = {k: v for k, v in row.items() if k not in L._CHAIN_FIELDS}
        h = L._hash(body, prev, key)
        out.append({**body, "prev_hash": prev, "entry_hash": h, "alg": L._KEY_ALG})
        prev = h
    path.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in out), encoding="utf-8")


def test_a_ledger_that_was_anchored_before_does_not_publish_a_first_pin_again(tmp_path, monkeypatch, sink):
    """The ledger of 0.59.0 holds an `audit_anchor` row and the pin is gone. That is a pin that was
    removed: a write must not publish a new one, which would make a cut ledger look whole."""
    path = tmp_path / "audit.log"
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(path))
    _keyed_as_before(path)
    led = open_ledger(LedgerConfig.from_environment())
    assert led.verify().ok is True and led.verify().entries == 15          # the same ledger: it was not rotated
    led.record("execute", path="/version", method="GET")
    assert not sink.exists()
    assert [L.action_of(r) for r in _rows(path)].count("ledger_anchor") == 1


def test_a_ledger_that_was_never_anchored_publishes_its_first_pin(tmp_path, monkeypatch, sink):
    """The control of the test before: with no anchor row in the ledger, the same write publishes."""
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    open_ledger(LedgerConfig.from_environment()).record("execute", path="/version", method="GET")
    assert sink.exists()


def test_a_capture_from_before_is_known_as_a_capture(log, estate):
    """The row has the action `core.undo_point`. It is read as a capture. It is refused for the reason
    that is true: it names no remote. It is not refused as a row that is not a capture."""
    from proximo.core import undo
    from proximo.errors import ProximoError
    row = next(r for r in _rows(BEFORE) if r["action"] == "core.undo_point")
    with pytest.raises(ProximoError) as refused:
        undo.restore(row["entry_hash"][:12], config=estate.remote("pve"))
    assert "was made before this Proximo had sites" in str(refused.value)
    assert "is not a capture" not in str(refused.value)
