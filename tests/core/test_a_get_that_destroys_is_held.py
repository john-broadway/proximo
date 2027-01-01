"""Proxmox publishes one GET that destroys, and Proximo takes a GET for a read: no plan, no arm, no capture.

PBS, `GET /tape/media/destroy`: "Destroy media (completely remove from database)", with the privilege
`Tape.Write`. The sweep of 0.60.0 found it (2027-01-01). It is held: each door refuses it with the sentence,
before the wire, by path and by words.
"""
import pytest

from proximo.core import engine, governance, tools
from proximo.errors import ProximoError

DESTROY = ("pbs", "GET", "/tape/media/destroy")


def _never(*a, **kw):
    raise AssertionError("the wire was reached")


def test_the_get_that_destroys_is_held_with_a_sentence():
    row = governance.table()[DESTROY]
    assert row.access == "read" and row.held and "destroys" in row.held
    verdict = governance.govern(row, config=None)
    assert not verdict.allowed and verdict.needs == "held" and row.held in verdict.reason


def test_a_read_of_it_is_refused_before_the_wire(estate, monkeypatch):
    monkeypatch.setattr(engine, "_client", _never)
    with pytest.raises(ProximoError, match="is held"):
        tools.read(estate.remote("pbs"), "/tape/media/destroy", {"uuid": "a"})


def test_words_do_not_reach_it(estate, monkeypatch):
    """The fake counts its calls. A fake that only raises proves nothing here: the engine turns what a client
    raises into a `ProximoError`, and the test passed on the code before (the lens of 86937b3a)."""
    calls = []

    class Counted:
        def call(self, method, path, params=None, **kw):
            calls.append((method, path))
            return {"ok": 1}

    monkeypatch.setattr(engine, "_client", lambda product, c=None: Counted())
    with pytest.raises(ProximoError, match="asks to DELETE"):
        tools.read(estate.remote("pbs"), "destroy tape media")
    assert calls == []


def test_the_control_a_held_line_stands_before_the_verdict_of_a_read(monkeypatch):
    """Without the held sentence the same row passes as a read: the order in `govern` is what refuses it."""
    import dataclasses
    row = dataclasses.replace(governance.table()[DESTROY], held=None)
    assert governance.govern(row, config=None).allowed


def test_no_other_open_get_publishes_the_words_of_this_one():
    """The table of the four products, today: no other GET that Proximo serves says `destroy` of itself or needs
    a `.Write` privilege. A new one in a later tree fails here and gets a judgement."""
    def privileges(o):
        if isinstance(o, dict):
            for k, v in o.items():
                yield from ((p for p in v if isinstance(p, str)) if k == "privs" and isinstance(v, list)
                            else privileges(v))
        elif isinstance(o, list):
            for v in o:
                yield from privileges(v)
    odd = sorted(r.key for r in governance.table().values()
                 if r.method == "GET" and not r.held and not r.excluded and not r.gate
                 and ("destroy" in (r.description or "").lower()
                      or any(p.endswith(".Write") for p in privileges(r.permissions))))
    assert odd == []


def test_a_held_read_is_never_the_read_before_a_change():
    """`_read_back` sends the twin of a change without `govern`. No change has a held read as its twin today, and
    the two places that pick the twin refuse one (the lens of 86937b3a)."""
    import dataclasses

    from proximo.core import target_state
    table = governance.table()
    assert [r.key for r in table.values() if r.held and r.method == "GET"
            and any(o.twin == r.path or o.state == r.path for o in table.values() if o.product == r.product)] == []
    change = table[("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config")]
    twin_key = ("pve", "GET", change.twin)
    held = dataclasses.replace(table[twin_key], held="held for the test")

    class Planted(dict):
        def __getitem__(self, key):
            return held if key == twin_key else table[key]

    import unittest.mock
    with unittest.mock.patch.object(governance, "table", lambda: Planted()):
        assert target_state._read_back_twin(change, None, False) is None
        found, _path, _action, why = target_state._read_of(change)
        assert found is None and "is held" in why


def test_a_change_with_a_held_read_takes_no_capture(monkeypatch):
    """The third place that picks the read of a change (the second lens on the sweep fixes): with a held twin the
    change said `captured` and wrote an empty capture. It says why there is none."""
    import dataclasses
    import unittest.mock

    from proximo.core import change
    table = governance.table()
    row = table[("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config")]
    twin_key = ("pve", "GET", row.twin)
    held = dataclasses.replace(table[twin_key], held="held for the test")

    class Planted(dict):
        def __getitem__(self, key):
            return held if key == twin_key else table[key]

    class Call:
        args: dict = {}
        path = "/nodes/n/qemu/100/config"

        def write(self, *a, **k):
            raise AssertionError("a capture was written")

    call = Call()
    call.row = row
    monkeypatch.setattr(change.gates, "undo_enabled", lambda: True)
    with unittest.mock.patch.object(governance, "table", lambda: Planted()):
        out = change._take_undo_before(call, "intent", None, None, False, {"before": {}}, None)
    assert out["captured"] is False and "is held" in out["why"]
