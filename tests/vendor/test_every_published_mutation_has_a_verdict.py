"""The arena: every published mutation has a verdict, and the guard sees its own failure.

A mutating path the vendor publishes is one of these, and nothing else:

- OPEN to an armed operator;
- HELD: refused with its own sentence;
- GATED;
- EXCLUDED.
"""
from __future__ import annotations

import pathlib
import sys

import pytest

from proximo.core import engine, envelope, governance, ledger_row, planner
from proximo.core.row import MUTATE, NO_RULE
from proximo.errors import ProximoError
from test_a_record_that_does_not_parse_refuses_the_build import (  # one loader for the record, the build's
    HELD_RECORD,
    bj,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

#: The held lines:
#: - 17 paths of a login or a console ticket (a session credential usable OUTSIDE the door, or the check
#:   or the end of one);
#: - the PVE `execute` batch call, whose inner calls never pass through resolve or forbid;
#: - 2 paths whose ANSWER is a secret set for someone who is not the caller. One is PDM's auto-install
#:   answer file with a root password in it. The other is PVE's internal-use node add, which answers the
#:   corosync authkey.
#:
#: A line added or withdrawn moves this pin on purpose.
EXACT_HELD = 20


def _mutations():
    """Every mutation the engine may open: ungated, or gated on an opt-in lane (the guest agent,
    the container and node shell). A tunnel, or a gated row with no lane, is refused before a held
    line is read. So a line on one is inert, and the record refuses it."""
    return [r for r in governance.table().values()
            if not r.excluded and r.access == MUTATE
            and (not r.gate or r.lane is not None)]


def test_every_published_mutation_is_open_held_gated_or_excluded(armed):
    """An armed operator meets no refusal of the record on a mutation that is not held: `govern` on the
    published path is allowed, or names `held` or the opt-in lane of the path."""
    for r in _mutations():
        v = governance.govern(r, config=armed(r.product))
        want = "held" if r.held else r.lane if r.gate else None
        assert (v.allowed, v.needs) == (want is None, want), (r.key, v)


def test_the_held_record_is_exact_and_names_only_live_mutations():
    held = [r for r in _mutations() if r.held]
    assert len(held) == EXACT_HELD, f"{len(held)} held, the pin says {EXACT_HELD}"
    # every held line reached a row: the mutations, and the one GET that destroys
    reads = sorted(r.key for r in governance.table().values() if r.held and r.access == "read")
    assert reads == ["pbs:GET /tape/media/destroy"]
    assert len(bj.held(HELD_RECORD.read_text())) == EXACT_HELD + len(reads)
    for r in held:
        assert len(r.held.split()) >= 4 and r.held[-1] not in ",(", r.key


@pytest.fixture
def armed(monkeypatch, estate):
    """Each remote reads armed. The value gives the Remote of a product (`lab/<product>`)."""
    from proximo.vendor import arm as ag
    monkeypatch.setattr(ag, "arm_state", lambda config: ag.ArmGateState(True, True, None))
    return estate.remote


def test_a_held_path_is_refused_before_arm_with_its_own_sentence(armed):
    row = engine.resolve("pve", "POST", "/nodes/{node}/execute")
    v = governance.govern(row, config=armed("pve"))
    assert not v.allowed and v.needs == "held"
    assert row.held and row.held in v.reason


def test_the_control_without_its_held_line_the_path_is_open(armed, monkeypatch, records):
    """The held line is load-bearing: drop it and an armed operator can run the same path."""
    real = bj.held(HELD_RECORD.read_text())
    stripped = {k: v for k, v in real.items() if k != "pve:POST /nodes/{node}/execute"}
    monkeypatch.setattr(bj, "held", lambda _text: stripped)
    records()
    v = governance.govern(engine.resolve("pve", "POST", "/nodes/{node}/execute"), config=armed("pve"))
    assert v.allowed and v.needs is None


@pytest.mark.parametrize("body,match", [
    ('[tier]\n"pve:POST /nodes/{node}/execute" = "destructive"\n', "the \\[held\\] table and nothing else"),
    ('[held]\n"pve:POST /nodes/{node}/execute" = { tier = "destructive", why = "a held line with a tier" }\n',
     "takes exactly why"),
    ('[held]\n"pve:POST /nodes/{node}/execute" = { why = "   " }\n', "without a why"),
    ('[held]\n"pve:POST /nodes/{node}/execute" = "destructive"\n', "takes exactly why"),
])
def test_a_held_line_that_is_not_a_sentence_refuses_the_record(records, body, match):
    with pytest.raises(ProximoError, match=match):
        records(**{"held.toml": body})


def test_a_held_line_for_a_path_the_door_never_serves_is_refused_at_load(monkeypatch, records):
    tunnel = "pve:GET /nodes/{node}/vncwebsocket"
    bogus = {**bj.held(HELD_RECORD.read_text()), tunnel: "a held tunnel, which the engine never serves"}
    monkeypatch.setattr(bj, "held", lambda _text: bogus)
    with pytest.raises(ProximoError, match="vncwebsocket"):
        records()


def test_a_plan_of_a_held_path_reads_no_live_state(armed):
    """The plan of a held login path does not look for a credential to read its GET twin.
    The plan's answer is the sentence; nothing is dialled for a call that will not run."""
    out = planner.plan(engine.resolve("pve", "POST", "/access/ticket"), {}, path="/access/ticket", config=armed("pve"))
    assert out["needs"] == "held" and "current" not in out


@pytest.mark.parametrize("product,method,path,field", [
    ("pve", "POST", "/access/users/{userid}/token/{tokenid}", "value"),
    ("pve", "PUT", "/access/users/{userid}/token/{tokenid}", "value"),       # regenerate
    ("pbs", "PUT", "/access/users/{userid}/token/{token-name}", "secret"),
    ("pdm", "POST", "/auto-install/tokens", "secret"),
    ("pdm", "POST", "/access/tfa/{userid}", "recovery"),
    ("pbs", "POST", "/access/tfa/{userid}", "recovery"),
    ("pve", "POST", "/storage", "encryption-key"),
])
def test_a_token_mint_answers_its_secret_once_labelled_as_a_credential(product, method, path, field):
    """A mutation whose ANSWER carries a one-time secret its read twin never shows. Its
    own line governs the answer: served whole to the caller who asked, labelled, and `ledgered`
    fingerprints the whole answer so no receipt ever holds it."""
    row = engine.resolve(product, method, path)
    assert row.secret[4]            # the own line's bearer rides on the row
    out = envelope._envelope(row, row.path, {"id": "t", field: "SECRET-VALUE-1"})
    assert out["data"][field] == "SECRET-VALUE-1" and out["bearer_credential"]
    assert "SECRET-VALUE-1" not in repr(ledger_row.ledgered({"id": "t", field: "SECRET-VALUE-1"},
                                                          rule=row.secret))


def test_a_create_that_mints_and_echoes_serves_the_mint_and_withholds_the_echo():
    """The prepared answer file MINTS its installer token: the caller never held that secret. It
    echoes the hashed root password and the subscription key that the caller sent."""
    row = engine.resolve("pdm", "POST", "/auto-install/prepared")
    out = envelope._envelope(row, row.path, {"id": "p", "token": {"secret": "S1"}, "root-password-hashed": "H1",
                                           "subscription-key": "K1"})
    assert out["data"]["token"]["secret"] == "S1" and out["bearer_credential"]
    assert out["withheld"] == ["root-password-hashed", "subscription-key"] and "H1" not in repr(out)


def test_the_control_a_mutation_without_its_own_line_answers_by_its_read_twin():
    """`PUT /config/notes` has no line of its own and no read line: the answer passes whole, and
    the row carries the read twin's rule, which is no rule."""
    row = engine.resolve("pdm", "PUT", "/config/notes")
    assert row.secret == NO_RULE == engine.resolve("pdm", "GET", "/config/notes").secret
    assert envelope._envelope(row, row.path, {"notes": "hello"})["data"] == {"notes": "hello"}


def test_the_committed_arena_inventory_is_the_generators_output():
    """docs/arena.md is GENERATED (scripts/arena.py); a reviewer reads the inventory, never a claim.
    A stale copy is a red test, not a silent number."""
    import arena
    committed = (REPO_ROOT / "docs" / "arena.md").read_text()
    assert committed == arena.render(), "docs/arena.md is stale: python scripts/arena.py > docs/arena.md"
