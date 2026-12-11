"""A second adversarial review. Tests that KILL the surviving mutants (plain), and tests that
state a finding as the behaviour it should have (xfail strict: they flip to a failure the day the
finding is fixed, so the marker must then be removed)."""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass

import pytest

from proximo.core.doors import mcp as door
from proximo.core.engine import engine
from proximo.core.engine.errors import ProximoError
from proximo.core.vendor import wire


@dataclass(frozen=True)
class _Cfg(wire.Plane):
    audit_log_path: str = ""
    audit_key_path: str | None = None


class _Body:
    def __init__(self, body):
        self.body = body

    def call(self, method, path, params=None):
        return self.body


@pytest.fixture
def cfg(tmp_path):
    return _Cfg("pve", "https://unreachable.invalid:8006/api2/json", "/dev/null",
                audit_log_path=str(tmp_path / "audit.log"))


@pytest.fixture
def fenced(monkeypatch):
    monkeypatch.setenv("PROXIMO_TAINT_FENCE", "1")
    monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")


_CATALOG = "/admin/datastore/s1/catalog"
_ARGS = {"backup-id": "x", "backup-time": 1, "backup-type": "ct", "filepath": "/"}


def _read_untrusted(monkeypatch, cfg, body, **kw):
    if kw.get("fields") is None:             # a fenced summary needs two wrappers: see test_door_fixes.py
        monkeypatch.setenv("PROXIMO_RAW_MAX_BYTES", "6000")
    monkeypatch.setattr(engine, "_client", lambda product, c=None: _Body(body))
    return engine.execute(engine.resolve("pbs", "GET", _CATALOG), dict(_ARGS), cfg=cfg, ledger_cfg=cfg,
                          path=_CATALOG, **kw)


def _c(x):
    return json.dumps(x, separators=(",", ":"), default=str)


# --- survivors: fences on an over-cap answer of an untrusted address (no test in the suite) -------


def test_nearest_paths_never_name_an_excluded_row_survivor_of_the_excluded_mutant():
    """(the `wire != "ssh"` clause is an equivalent mutant today: all 5 ssh rows are gated)"""
    excl = [r for r in engine.table().values() if r.method == "GET" and r.excluded and not r.gate]
    assert excl, "the table has no ungated excluded GET row; the mutant is unkillable"
    for r in excl:
        assert not engine._suggestible(r.product, "GET", r.path)


# --- FINDING: the over-cap summary of an untrusted address leaves its state counts unfenced -----------


# --- FINDING: an object's `keys` is not bounded and does not say how many keys it left out --------


# --- FINDING: plan and find answers are not under the cap ---------------------------------------


# --- FINDING: diagnose hands the model its sections, each read whole, with no token cap -------------


# --- FINDING: the estimate reads UNDER the tokenizer on numeric arrays; the cap is on `data` alone ---


# --- FINDING: reading by words refuses legitimate reads whose NAME holds a verb ---------------------

@pytest.mark.parametrize("words", ["show apt update", "qemu migrate", "list file restore"])
def test_a_read_whose_published_get_path_holds_the_verb_is_not_refused(words, cfg):
    out = door.read("pve", words, cfg=cfg)
    assert "matches" in out


# --- FINDING: nearest paths still name a HELD row (the docstring says they do not) ------------------

def test_nearest_paths_never_name_a_held_row():
    held = [r for r in engine.table().values() if r.held]
    assert held
    assert not any(engine._suggestible(r.product, r.method, r.path) for r in held)


# --- FINDING: PROXIMO_RAW_MAX_BYTES junk silently switches the token cap OFF ------------------------


# --- the refusal echoes what the model typed, unbounded ---------------------------------------------

def test_a_refusal_does_not_echo_a_huge_path(cfg):
    with pytest.raises(ProximoError) as e:
        door.read("pve", "/" + "a" * 100000, cfg=cfg)
    assert len(str(e.value)) < 2000


def test_the_slim_schema_still_tells_every_required_argument_and_enum():
    server = door.build_server()
    for t in asyncio.run(server.list_tools()):
        d = t.model_dump(mode="json", by_alias=True)
        schema = d["inputSchema"]
        full = next(x for x in server._tool_manager.list_tools() if x.name == t.name).fn_metadata.arg_model
        required = {k for k, v in full.model_fields.items() if v.is_required()}
        assert set(schema.get("required", [])) == required, t.name
        if "plane" in schema["properties"]:
            assert schema["properties"]["plane"]["enum"] == ["pve", "pbs", "pmg", "pdm"]
