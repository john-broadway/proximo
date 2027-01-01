"""What a refusal of a door says and which paths it names as nearest. Some tests kill a mutant
that no other test kills."""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass

import pytest

from conftest import mcp_tools
from proximo.core import engine, governance, tools
from proximo.errors import ProximoError
from proximo.vendor import wire


@dataclass(frozen=True)
class _Config(wire.Remote):
    ledger_log_path: str = ""
    ledger_key_path: str | None = None


class _Body:
    def __init__(self, body):
        self.body = body

    def call(self, method, path, params=None):
        return self.body


@pytest.fixture
def config(tmp_path):
    return _Config("pve", "https://unreachable.invalid:8006/api2/json", "/dev/null",
                ledger_log_path=str(tmp_path / "audit.log"))


@pytest.fixture
def fenced(monkeypatch):
    monkeypatch.setenv("PROXIMO_TAINT_FENCE", "1")
    monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")




def _c(x):
    return json.dumps(x, separators=(",", ":"), default=str)


# --- nearest paths never name an excluded row -----------------------------------------------------


def test_nearest_paths_never_name_an_excluded_row():
    """(the `wire != "ssh"` clause is an equivalent mutant: all 5 ssh rows are gated)"""
    excl = [r for r in governance.table().values() if r.method == "GET" and r.excluded and not r.gate]
    assert excl, "the table has no ungated excluded GET row; the mutant is unkillable"
    for r in excl:
        assert not engine.may_suggest(r.product, "GET", r.path)


# --- reading by words does not refuse a read whose published NAME holds a verb ----------------------

@pytest.mark.parametrize("words", ["show apt update", "qemu migrate", "list file restore"])
def test_a_read_whose_published_get_path_holds_the_verb_is_not_refused(words, config):
    out = tools.read(config, words)
    assert "matches" in out


# --- nearest paths never name a HELD row ------------------------------------------------------------

def test_nearest_paths_never_name_a_held_row():
    held = [r for r in governance.table().values() if r.held]
    assert held
    assert not any(engine.may_suggest(r.product, r.method, r.path) for r in held)


# --- a refusal does not echo all that the model typed -----------------------------------------------

def test_a_refusal_does_not_echo_a_huge_path(config):
    with pytest.raises(ProximoError) as e:
        tools.read(config, "/" + "a" * 100000)
    assert len(str(e.value)) < 2000


def test_the_published_schema_tells_every_required_argument_and_enum():
    from proximo.operator import sites
    estate = sites.at_start()
    definitions = {tool.name: tool for tool in tools.TOOLS}
    for t in asyncio.run(mcp_tools()):
        schema, declared = t["inputSchema"], definitions[t["name"]].arguments(estate)
        assert schema.get("required", []) == [arg.name for arg in declared if arg.required], t["name"]
        for arg in declared:
            assert schema["properties"][arg.name].get("enum") == (list(arg.choices) if arg.choices else None)
