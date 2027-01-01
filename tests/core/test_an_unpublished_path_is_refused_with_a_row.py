"""A call to a path that Proxmox does not publish is refused, and the refusal gets its row in the ledger.

The engine refuses such a path before it reads a credential. A caller that tries paths leaves a row for each
one, as for each other refusal of the engine. A lookup of the core itself names no remote and leaves no row.
"""
from __future__ import annotations

import json
import os

import pytest

from proximo.core import engine, ledger_row, tools
from proximo.core.ledger import LedgerConfig
from proximo.core.ledger_open import open_ledger
from proximo.errors import ProximoError
from proximo.vendor import wire

UNPUBLISHED = "/nodes/pve1/qemu/100/statuss"


def _on() -> wire.Remote:
    """A remote that no call can reach."""
    return wire.Remote("pve", "https://unreachable-pve.invalid/api2/json", "/dev/null")


def _rows() -> list[dict]:
    path = os.environ["PROXIMO_LEDGER_LOG"]
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def test_the_refusal_of_an_unpublished_path_gets_one_row():
    config = _on()
    with pytest.raises(ProximoError, match="pve publishes no GET") as refused:
        engine.resolve("pve", "GET", UNPUBLISHED, config=config)
    (row,) = _rows()
    assert (row["action"], row["outcome"], row["method"], row["path"]) == ("refuse", "refused", "GET", UNPUBLISHED)
    assert row["detail"] == {"reason": str(refused.value), "needs": "path"}
    assert row["change"] is False and "published_path" not in row
    assert (row.get("site"), row.get("remote")) == (config.site, config.name)
    assert open_ledger(LedgerConfig.from_environment()).verify().ok


def test_the_row_of_a_refused_change_says_that_it_is_a_change():
    with pytest.raises(ProximoError, match="pve publishes no POST"):
        engine.resolve("pve", "post", "/nodes/pve1/no-such-thing", config=_on())
    (row,) = _rows()
    assert (row["method"], row["change"], row["detail"]["needs"]) == ("POST", True, "path")


def test_a_lookup_of_the_core_itself_leaves_no_row():
    with pytest.raises(ProximoError, match="pve publishes no GET"):
        engine.resolve("pve", "GET", UNPUBLISHED)
    assert _rows() == []


def test_a_published_path_leaves_no_row_at_resolve():
    assert engine.resolve("pve", "GET", "/nodes/pve1/status", config=_on()).path == "/nodes/{node}/status"
    assert _rows() == []


def test_a_ledger_that_cannot_be_written_does_not_change_the_refusal(monkeypatch):
    def broken(config):
        raise OSError("no space left on device")
    monkeypatch.setattr(ledger_row, "open_ledger", broken)
    with ledger_row.counting() as absent, pytest.raises(ProximoError, match="pve publishes no GET"):
        engine.resolve("pve", "GET", UNPUBLISHED, config=_on())
    assert absent == ["refuse"] and _rows() == []


@pytest.mark.parametrize("ask", [
    lambda config: tools.plan(config, "PUT", UNPUBLISHED),
    lambda config: tools.read(config, UNPUBLISHED),
    lambda config: tools.read(config, UNPUBLISHED, diagnose=True),
    lambda config: tools.call(config, "POST", UNPUBLISHED),
    lambda config: tools.call(config, "POST", UNPUBLISHED, confirm=True),
], ids=["plan", "read", "diagnose", "call", "confirmed call"])
def test_each_tool_that_takes_a_path_leaves_the_row(ask):
    with pytest.raises(ProximoError, match="pve publishes no "):
        ask(_on())
    (row,) = _rows()
    assert (row["action"], row["path"], row["detail"]["needs"]) == ("refuse", UNPUBLISHED, "path")
