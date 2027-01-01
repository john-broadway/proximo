"""A refusal is short, and never repeats a long input of the caller. An answer comes back whole."""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass, replace

import pytest

from conftest import McpRefused, mcp_call
from proximo.core import diagnose, engine, tools
from proximo.doors.mcp import server as door
from proximo.errors import ProximoError
from proximo.vendor import wire
from test_diagnose_reads_health_with_advisory_flags import NODE, _node_wire, remote  # noqa: F401  (fixture re-export)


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


def _c(x):
    return json.dumps(x, separators=(",", ":"), default=str)



_QEMU_CREATE = "POST", "/nodes/{node}/qemu", "/nodes/pve1/qemu"


# --- 1. a long input of the caller ----------------------------------------------------------------------


def test_a_read_of_a_very_long_path_is_refused_short_and_a_long_one_is_echoed_clipped(monkeypatch, config):
    monkeypatch.setattr(engine, "_client", lambda product, c=None: _Body({"status": "ok"}))
    huge = "/nodes/" + "N" * 20000 + "/status"
    with pytest.raises(ProximoError) as e:
        engine.execute(engine.resolve("pve", "GET", huge), {}, config=config, ledger_config=config, path=huge)
    assert len(str(e.value)) < 200 and "NNNN" not in str(e.value)
    path = "/nodes/" + "N" * 300 + "/status"                       # a long path the door takes: echoed whole
    out = engine.execute(engine.resolve("pve", "GET", path), {}, config=config, ledger_config=config, path=path)
    assert out["path"] == path


def _tool(server, name, args):
    try:
        asyncio.run(mcp_call(name, args, server=server))
    except McpRefused as e:
        return str(e)
    raise AssertionError("expected a refusal")


@pytest.fixture
def server(monkeypatch, tmp_path):
    import os
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES"):
            monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    return door.build_server()


@pytest.mark.parametrize("tool,args", [
    ("proximo_call", {"remote": "pve", "method": "Z" * 60000, "path": "/x"}),
    ("proximo_plan", {"remote": "pve", "method": "Z" * 60000, "path": "/x"}),
    ("proximo_ledger_verify", {"archive": "Z" * 60000}),
])
def test_a_refusal_never_echoes_what_the_model_sent_whole(server, tool, args):
    # a REFUSAL is an answer the model is handed: one that repeats the input costs the model 60 KB
    said = _tool(server, tool, args)
    assert len(said) <= 2000, f"{tool} echoed {len(said)} bytes of a 60000-byte input"


# --- 2. diagnose ----------------------------------------------------------------------------------------

def test_a_diagnosis_of_80_inactive_storages_has_a_flag_for_each(remote, monkeypatch):  # noqa: F811
    """The storage list is read whole: each of the 80 inactive storages is its own flag, and the diagnosis
    is not incomplete."""
    storage = [{"storage": f"nfs-{i}", "type": "nfs", "active": 0, "enabled": 1, "total": 10**12, "used": 10**11,
                "avail": 9 * 10**11, "content": "iso,backup", "shared": 1} for i in range(80)]
    _node_wire(monkeypatch, storage=storage)
    out = diagnose.run("pve", NODE, config=remote)
    assert out["flags"] == [f"storage nfs-{i} is inactive (offline); usage not evaluated" for i in range(80)]
    assert out["incomplete"] is False


# --- 5. summaries ---------------------------------------------------------------------------------------

def _rows(n):
    return [{"id": f"qemu/{100 + i}", "type": "qemu", "node": "pve1", "vmid": 100 + i, "name": f"svc-{i:02d}",
             "status": "running" if i % 3 else "stopped", "tags": "prod;web", "cpu": 0.0123 + i / 1000,
             "disk": 1234567890 + i, "maxmem": 2147483648, "uptime": 123456 + i} for i in range(n)]


# --- 6. read-by-words -----------------------------------------------------------------------------------

def test_a_mutating_verb_reaching_a_get_is_a_read_and_says_so(monkeypatch, config):
    """A GET whose own path names the verb is a read and is not refused; the answer says it only read."""
    monkeypatch.setattr(engine, "_client", lambda product, c=None: _Body({"ok": 1}))
    out = tools.read(replace(config, product="pdm"), "update summary remotes")
    assert out["access"] == "read" and out["path"] == "/remotes/updates/summary"
    assert "nothing was changed" in out["read_only"]


def test_the_words_of_the_get_that_destroys_reach_no_read(monkeypatch, config):
    """Until 0.60.0 the test above used "destroy tape media": the words reached `GET /tape/media/destroy` of PBS,
    which destroys, and the answer said that nothing was changed. That GET is held now."""
    body = _Body({"ok": 1})
    monkeypatch.setattr(engine, "_client", lambda product, c=None: body)
    with pytest.raises(ProximoError, match="asks to DELETE"):
        tools.read(replace(config, product="pbs"), "destroy tape media")
    assert not getattr(body, "calls", [])


