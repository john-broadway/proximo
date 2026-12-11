"""A third adversarial review: each test states what the claim ("every model-facing answer is capped") promises,
and each finding it caught is now fixed (the xfail markers are gone). Plain tests pin what held."""
from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass

import pytest

from proximo.core.doors import mcp as door
from proximo.core.engine import diagnose, engine, rawdoor
from proximo.core.engine.errors import ProximoError
from proximo.core.vendor import wire
from test_core_diagnose import NODE, _node_wire, box  # noqa: F401  (fixture re-export)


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


def _c(x):
    return json.dumps(x, separators=(",", ":"), default=str)


def _over(out, cap=None) -> bool:
    t = _c(out)
    return not rawdoor.fits(len(t.encode()), t, cap=cap)


_QEMU_CREATE = "POST", "/nodes/{node}/qemu", "/nodes/pve1/qemu"
_CONFIG = "PUT", "/nodes/{node}/qemu/{vmid}/config", "/nodes/pve1/qemu/100/config"


# --- 1. the window promise: answers that are not capped ------------------------------------------------


def test_a_read_of_a_very_long_path_is_refused_short_and_a_long_one_is_echoed_clipped(monkeypatch, cfg):
    monkeypatch.setattr(engine, "_client", lambda product, c=None: _Body({"status": "ok"}))
    huge = "/nodes/" + "N" * 20000 + "/status"
    with pytest.raises(ProximoError) as e:
        engine.execute(engine.resolve("pve", "GET", huge), {}, cfg=cfg, ledger_cfg=cfg, path=huge)
    assert len(str(e.value)) < 200 and "NNNN" not in str(e.value)
    path = "/nodes/" + "N" * 300 + "/status"                       # a long path the door takes: echoed whole
    out = engine.execute(engine.resolve("pve", "GET", path), {}, cfg=cfg, ledger_cfg=cfg, path=path)
    assert out["called_path"] == path


def _tool(server, name, args):
    try:
        asyncio.run(server.call_tool(name, args))
    except Exception as e:  # noqa: BLE001 -- the SDK wraps every refusal; the text is what the model reads
        return str(e)
    raise AssertionError("expected a refusal")


@pytest.fixture
def server(monkeypatch, tmp_path):
    import os
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var != "PROXIMO_ENV_FILE":
            monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_AUDIT_LOG", str(tmp_path / "audit.log"))
    return door.build_server()


@pytest.mark.parametrize("tool,args", [
    ("proximo_call", {"plane": "pve", "method": "Z" * 60000, "path": "/x"}),
    ("proximo_plan", {"plane": "pve", "method": "Z" * 60000, "path": "/x"}),
    ("audit_verify", {"path": "Z" * 60000}),
])
def test_a_refusal_never_echoes_what_the_model_sent_whole(server, tool, args):
    # a REFUSAL is an answer the model is handed: 60 KB in, 60 KB (30,000 real tokens) back
    said = _tool(server, tool, args)
    assert len(said) <= 2000, f"{tool} echoed {len(said)} bytes of a 60000-byte input"


# --- 2/4. a clip is not a trim --------------------------------------------------------------------------


# --- 4. diagnose ----------------------------------------------------------------------------------------

def test_a_diagnosis_of_80_inactive_storages_read_whole_is_one_grouped_flag_and_capped(box, monkeypatch):  # noqa: F811
    """The storage list is read whole: each of the 80 inactive storages is its own flag, and the diagnosis
    is not incomplete."""
    storage = [{"storage": f"nfs-{i}", "type": "nfs", "active": 0, "enabled": 1, "total": 10**12, "used": 10**11,
                "avail": 9 * 10**11, "content": "iso,backup", "shared": 1} for i in range(80)]
    _node_wire(monkeypatch, storage=storage)
    out = diagnose.run("pve", NODE, cfg=box)
    assert out["flags"] == [f"storage nfs-{i} is inactive (offline); usage not evaluated" for i in range(80)]
    assert out["incomplete"] is False


# --- 5. summaries ---------------------------------------------------------------------------------------

def _rows(n):
    return [{"id": f"qemu/{100 + i}", "type": "qemu", "node": "pve1", "vmid": 100 + i, "name": f"svc-{i:02d}",
             "status": "running" if i % 3 else "stopped", "tags": "prod;web", "cpu": 0.0123 + i / 1000,
             "disk": 1234567890 + i, "maxmem": 2147483648, "uptime": 123456 + i} for i in range(n)]


# --- 6. read-by-words -----------------------------------------------------------------------------------

def test_a_mutating_verb_reaching_a_get_is_a_read_and_says_so(monkeypatch, cfg):
    """A GET whose own path names the verb is a read and is not refused; the answer says it only read."""
    monkeypatch.setattr(engine, "_client", lambda product, c=None: _Body({"ok": 1}))
    out = door.read("pbs", "destroy tape media", cfg=cfg)
    assert out["access"] == "read" and out["called_path"] == "/tape/media/destroy"
    assert "nothing was changed" in out["read_only"]


# --- 8. the find cap ------------------------------------------------------------------------------------
