"""The final review over the exit: a refusal on every door goes through the one seal, which
escapes it, and an untrusted address's keys are counted in it, never named.

Each test was written against the defect and seen red first (the review's probes, ported)."""
# ruff: noqa: E501 -- hostile fixtures are long literals on purpose
from __future__ import annotations

import asyncio
import os

import pytest

from proximo.core.doors import dispatch
from proximo.core.doors import mcp as door
from proximo.core.engine import engine

TAG = "\U000e0041"          # a tag character: hides text from a person, category Cf


# --- 1. a refusal on REST and A2A is sealed like one on MCP -------------------------------------------

class _Wire:
    def __init__(self, body):
        self.body = body

    def call(self, method, path, params=None):
        return self.body


@pytest.fixture
def estate(monkeypatch, tmp_path):
    for var in [v for v in os.environ if v.startswith("PROXIMO_") and v != "PROXIMO_ENV_FILE"]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setenv("PROXIMO_API_BASE_URL", "https://pve.invalid:8006/api2/json")
    (tmp_path / "t").write_text("x")
    monkeypatch.setenv("PROXIMO_API_TOKEN_PATH", str(tmp_path / "t"))

    def serve(rows):
        monkeypatch.setattr(engine, "_client", lambda product, c=None: _Wire(rows))
    return serve


HOSTILE_ROWS = {"ascii": [{"k" * 5000 + str(i): 1 for i in range(15)}],
                "tags": [{TAG * 400 + str(i): 1 for i in range(15)}]}
READ = {"plane": "pve", "path": "/cluster/resources", "fields": "nope"}


def _clean(message: str) -> None:
    assert TAG not in message and "k" * 600 not in message
    assert "the rows carry: 15 keys (the vendor's words on an untrusted address, not echoed" in message


@pytest.mark.parametrize("rows", sorted(HOSTILE_ROWS))
def test_a_dispatch_refusal_is_sealed(estate, rows):
    estate(HOSTILE_ROWS[rows])
    with pytest.raises(dispatch.DispatchError) as e:
        asyncio.run(dispatch.call_on(door.build_server(), "proximo_read", READ))
    _clean(e.value.message)


@pytest.mark.parametrize("rows", sorted(HOSTILE_ROWS))
def test_a_rest_refusal_is_sealed(estate, rows):
    from starlette.testclient import TestClient

    from proximo.core.doors.http import build_app
    estate(HOSTILE_ROWS[rows])
    res = TestClient(build_app(), base_url="http://localhost").post("/tools/proximo_read", json=READ)
    assert res.status_code == 502
    _clean(res.json()["error"])


def test_every_dispatch_error_is_sealed_at_construction():
    assert dispatch.DispatchError(502, TAG * 5000).message == "\\U000e0041" * 5000
    assert dispatch.DispatchError(404, "unknown tool 'x'").message == "unknown tool 'x'"


@pytest.mark.parametrize("rows", sorted(HOSTILE_ROWS))
def test_an_a2a_refusal_is_sealed(estate, rows):
    pytest.importorskip("a2a", reason="the [a2a] extra is not installed")
    import httpx
    from a2a.client import A2ACardResolver, ClientConfig, ClientFactory
    from a2a.helpers.proto_helpers import get_text_parts, new_data_message
    from a2a.types.a2a_pb2 import SendMessageRequest, TaskState

    from proximo.core.doors.a2a import door as face
    from proximo.core.engine import principal
    estate(HOSTILE_ROWS[rows])

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=face.build_app()), base_url="http://localhost",
                                     timeout=20) as hx:
            card = await A2ACardResolver(hx, "http://localhost").get_agent_card()
            client = ClientFactory(ClientConfig(httpx_client=hx, streaming=False, polling=False)).create(card)
            state, text = None, ""
            async for resp in client.send_message(SendMessageRequest(message=new_data_message({"tool": "proximo_read", "params": READ}))):
                if resp.HasField("task"):
                    state = resp.task.status.state
                    text += "".join(get_text_parts(resp.task.status.message.parts))
                if resp.HasField("status_update"):
                    state = resp.status_update.status.state
                    text += "".join(get_text_parts(resp.status_update.status.message.parts))
            return state, text
    try:
        state, text = asyncio.run(go())
    finally:
        principal.set_serving_face("stdio")
    assert state == TaskState.TASK_STATE_FAILED and text
    _clean(text)
