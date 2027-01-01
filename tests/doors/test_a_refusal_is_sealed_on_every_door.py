"""A refusal on every door goes through the one seal, which escapes it. The refusal gives the number of the keys
of an untrusted path, and never their names."""
# ruff: noqa: E501 -- hostile fixtures are long literals on purpose
from __future__ import annotations

import asyncio
import os

import pytest

from proximo.core import engine
from proximo.doors import dispatch
from proximo.operator import sites

TAG = "\U000e0041"          # a tag character: hides text from a person, category Cf


# --- 1. a refusal on REST and A2A is sealed like one on MCP -------------------------------------------

class _Wire:
    def __init__(self, body):
        self.body = body

    def call(self, method, path, params=None):
        return self.body


@pytest.fixture
def vendor_rows(monkeypatch, tmp_path, estate):
    """The default estate (`lab` with one remote of each product). The value sets what the vendor answers."""
    for var in [v for v in os.environ if v.startswith("PROXIMO_") and v not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES")]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))

    def serve(rows):
        monkeypatch.setattr(engine, "_client", lambda product, c: _Wire(rows))
    return serve


HOSTILE_ROWS = {"ascii": [{"k" * 5000 + str(i): 1 for i in range(15)}],
                "tags": [{TAG * 400 + str(i): 1 for i in range(15)}]}
READ = {"remote": "pve", "path": "/cluster/resources", "fields": "nope"}


def _clean(message: str) -> None:
    assert TAG not in message and "k" * 600 not in message
    assert "the rows carry: 15 keys (the vendor's words on an untrusted path, not echoed" in message


@pytest.mark.parametrize("rows", sorted(HOSTILE_ROWS))
def test_a_dispatch_refusal_is_sealed(vendor_rows, rows):
    vendor_rows(HOSTILE_ROWS[rows])
    with pytest.raises(dispatch.DispatchError) as e:
        asyncio.run(dispatch.call("proximo_read", READ, estate=sites.at_start()))
    _clean(e.value.message)


@pytest.mark.parametrize("rows", sorted(HOSTILE_ROWS))
def test_a_rest_refusal_is_sealed(vendor_rows, rows):
    from starlette.testclient import TestClient

    from proximo.doors.rest import build_app
    vendor_rows(HOSTILE_ROWS[rows])
    res = TestClient(build_app(token="t0k"), base_url="http://localhost", headers={"Authorization": "Bearer t0k"}).post("/tools/proximo_read", json=READ)
    assert res.status_code == 502
    _clean(res.json()["error"])


def test_every_dispatch_error_is_sealed_at_construction():
    assert dispatch.DispatchError(502, TAG * 5000).message == "\\U000e0041" * 5000
    assert dispatch.DispatchError(404, "unknown tool 'x'").message == "unknown tool 'x'"


@pytest.mark.parametrize("rows", sorted(HOSTILE_ROWS))
def test_an_a2a_refusal_is_sealed(vendor_rows, rows):
    pytest.importorskip("a2a", reason="the [a2a] extra is not installed")
    import httpx
    from a2a.client import A2ACardResolver, ClientConfig, ClientFactory
    from a2a.helpers.proto_helpers import get_text_parts, new_data_message
    from a2a.types.a2a_pb2 import SendMessageRequest, TaskState

    from proximo.core import principal
    from proximo.doors import a2a as door
    vendor_rows(HOSTILE_ROWS[rows])

    async def go():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=door.build_app(token="t0k")), base_url="http://localhost", headers={"Authorization": "Bearer t0k"},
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
        principal.set_serving_door("mcp-stdio")
    assert state == TaskState.TASK_STATE_FAILED and text
    _clean(text)
