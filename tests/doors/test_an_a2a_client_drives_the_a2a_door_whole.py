"""End-to-end: a real a2a-sdk client drives the Proximo A2A app over the full HTTP/JSON-RPC stack.

Other A2A tests cover the executor in isolation and the card-over-HTTP. This test drives the whole
protocol with the OFFICIAL a2a-sdk *client*. The client does these steps:

- It resolves the agent card.
- It sends a real A2A message.
- It reads the artifact of the completed task.

Uses httpx ASGITransport (in-process, no socket) for
reliability while still exercising: client -> JSON-RPC -> Starlette routes -> DefaultRequestHandler ->
ProximoAgentExecutor -> dispatch.call -> proximo_ledger_verify tool -> artifact -> back.
No live Proxmox (proximo_ledger_verify reads a temp ledger).
"""

import httpx
from a2a.client import A2ACardResolver, ClientConfig, ClientFactory
from a2a.helpers.proto_helpers import get_data_parts, new_data_message
from a2a.types.a2a_pb2 import SendMessageRequest, TaskState

import proximo

DOOR = "a2a"  # which perimeter this file tests: see conftest `build_app`
BASE = "http://localhost"  # loopback: in-process ASGI transport


async def test_a2a_client_to_server_end_to_end(build_app, tmp_path, monkeypatch, estate):
    tok = tmp_path / "e2e.tok"
    tok.write_text("e2e@pam!t=00000000-0000-0000-0000-000000000000")
    tok.chmod(0o600)  # the config guard refuses group/other-readable tokens
    # one remote, over verified TLS; no real PVE call is made here
    estate.one("pve", base_url="https://127.0.0.1:8006/api2/json", default_node="e2e-node", token_path=str(tok),
                verify_tls=True)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "e2e-audit.log"))

    app = build_app(f"{BASE}/", token="t0k")
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url=BASE, timeout=20,
                                 headers={"Authorization": "Bearer t0k"}) as hx:
        card = await A2ACardResolver(hx, BASE).get_agent_card()
        assert card.name == "Proximo"
        assert card.version == proximo.__version__  # the card advertises Proximo's own version
        # exactly the six core tools, as skills
        assert len(card.skills) == 6, len(card.skills)

        client = ClientFactory(ClientConfig(httpx_client=hx, streaming=False, polling=False)).create(card)
        req = SendMessageRequest(message=new_data_message({"skill": "proximo_ledger_verify", "params": {}}))

        task = None
        artifacts = []
        final_state = None
        async for resp in client.send_message(req):
            if resp.HasField("task"):
                task = resp.task
            if resp.HasField("artifact_update"):
                artifacts.append(resp.artifact_update.artifact)
            if resp.HasField("status_update"):
                final_state = resp.status_update.status.state
        if task is not None:
            artifacts = list(task.artifacts) + artifacts
            if final_state is None:
                final_state = task.status.state

        assert final_state == TaskState.TASK_STATE_COMPLETED
        result = next((a for a in artifacts if a.name == "result"), None)
        assert result is not None, "no 'result' artifact returned over A2A"
        data = get_data_parts(result.parts)
        # no ledger exists on this fresh box: the tool answers, and it says nothing was
        # verified (`ok: null`), not `true`
        assert data and isinstance(data[0], dict) and data[0]["ok"] is None and data[0]["entries"] == 0

