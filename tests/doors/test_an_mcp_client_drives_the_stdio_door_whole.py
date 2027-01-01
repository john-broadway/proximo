"""End-to-end: a real MCP client drives `python -m proximo.doors.mcp.stdio` over the stdio transport.

This holds the *protocol* on the stdio command: the `initialize` handshake (the server advertising Proximo's
OWN version, not the MCP SDK's), `tools/list`, and a clean `tools/call` round-trip. The door serves
six tools over every published path.
No live Proxmox: `proximo_find` and `proximo_ledger_verify` call no remote, and the ledger is a temp file.
"""
import asyncio
import os
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

import proximo
from conftest import DOOR_WAIT_SECONDS, on_wire

CORE_TOOLS = {"proximo_find", "proximo_plan", "proximo_read", "proximo_call", "proximo_ledger_entries",
              "proximo_ledger_verify"}


def _params(tmp_path) -> StdioServerParameters:
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("PROXIMO_") or k in ("PROXIMO_ENV_FILE", "PROXIMO_SITES")}
    env["PROXIMO_LEDGER_LOG"] = str(tmp_path / "e2e-audit.log")
    return StdioServerParameters(command=sys.executable, args=["-m", "proximo.doors.mcp.stdio"], env=env)


async def test_mcp_stdio_transport_end_to_end(tmp_path):
    async with stdio_client(_params(tmp_path)) as (read, write):
        async with ClientSession(read, write) as session:
            init = await asyncio.wait_for(session.initialize(), timeout=DOOR_WAIT_SECONDS)
            assert on_wire(init)["serverInfo"] == {"name": "proximo", "version": proximo.__version__}

            tools = await asyncio.wait_for(session.list_tools(), timeout=DOOR_WAIT_SECONDS)
            names = {t.name for t in tools.tools}
            assert names == CORE_TOOLS, names

            found = await asyncio.wait_for(
                session.call_tool("proximo_find", {"query": "guest status"}), timeout=DOOR_WAIT_SECONDS)
            assert on_wire(found)["isError"] is False
            found_text = " ".join(getattr(c, "text", "") or "" for c in (found.content or []))
            assert "/nodes/" in found_text  # the table is reachable through the door

            res = await asyncio.wait_for(session.call_tool("proximo_ledger_verify", {}), timeout=DOOR_WAIT_SECONDS)
            assert on_wire(res)["isError"] is False
            text = " ".join(getattr(c, "text", "") or "" for c in (res.content or []))
            assert "ok" in text and "true" in text.lower()
