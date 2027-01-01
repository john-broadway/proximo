"""The governed core: one table, one engine and many doors.

This subpackage keys governance on the published schema of the vendor (`proximo.json.gz`: the paths of the
vendor and the authored records, which `scripts/build_proximo_json.py` builds). So it governs each path that a
Proxmox product publishes.

The engine, the client, the ledger, the arm check and the shell door never import `mcp`. The engine runs in a
shell with no model, agent or protocol, and each door (MCP, A2A, HTTP, CLI) is a thin adapter over it. The MCP
door imports the SDK in one module (`doors/mcp/sdk.py`), loaded only when it builds a server.
`tests/doors/test_the_core_runs_with_no_model.py` checks this.
"""

