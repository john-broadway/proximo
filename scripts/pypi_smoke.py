#!/usr/bin/env python3
"""Cold-start smoke against an INSTALLED proximo: the shared verifier for the adopter path.

The workflows run ONE verifier, so no copy of it can drift:

- release-pypi.yml `verify-pypi`: after a publish, the just-published wheel.
- pypi-smoke.yml (daily): the published wheel fresh-resolved from PyPI, the path an adopter's
  `uvx --from 'proximo-proxmox[mcp-stdio]' proximo-mcp-stdio` takes. A new release of a dependency
  can break that path between two releases of Proximo.
- ci.yml and release-pypi.yml: the wheel of each product package, installed alone.

Runs INSIDE the venv holding the install (it imports the mcp client): invoke it as
`<venv>/bin/python scripts/pypi_smoke.py`; the server binary is found beside sys.executable.

Env contract:
- PROXIMO_SMOKE_VERSION (required): the version the installed server must report ("v" prefix ok).

The resolved mcp version is printed. Proximo's own metadata requires mcp 2.x.
The script reads `serverInfo` in the JSON object of the MCP wire, and not as an attribute of the SDK:
the name of the wire is the same in each major version of the SDK (`tests/doors/test_one_file_touches_the_mcp_sdk.py`).

Failures are explicit sys.exit calls, never assert: this runs as an ops verifier, and an
assert vanishes under `python -O`. A check that can be optimized away is not a check.

Checks are deliberately version-agnostic (name, version echo, non-empty tools/list). The daily run
verifies whatever is currently PUBLISHED with whatever script is on main. So anything tied to one
release's surface belongs in the calling workflow, not here.
"""
import asyncio
import importlib.metadata
import os
import sys
import tempfile

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


def fail(msg: str) -> None:
    sys.exit(f"pypi-smoke FAILED: {msg}")


want = os.environ["PROXIMO_SMOKE_VERSION"].lstrip("v")
resolved = importlib.metadata.version("mcp")

# The server binary installed beside this interpreter, for any venv layout.
proximo_bin = os.path.join(os.path.dirname(sys.executable), "proximo-mcp-stdio")
if not os.path.exists(proximo_bin):
    fail(f"no proximo-mcp-stdio command beside {sys.executable}")


async def main():
    # A product package holds one product, so the sites file names a product of this install.
    from proximo.vendor import api_tree
    product = api_tree.PRODUCTS[0]
    secret_field = "credential_path" if product == "pmg" else "token_path"   # the field names of Proxmox Mail Gateway
    d = tempfile.mkdtemp()
    tok = os.path.join(d, "verify.tok")
    with open(tok, "w") as fh:
        fh.write("verify@pam!t=00000000-0000-0000-0000-000000000000")  # dummy; no live PVE
    os.chmod(tok, 0o600)  # the config guard refuses group/other-readable tokens
    sites = os.path.join(d, "sites.toml")
    # a door does not start with no sites file
    with open(os.open(sites, os.O_WRONLY | os.O_CREAT, 0o600), "w") as fh:
        fh.write(f'[sites.verify.one]\nproduct = "{product}"\n'
                 'base_url = "https://127.0.0.1:8006/api2/json"\n'              # not reached: no call is made
                 f'{secret_field} = "{tok}"\n')
    env = {
        **os.environ,
        "PROXIMO_SITES": sites,
        "PROXIMO_ENV_FILE": os.path.join(d, "absent.env"),      # the settings of this machine are not read
        "PROXIMO_LEDGER_LOG": os.path.join(d, "verify-audit.log"),
    }
    params = StdioServerParameters(command=proximo_bin, args=[], env=env)
    async with stdio_client(params) as (r, w):
        async with ClientSession(r, w) as s:
            init = await asyncio.wait_for(s.initialize(), timeout=60)
            si = init.model_dump(mode="json", by_alias=True)["serverInfo"]
            if si["name"] != "proximo":
                fail(f"server identifies as {si['name']!r}, not 'proximo'")
            got = si["version"]
            if got != want:
                fail(f"published wheel reports {got}, expected {want}")
            tools = await asyncio.wait_for(s.list_tools(), timeout=60)
            n = len(tools.tools)
            if n == 0:
                fail("tools/list returned an empty surface")
            print(f"cold-start OK on mcp {resolved}: proximo {got}, {n} tools served")


asyncio.run(main())
