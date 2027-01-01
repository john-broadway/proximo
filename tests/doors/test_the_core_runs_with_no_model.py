"""The core runs with no model, no agent and no protocol in the loop. Two claims carry that:

  1. Importing the shell door loads httpx and NOTHING ELSE from outside the standard library.
     Stated positively (the allowed set), not negatively ("not mcp"): a negative list is green
     the day a second SDK sneaks in under a name it did not list.
  2. The built wheel's `proximo-shell` script answers a --plan in a fresh interpreter on a box
     that holds no credential.

There is ONE distribution, `proximo-proxmox`, so the property is about imports and not about what an
remote holds: importing the doors never loads the MCP SDK or pydantic, and that is measured, not listed.
"""
from __future__ import annotations

import json
import os
import pathlib
import shutil
import subprocess
import sys

import pytest

# Fixed literal argv throughout, no interpolation of untrusted input (the house pattern of
# tests/doors/test_one_file_touches_the_mcp_sdk.py), so the two subprocess lints are off for this file.
# ruff: noqa: S603, S607

CORE = pathlib.Path(__file__).resolve().parent.parent.parent

_PROBE = """
import sys
{imports}
roots = {{m.split(".")[0] for m in sys.modules}}
print(" ".join(sorted(r for r in roots
      if r not in sys.stdlib_module_names and not r.startswith("_") and r != "proximo")))
"""


def _third_party_after(imports: str) -> set[str]:
    out = subprocess.run([sys.executable, "-c", _PROBE.format(imports=imports)],
                         capture_output=True, text=True, check=True)
    return set(out.stdout.split())


def test_the_door_adds_nothing_to_what_httpx_alone_loads():
    """Measured against `import httpx` in the SAME interpreter, not against a list typed here.
    httpx imports click and pygments (for its own CLI) when they are installed. So a hand-written
    allowed set is either wrong on this venv or wrong on a clean one. The
    property is that the core adds NOTHING of its own; what httpx does is httpx's."""
    baseline = _third_party_after("import httpx")
    # The modules of the MCP door are imported too: the SDK is imported in doors/mcp/sdk.py alone, and
    # that module is loaded when a server is built. A module-level `import mcp` in doors/mcp/server.py
    # or doors/mcp/stdio.py goes red here.
    door = _third_party_after("import proximo.core.tools, proximo.doors.shell, proximo.doors.mcp.server, "
                              "proximo.doors.mcp.stdio, proximo.doors.mcp.http, proximo.doors.rest, "
                              "proximo.doors.a2a, proximo.vendor.wire")
    assert "httpx" in door, "the probe did not load the wire, so it proved nothing"
    assert door <= baseline, f"the core reached outside httpx: {sorted(door - baseline)}"


def test_the_sdk_is_not_in_the_doors_closure():
    """Importing the core's doors must not load the MCP SDK or pydantic as a side effect: the
    shell door answers on a box with neither installed."""
    out = subprocess.run(
        [sys.executable, "-c", "import proximo.core.tools, proximo.doors.shell, proximo.doors.mcp.server, "
         "proximo.doors.mcp.stdio, proximo.doors.mcp.http, proximo.doors.rest, proximo.doors.a2a, sys; "
         "print(sorted(m for m in sys.modules if m in ('mcp', 'pydantic')))"],
        capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "[]", out.stdout


def test_no_door_loads_the_checks_of_a_network_door_when_it_is_imported():
    """`doors/start.py` is used by each of the five doors and needs no extra. `doors/perimeter.py`
    imports starlette, so a door loads it only when it builds its application (`docs/NAMES.md`,
    section 2). With a load at import, the shell on an install with no extra ends with an import
    error. A network door then also loses the line that names its extra."""
    out = subprocess.run(
        [sys.executable, "-c", "import proximo.doors.start, proximo.doors.shell, proximo.doors.mcp.stdio, "
         "proximo.doors.mcp.http, proximo.doors.rest, proximo.doors.a2a, sys; "
         "print(sorted(m for m in sys.modules if m in ('proximo.doors.perimeter', 'starlette', 'uvicorn')))"],
        capture_output=True, text=True, check=True)
    assert out.stdout.strip() == "[]", out.stdout
    import ast  # noqa: PLC0415

    import proximo.doors.start as start  # noqa: PLC0415
    tree = ast.parse(pathlib.Path(start.__file__).read_text(encoding="utf-8"))
    top = {(n.module if isinstance(n, ast.ImportFrom) else a.name) for n in tree.body
           if isinstance(n, (ast.Import, ast.ImportFrom)) for a in n.names}
    assert not {m for m in top if m and m.split(".")[0] not in sys.stdlib_module_names | {"proximo", "__future__"}}, top


@pytest.mark.skipif(shutil.which("uv") is None, reason="uv not installed")
def test_the_built_distribution_answers_from_the_shell(tmp_path, estate):
    """Fresh venv, the one distribution built from this tree, and the `proximo-shell` script
    answers `--plan` on a box that holds no credential at all: the sites file has one remote,
    and its token file does not exist. Skipped where uv is absent."""
    venv = tmp_path / "venv"
    estate.write({"lab": {"pve": {"product": "pve", "base_url": "https://pve.invalid:8006/api2/json",
                                  "token_path": str(tmp_path / "no-token")}}})
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("PROXIMO_") or k in ("PROXIMO_ENV_FILE", "PROXIMO_SITES")}
    ledger = tmp_path / "audit.log"                     # the door's rows go here, never to the real home
    env["PROXIMO_LEDGER_LOG"] = str(ledger)
    env["VIRTUAL_ENV"] = str(venv)
    subprocess.run(["uv", "venv", "-q", str(venv)], check=True, env=env)
    subprocess.run(["uv", "pip", "install", "-q", "--python", str(venv / "bin" / "python"), str(CORE)],
                   check=True, env=env)
    door = venv / "bin" / "proximo-shell"
    plan = subprocess.run([str(door), "DELETE", "/nodes/x/qemu/1", "--plan"],
                          capture_output=True, text=True, env=env)
    assert plan.returncode == 2, plan.stderr            # refused by the spine: not armed
    said = json.loads(plan.stdout)              # the shell door answers compact JSON: read it, not its spacing
    assert said["allowed"] is False and said["needs"] == "arm"
    rows = [json.loads(line).get("path") for line in ledger.read_text(encoding="utf-8").splitlines()]
    assert "/nodes/x/qemu/1" in rows, rows              # the plan's rows are in the ledger of this test
    read = subprocess.run([str(door), "GET", "/nodes/x/status", "--plan"],
                          capture_output=True, text=True, env=env)
    assert read.returncode == 0 and json.loads(read.stdout)["access"] == "read", read.stderr
    listing = subprocess.run([str(venv / "bin" / "python"), "-c",
                              "import importlib.metadata as m; print(sorted(d.name for d in m.distributions()))"],
                             capture_output=True, text=True, check=True, env=env).stdout
    # `proximo-core` here is the name of a package, not a command: the build gives one package.
    assert "proximo-proxmox" in listing and "proximo-core" not in listing, listing
