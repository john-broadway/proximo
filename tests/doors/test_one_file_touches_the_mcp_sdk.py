"""One file of Proximo touches the MCP SDK: `src/proximo/doors/mcp/sdk.py`.

Two rules hold that.

1. In `src/`, only that file imports `mcp`. When the next major version of the SDK changes a name,
   the change is in that one file.
2. No code file in the repository reads an attribute of the SDK that has a different name in each
   major version. The attributes are:

   - `.inputSchema` and `.input_schema`
   - `.isError` and `.is_error`
   - `.readOnlyHint` and `.read_only_hint`
   - `.serverInfo` and `.server_info`

   A test or a script that is a client of the door reads the JSON object of the MCP wire
   (`conftest.on_wire`). The names of the wire are the same in each major version. The rule covers a
   script outside `src/` too: with the next major version of the client, `init.serverInfo` fails there.

The second rule is for an attribute read only (a dot before the name). A key of the wire in a JSON
object (`t["inputSchema"]`) is correct.
"""

from __future__ import annotations

import ast
import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent.parent
SDK = "src/proximo/doors/mcp/sdk.py"

# An attribute read of a name that changes with the major version. `\b` keeps `.serverInfoX` out.
SPELLED_READ = re.compile(
    r"\.(inputSchema|input_schema|isError|is_error|"
    r"readOnlyHint|read_only_hint|serverInfo|server_info)\b"
)

CODE_SUFFIXES = {".py", ".yml", ".yaml", ".sh"}

# This file holds the pattern that it looks for.
HOLDS_THE_PATTERN = "tests/doors/test_one_file_touches_the_mcp_sdk.py"


def _tracked_code_files() -> list[Path]:
    out = subprocess.run(
        ["git", "ls-files"], cwd=REPO, capture_output=True, text=True, check=True  # noqa: S603, S607 -- fixed argv
    ).stdout
    files = [REPO / line for line in out.splitlines() if Path(line).suffix in CODE_SUFFIXES]
    return [path for path in files if path.exists()]      # a tracked file can be absent from the tree


def _imports_the_sdk(source: str) -> bool:
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import) and any(a.name == "mcp" or a.name.startswith("mcp.") for a in node.names):
            return True
        if isinstance(node, ast.ImportFrom) and node.level == 0 and node.module is not None \
                and (node.module == "mcp" or node.module.startswith("mcp.")):
            return True
    return False


def test_one_file_of_the_source_imports_the_sdk() -> None:
    found = {path.relative_to(REPO).as_posix() for path in (REPO / "src").rglob("*.py")
             if _imports_the_sdk(path.read_text(encoding="utf-8"))}
    assert found == {SDK}


def test_the_scan_sees_each_form_of_the_import() -> None:
    for source in ("import mcp", "import mcp.types as t", "from mcp import types", "from mcp.server import x",
                   "def f():\n    import mcp"):
        assert _imports_the_sdk(source), source
    for source in ("from proximo.doors.mcp import sdk", "from proximo.doors import mcp", "import mcpx",
                   "from . import mcp", "x = 'import mcp'"):
        assert not _imports_the_sdk(source), source


def test_no_file_reads_an_attribute_that_changes_with_the_major_version() -> None:
    hits = {}
    for path in _tracked_code_files():
        rel = path.relative_to(REPO).as_posix()
        n = sum(1 for line in path.read_text(errors="replace").splitlines() if SPELLED_READ.search(line))
        if n and rel != HOLDS_THE_PATTERN:
            hits[rel] = n
    assert hits == {}, "read the JSON object of the wire (conftest.on_wire) and not the attribute"


def test_the_installed_sdk_is_the_major_version_that_the_one_file_is_written_for() -> None:
    import importlib.metadata

    import pytest
    pytest.importorskip("mcp", reason="the [mcp-stdio] extra is not installed")
    assert importlib.metadata.version("mcp").split(".")[0] == "2"
