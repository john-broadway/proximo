"""The mcp seam (proximo.core.doors.mcpcompat) — proven against the INSTALLED SDK (2.x), and stubs.

Every accessor test has teeth both ways: it passes on the 2.x spelling AND raises on the old
(1.x, camelCase) spelling's stub. An accessor that quietly succeeded on both would be the
getattr-with-default vacuous-guard shape these tests exist to forbid.
"""

from __future__ import annotations

import pytest

from proximo.core.doors import mcpcompat as compat


class _Stub:
    """An object carrying exactly the attributes given — nothing else."""

    def __init__(self, **attrs):
        for k, v in attrs.items():
            setattr(self, k, v)


SCHEMA = {"type": "object", "properties": {"x": {"type": "integer"}}}


def test_the_installed_sdk_is_the_supported_major():
    """The seam binds to MCPServer (2.x); the installed metadata must say 2.x too. If they ever
    split, the SDK changed its markers or our map is stale; both are loud news."""
    import importlib.metadata

    from packaging.version import Version

    assert Version(importlib.metadata.version("mcp")).major == 2


# --- accessors: right spelling answers, wrong spelling RAISES ---

def test_tool_input_schema_reads_the_2x_spelling():
    right = _Stub(input_schema=SCHEMA)
    assert compat.tool_input_schema(right) == SCHEMA


def test_tool_input_schema_refuses_the_old_spelling():
    wrong = _Stub(inputSchema=SCHEMA)
    with pytest.raises(AttributeError):
        compat.tool_input_schema(wrong)


def test_result_is_error_reads_the_2x_spelling():
    right = _Stub(is_error=True)
    assert compat.result_is_error(right) is True


def test_result_is_error_refuses_the_old_spelling():
    wrong = _Stub(isError=True)
    with pytest.raises(AttributeError):
        compat.result_is_error(wrong)


def test_annotations_read_only_reads_the_2x_spelling():
    right = _Stub(read_only_hint=False)
    assert compat.annotations_read_only(right) is False


def test_annotations_read_only_refuses_the_old_spelling():
    wrong = _Stub(readOnlyHint=True)
    with pytest.raises(AttributeError):
        compat.annotations_read_only(wrong)


def test_annotations_read_only_passes_none_through():
    assert compat.annotations_read_only(None) is None


# --- against the REAL installed SDK, not stubs ---

def test_tool_input_schema_reads_a_real_wire_tool():
    """mcp.types.Tool constructs by camelCase alias; the accessor must read the schema back
    off the real model."""
    from mcp.types import Tool

    t = Tool(name="t", inputSchema=SCHEMA)
    assert compat.tool_input_schema(t) == SCHEMA


def test_annotations_read_only_reads_a_real_annotations_model():
    from mcp.types import ToolAnnotations

    assert compat.annotations_read_only(ToolAnnotations(readOnlyHint=True)) is True


def test_tool_error_is_catchable_and_wraps_the_in_tool_exception():
    """The wrap contract governed.py leans on: an in-tool exception comes back as a ToolError
    whose message starts 'Error executing tool {name}' with __cause__ intact.
    The SDK raises UnexpectedToolError with the text STRIPPED for anything that is not its own
    ToolError; see test_proximo_error_text_reaches_the_caller for the seam that restores it
    for ProximoError only."""
    import anyio

    srv = compat.make_server("compat-probe", version="0.0.0")

    @srv.tool()
    def boom() -> dict:
        """READ-ONLY probe tool."""
        raise ValueError("inner-detail")

    async def go():
        with pytest.raises(compat.ToolError) as exc:
            await srv.call_tool("boom", {})
        assert "Error executing tool boom" in str(exc.value)
        assert isinstance(exc.value.__cause__, ValueError)

    anyio.run(go)


def test_make_server_advertises_proximos_version_not_the_sdks():
    srv = compat.make_server("compat-probe", version="9.9.9-probe")
    assert srv.version == "9.9.9-probe"


def test_make_server_tool_decorator_accepts_annotations_kwarg():
    """server.py's feature-detect keys on this; the SDK has it."""
    import inspect

    srv = compat.make_server("compat-probe", version="0.0.0")
    assert "annotations" in inspect.signature(srv.tool).parameters



def test_h1_reaches_the_wire_as_an_is_error_result():
    """_handle_call_tool turns a non-MCPError raise into CallToolResult(is_error=True) —
    the property that makes the subclass override reach the client as a pointer."""
    import anyio
    from mcp.server.mcpserver.server import CallToolRequestParams

    srv = compat.make_server("compat-probe", version="0.0.0")

    async def go():
        params = CallToolRequestParams(name="pve_ghost_tool", arguments={})
        result = await srv._handle_call_tool.__func__(srv, None, params)  # noqa: SLF001
        assert compat.result_is_error(result) is True
        assert "unknown tool" in result.content[0].text

    anyio.run(go)


def test_an_in_process_unknown_tool_gets_the_pointer():
    """The subclass intercepts every call, wire and in-process alike: a non-resident name gets
    the ProximoError pointer, never the SDK's own ToolError. If this test fails, the seam's
    interception scope changed."""
    import anyio

    from proximo.core.engine.errors import ProximoError

    srv = compat.make_server("compat-probe", version="0.0.0")

    @srv.tool()
    def resident() -> dict:
        """READ-ONLY probe tool."""
        return {"ok": True}

    async def go():
        with pytest.raises(ProximoError):
            await srv.call_tool("pve_ghost_tool", {})

    anyio.run(go)


# --- ProximoError text through the SDK boundary --------------------------------
# Found 2026-09-19 driving the dogfood server (mcp 2.2.0): a `blocked:lease_expired` refusal came
# back as a bare "Error executing tool proximo_call: Error executing tool pve_guest_power". The SDK
# carries text only for its own ToolError; every other exception is sanitized to the tool
# name. ProximoError is the caller-safe channel by design (backends.py: "never carries secrets";
# _audited_run scrubs URLs into it), so the seam translates exactly that class and nothing else.


def _probe_server():
    import anyio  # noqa: F401 — asserts the runner is present for the callers below

    from proximo.core.engine.errors import ProximoError

    srv = compat.make_server("compat-probe", version="0.0.0")

    @srv.tool()
    def refuse() -> dict:
        """MUTATION probe: raises the caller-safe error class."""
        raise ProximoError("arm lease expired: 'refuse' refused — armed 7203s ago, TTL 3600s; re-arm to continue")

    @srv.tool()
    def crash() -> dict:
        """READ-ONLY probe: raises something that is NOT caller-safe."""
        raise ValueError("inner-detail-sentinel")

    return srv


def test_proximo_error_text_reaches_the_caller():
    import anyio

    from proximo.core.engine.errors import ProximoError

    srv = _probe_server()

    async def go():
        with pytest.raises(compat.ToolError) as exc:
            await srv.call_tool("refuse", {})
        assert "re-arm to continue" in str(exc.value), str(exc.value)
        assert "Error executing tool refuse" in str(exc.value)
        assert isinstance(exc.value.__cause__, ProximoError)

    anyio.run(go)


def test_a_non_proximo_error_stays_sanitized():
    """The control: the seam must not widen exposure. A ValueError keeps the SDK's own contract
    (name only); ONLY ProximoError is translated."""
    import anyio

    srv = _probe_server()

    async def go():
        with pytest.raises(compat.ToolError) as exc:
            await srv.call_tool("crash", {})
        assert "Error executing tool crash" in str(exc.value)
        assert isinstance(exc.value.__cause__, ValueError)
        assert "inner-detail-sentinel" not in str(exc.value), str(exc.value)

    anyio.run(go)


def test_the_cause_walk_follows_proximo_error_rewraps_and_stops_at_a_foreign_one():
    """The seam walks __cause__ through ToolError links only. A tool that re-raises
    `ProximoError(...) from ProximoError` (the two shapes in the tree: vectors.py, pmg_node.py)
    keeps its text. A tool that re-wraps a caught ProximoError as a NON-Proximo
    exception hands the SDK a foreign error and loses the text by the SDK's own rule:
    that is the documented boundary, pinned so a future re-wrap is a visible
    choice, not a silent regression of this seam."""
    import anyio

    from proximo.core.engine.errors import ProximoError

    srv = compat.make_server("compat-probe", version="0.0.0")

    @srv.tool()
    def rewrap_same() -> dict:
        """READ-ONLY probe."""
        try:
            raise ProximoError("inner reason: re-arm to continue")
        except ProximoError as e:
            raise ProximoError(f"outer: {e}") from e

    @srv.tool()
    def rewrap_foreign() -> dict:
        """READ-ONLY probe."""
        try:
            raise ProximoError("inner reason: re-arm to continue")
        except ProximoError as e:
            raise RuntimeError("foreign wrapper") from e

    async def go():
        with pytest.raises(compat.ToolError) as exc:
            await srv.call_tool("rewrap_same", {})
        assert "re-arm to continue" in str(exc.value)
        with pytest.raises(compat.ToolError) as exc:
            await srv.call_tool("rewrap_foreign", {})
        assert "re-arm to continue" not in str(exc.value)

    anyio.run(go)
