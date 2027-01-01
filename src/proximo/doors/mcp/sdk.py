"""The one place that touches the MCP SDK.

`doors/mcp/server.py` gives this module the tools and the prompts as data. It also gives two functions: one
runs a call of a tool, and one builds the text of a prompt. This module makes the SDK's server from them
(`server`), serves it on standard input and output (`run_stdio`), and makes the HTTP application (`http_app`).

The server is the low-level one of the SDK (`mcp.server.lowlevel.Server`). It has no checker for
the arguments of a call: `proximo.core.tools.run` checks them, as on each other door.
The SDK checks the form of an MCP frame: the name of a tool is a string, and the arguments are an object.
It refuses a frame of another form with its own JSON-RPC error, before the door runs.

No other module of Proximo imports `mcp`. When the next major version of the SDK changes a name,
the change is in this file.
"""
from __future__ import annotations

from collections.abc import Awaitable, Callable
from typing import Any

import anyio
from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.server.transport_security import TransportSecuritySettings
from mcp.shared.exceptions import MCPError

from proximo import echo
from proximo.errors import ProximoError


def _written(result: Any) -> dict[str, Any]:
    """Write `result` as the JSON object that the SDK writes.

    An answer that the SDK cannot write (nested too deep) raises here, inside the guard of the door, and not after
    the door returns. The SDK takes the JSON object as it is, and its frame refuses no answer that this write
    accepts. `tests/doors/test_a_deep_answer_is_answered_on_every_door.py` checks each
    depth at that limit on the two MCP doors."""
    return result.model_dump(by_alias=True, mode="json", exclude_none=True)


def answer(value: dict[str, Any]) -> Any:
    """The result of a call that ran: the answer as one block of compact JSON text, plus the structured copy.

    The text keeps each character that is not ASCII (`echo.dumps`). This function raises when the SDK cannot
    write the answer."""
    return _written(types.CallToolResult.model_validate({
        "content": [{"type": "text", "text": echo.dumps(value, separators=(",", ":"))}],
        "structuredContent": value}))


def refusal(sentence: str) -> Any:
    """The result of a call that was refused or that failed: the sentence, marked as an error."""
    return _written(types.CallToolResult.model_validate(
        {"content": [{"type": "text", "text": sentence}], "isError": True}))


def server(name: str, version: str, instructions: str | None, *,
           tools: list[dict[str, Any]],
           call: Callable[[str, Any], Awaitable[Any]],
           prompts: list[dict[str, Any]],
           prompt: Callable[[str, Any], tuple[str, str]]) -> Any:
    """Build the SDK's server.

    - `tools` and `prompts` are the lists that `tools/list` and `prompts/list` answer, in the names of the MCP
      wire.
    - `call(name, arguments)` runs a call and returns `answer(...)` or `refusal(...)`.
    - `prompt(name, arguments)` returns the description and the text of a prompt, or raises a `ProximoError`. Its
      sentence goes to the client as the JSON-RPC error "invalid params".
    """
    listed = types.ListToolsResult(tools=[types.Tool.model_validate(tool) for tool in tools])
    offered = types.ListPromptsResult(prompts=[types.Prompt.model_validate(p) for p in prompts])

    async def on_list_tools(_ctx: Any, _params: Any) -> Any:
        return listed

    async def on_call_tool(_ctx: Any, params: Any) -> Any:
        return await call(params.name, params.arguments)

    async def on_list_prompts(_ctx: Any, _params: Any) -> Any:
        return offered

    async def on_get_prompt(_ctx: Any, params: Any) -> Any:
        try:
            description, text = prompt(params.name, params.arguments)
        except ProximoError as e:
            raise MCPError(types.INVALID_PARAMS, echo.plain(str(e))) from None
        return types.GetPromptResult.model_validate({
            "description": description,
            "messages": [{"role": "user", "content": {"type": "text", "text": text}}]})

    return Server(
        name, version=version, instructions=instructions,
        # The SDK uses a tool's schema to check the `Mcp-Param-*` headers of a call. No argument of Proximo is a
        # header, so return None. Without this, the SDK runs `tools/list` for each call.
        get_tool_input_schema=lambda _name: None,
        on_list_tools=on_list_tools, on_call_tool=on_call_tool,
        on_list_prompts=on_list_prompts, on_get_prompt=on_get_prompt)


def run_stdio(made: Any) -> None:
    """Serve `made` on standard input and output until the client closes the input."""
    async def serve() -> None:
        async with stdio_server() as (read, write):
            await made.run(read, write, made.create_initialization_options())
    anyio.run(serve)


def http_app(made: Any, *, path: str, stateless: bool, json_response: bool) -> Any:
    """The Streamable HTTP application of `made` (Starlette).

    The SDK's own check of the Host header is off: the perimeter checks Host and Origin for each network door,
    from one list."""
    return made.streamable_http_app(
        streamable_http_path=path, stateless_http=stateless, json_response=json_response,
        transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False))
