"""The part that the two MCP doors share: the server with the six tools and the prompts.

`build_server` makes it from the definitions of the tools (`proximo.core.tools.TOOLS`) and from the
runbooks of the operator. Each call of a tool runs `proximo.core.tools.run` through `doors/dispatch.py`, as on
the REST and A2A doors. So a refusal has the same sentence on each door. `doors/mcp/stdio.py` serves the server
on standard input and output. `doors/mcp/http.py` serves it on the network.

`doors/mcp/sdk.py` is the one place that touches the MCP SDK, and this module imports it only when a door is
built (`_sdk`). Importing this module loads nothing more than `import httpx` does, and
`tests/doors/test_the_core_runs_with_no_model.py` checks this. A missing SDK gives one line that names the
package, never a traceback.

What only an MCP door does is here:
- A door that is ending takes no new call (`admit`).
- The MCP library cannot write a lone surrogate in a frame, so an answer that holds one is refused.
- A call that ran and whose answer cannot be written says that it ran, on a first line that a
  program reads (`unwritable.first_line`).
"""
from __future__ import annotations

import contextlib
from collections.abc import Callable
from typing import Any

from proximo import __version__, echo
from proximo.core import tools, unwritable
from proximo.core.ledger import door_part
from proximo.doors import dispatch, logs
from proximo.errors import ProximoError
from proximo.operator import runbooks, sites
from proximo.operator.instructions import served as instructions_served
from proximo.vendor import api_tree

_HELP = f"the MCP door needs the [mcp-stdio] extra: pip install '{api_tree.PACKAGE}[mcp-stdio]'"


def tools_listed(estate: sites.Estate) -> list[dict[str, Any]]:
    """The answer to `tools/list`, in the names of the MCP wire.

    The permission policy of a client reads `readOnlyHint`. `proximo_call` is the one tool that can change
    something."""
    return [{"name": tool.name, "description": tool.description, "inputSchema": tool.schema(estate),
             "outputSchema": {"type": "object", "additionalProperties": True},
             "annotations": {"readOnlyHint": tool.read_only}} for tool in tools.TOOLS]


def prompts_listed(books: tuple[runbooks.Runbook, ...]) -> list[dict[str, Any]]:
    """The answer to `prompts/list`, in the names of the MCP wire: one prompt for each runbook of the operator.

    Proximo has no runbook of its own (`docs/NAMES.md`, section 3). A runbook is fixed text, so a prompt takes no
    arguments."""
    return [{"name": book.name, "description": runbooks.DESCRIPTION, "title": book.title, "arguments": []}
            for book in books]


def prompt_text(books: tuple[runbooks.Runbook, ...], name: Any, arguments: Any) -> tuple[str, str]:
    """The description and the text of the prompt `name`.

    Raise `ProximoError` when no prompt has that name, or when the caller gives arguments. The sentence does not
    repeat a value of the caller."""
    book = next((b for b in books if isinstance(name, str) and b.name == name), None)
    if book is None:
        raise ProximoError("no prompt has that name")
    if arguments not in (None, {}):
        raise ProximoError(f"{book.name} takes: no arguments")
    return runbooks.DESCRIPTION, book.text


def _record_rejection(record: Callable[..., Any] | None, door: str, name: Any, reason: str) -> None:
    """Write the `call_rejected` row of a call that was refused before a tool ran, as the REST and A2A doors do.

    The row holds the name of a tool as it is. Any other name is text of the caller, so the row holds its length
    and its fingerprint, or only its type. A failure to write the row does not change the refusal."""
    if record is None:
        return
    if isinstance(name, str) and any(tool.name == name for tool in tools.TOOLS):
        tool = name
    elif isinstance(name, str):
        tool = f"<unknown tool: {len(name)} chars sha256:{echo.fingerprint(name)}>"
    else:
        tool = f"<{type(name).__name__}>"
    with contextlib.suppress(Exception):
        record("call_rejected", part=door_part(door), outcome="rejected", detail={"reason": reason, "tool": tool})


def _sdk() -> Any:
    """Import `doors/mcp/sdk.py`. A missing SDK gives one line that names the package."""
    try:
        from proximo.doors.mcp import sdk  # noqa: PLC0415 -- it imports the SDK: load it only when a door needs it
    except ImportError as e:
        raise ProximoError(_HELP) from e
    return sdk


def caller(*, estate: sites.Estate, admit: Any = None, record: Callable[..., Any] | None = None,
           door: str = "mcp-stdio") -> Callable[[str, Any], Any]:
    """Return the function that runs one `tools/call`.

    The function takes the name of a tool and the arguments as the client sent them. It returns the result as the
    JSON object that the MCP wire carries. It does not raise: a refusal or a failure is a result marked as an
    error. The parameters of `caller` are those of `build_server`."""
    sdk = _sdk()

    async def call(tool: str, arguments: Any) -> Any:
        try:
            with (admit or contextlib.nullcontext)():
                value = await dispatch.call(tool, {} if arguments is None else arguments, estate=estate)
        except dispatch.DispatchError as e:
            if e.status in (400, 404):
                # the sentence of a name that is not a tool quotes the name, so the row holds a fixed reason
                _record_rejection(record, door, tool, "unknown tool" if e.status == 404 else e.message)
            # for a call with facts (`unwritable.shape`): a fixed first line that a program reads, then the sentence
            return sdk.refusal(f"{unwritable.first_line(e.shape)}\n{e.message}" if e.shape else e.message)
        except ProximoError as e:           # the gate of the door refused the call
            return sdk.refusal(echo.plain(str(e)))
        try:
            said = unwritable.why(value, frames=True)     # no MCP frame can hold a lone surrogate
            if said:
                raise said
            return sdk.answer(value)
        except Exception as e:  # noqa: BLE001 -- say each error from the write of an answer, and raise none
            said = unwritable.failed(value, e)
            sentence = echo.plain(f"tool {tool!r} failed: {said}")
            return sdk.refusal(f"{unwritable.first_line(said.shape)}\n{sentence}" if said.shape else sentence)
    return call


def build_server(name: str = "proximo", *, instructions: str | None = None,
                 runbooks: tuple[runbooks.Runbook, ...] = (), admit: Any = None,
                 estate: sites.Estate | None = None, record: Callable[..., Any] | None = None,
                 door: str = "mcp-stdio") -> Any:
    """The MCP server with the six tools and the prompts.

    - `instructions` and `runbooks` are the words of the operator, as a door read them at its start
      (`operator.instructions.read_at_start`, `operator.runbooks.read_at_start`). This function reads no environment for
      them, so with none it serves none.
    - `admit` is the gate of the door around each call. It can refuse the call (a `ProximoError`), and it learns
      when the call ends.
    - `estate` is the estate of this Proximo. When it is not given, this function reads the sites file
      (`sites.at_start`), and a Proximo with no sites file is an error.
    - `record` writes a row of the ledger, and `door` is the name of the door in that row. With them, a call that
      is refused before a tool runs leaves a `call_rejected` row.
    """
    sdk = _sdk()
    estate = sites.at_start() if estate is None else estate
    books = tuple(runbooks)       # the operator's runbooks: text about the six tools, with no authority

    def prompt(asked: str, arguments: Any) -> tuple[str, str]:
        return prompt_text(books, asked, arguments)

    logs.withhold()
    return sdk.server(name, __version__, instructions_served(instructions), tools=tools_listed(estate),
                      call=caller(estate=estate, admit=admit, record=record, door=door),
                      prompts=prompts_listed(books), prompt=prompt)
