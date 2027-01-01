"""One call of a tool, for a door that serves: the REST door, the A2A door and the two MCP doors.

`call` runs `proximo.core.tools.run` in a worker thread and gives each refusal its kind (`DispatchError`):

- 404 when no tool has that name,
- 400 when the arguments are wrong,
- 502 when the tool refused or failed.

A door maps the kind to the answer of its own protocol.

When a tool fails (502), the door tells the caller this. A `ProximoError` holds the words that Proximo says to a
caller, and it removes secrets when it is made (`proximo.errors`). So its text is the answer: "not armed", the sentence
of a held path, the consent id, the nearest published paths. The door says the first `ProximoError` in the
chain of causes. A chain with none is a fault, and the door says only the type of its root. The message of a
command that timed out is the whole command line.

This module imports no SDK of a door.
"""
from __future__ import annotations

import contextlib
import functools
from typing import Any

from proximo import echo
from proximo.core import tools
from proximo.doors import logs
from proximo.errors import ProximoError
from proximo.operator import sites


class DispatchError(Exception):
    """A call that a door does not answer with the answer of a tool, with its kind as a status.

    404: no tool has that name. 400: the arguments are wrong. 502: the tool refused or failed.
    `message` is safe for the caller: a sentence of Proximo, the text of a `ProximoError`, or the name of a type.
    This class escapes it (`echo.plain`), so each door gives the same text."""

    def __init__(self, status: int, message: str, shape: dict[str, Any] | None = None) -> None:
        message = echo.plain(str(message))
        super().__init__(message)
        self.status = status
        self.message = message
        self.shape = shape          # the facts of a call (`unwritable.shape`): `ran` is true, false or not known


async def call(name: Any, arguments: Any, *, estate: sites.Estate) -> dict[str, Any]:
    """Run one call of a tool for a door that serves, and return its answer.

    `tools.run` runs in a worker thread: a call can wait 600 seconds for Proxmox, and the door must answer other
    requests. The thread has the context of the request, so the call's row names the verified caller.

    Each refusal is a `DispatchError` with a status:

    - 404: no tool has that name (`tools.ToolRefusal`, kind "unknown").
    - 400: the arguments are wrong (`tools.ToolRefusal`, kind "invalid").
    - 502: the tool refused or failed. A `ProximoError` gives its sentence, and its `shape` when it
      has one. Each other error gives only its type: its text can hold the command that ran.
    """
    import anyio.to_thread

    shown = repr(echo.plain(name)) if isinstance(name, str) else "<none>"
    served = isinstance(name, str) and any(tool.name == name for tool in tools.TOOLS)
    try:
        with logs.failure_said(name) if served else contextlib.nullcontext():
            return await anyio.to_thread.run_sync(functools.partial(tools.run, name, arguments, estate=estate))
    except tools.ToolRefusal as e:
        raise DispatchError(404 if e.kind == "unknown" else 400, str(e)) from None
    except Exception as e:  # noqa: BLE001 -- give each error a status here, and raise none again
        spoken = next((c for c in _chain(e) if isinstance(c, ProximoError)), None)
        if spoken is not None:
            raise DispatchError(502, f"tool {shown} failed: {spoken}", getattr(spoken, "shape", None)) from None
        raise DispatchError(502, f"tool {shown} failed: {type(_chain(e)[-1]).__name__}") from None


def _chain(exc: BaseException) -> list[BaseException]:
    out = [exc]
    while out[-1].__cause__ is not None:
        out.append(out[-1].__cause__)
    return out
