"""The rule for the log of a door that serves: the log holds no text of a call.

The libraries of a door write their own log lines: the MCP library, the A2A library, httpx and the access log
of uvicorn. Such a line can hold what a caller sent or what Proxmox answered. `withhold` sets one
rule in the process: a record from those libraries keeps its fixed words, its numbers and the names of the six
tools. Each other value becomes `(withheld)`.

`failure_said` writes the door's own line for a failed call: the tool and the type of the error. It never writes
the text of the error.

This module imports no library of a door. Each door that serves uses it.
"""
from __future__ import annotations

import contextlib
import importlib.util
import logging
import os
import re
import traceback
from collections.abc import Callable, Iterator
from typing import Any

from proximo.core import tools
from proximo.errors import ProximoError

#: The names that a record keeps: the six tools.
_TOOL_NAMES = frozenset(tool.name for tool in tools.TOOLS)

#: The loggers of the libraries that run a tool call or call the vendor. The MCP server runs the call, and the task
#: events of the A2A server hold the answer. The line of httpx holds the URL and the vendor's reason phrase. A
#: record from these keeps only its fixed words, its numbers and the names of the tools. It keeps no error text,
#: argument, vendor word or exception message.
#: The transports and the access log follow the same rule, because a session, a path and a query are a caller's
#: text. A line with no values to withhold keeps its words only below WARNING, and only when it is plain words.
_CALL_LOGGERS = ("mcp", "a2a", "httpx", "httpcore", "uvicorn.access")
_PLAIN = re.compile(r"[A-Za-z0-9 .,()/_-]*")
#: The MCP library can also log on the root logger, for example a whole frame that it cannot read
#: (`logging.warning(f"...")`). So the rule finds a root record by the file that logged it.
def _library_folders() -> tuple[str, ...]:
    """The install folders of the two libraries, each with its closing separator.

    The rule applies to a root record only when its file is under one of these folders. A folder with the same
    name elsewhere in a path does not count."""
    dirs: list[str] = []
    for lib in ("mcp", "a2a"):
        try:
            spec = importlib.util.find_spec(lib)
        except (ImportError, ValueError):
            continue
        if spec is not None:
            dirs += [os.path.join(os.path.abspath(d), "") for d in (spec.submodule_search_locations or ())]
    return tuple(dirs)


_CALL_FILES = _library_folders()
_MADE: list[Callable[..., logging.LogRecord]] = []     # the factories that `withhold` set: one per process


def _where(exc: BaseException) -> str:
    frames = traceback.extract_tb(exc.__traceback__)       # keep its type and where it was raised, never its message
    return type(exc).__name__ + (f" at {frames[-1].filename}:{frames[-1].lineno}" if frames else "")


def _held_name(name: str) -> bool:
    return any(name == lib or name.startswith(lib + ".") for lib in _CALL_LOGGERS)     # match at a dot: not `mcpfoo`


def _held_file(path: str | None) -> bool:
    return bool(path) and os.path.abspath(path or "").startswith(_CALL_FILES)


def _withheld(rec: logging.LogRecord) -> logging.LogRecord:      # every record in a process that serves (`withhold`)
    name = rec.name if isinstance(rec.name, str) else ""        # a record with no name must not fail here
    if _held_name(name) or (name == "root" and _held_file(rec.pathname)):
        names = _TOOL_NAMES
        text, literal = rec.msg if isinstance(rec.msg, str) else "(withheld)", False
        # Withhold each value in its place: a formatter that reads them by position (the access log's) still finds
        # the same number of values.
        kept: tuple[Any, ...] = tuple(
            v if (isinstance(v, str) and v in names) or isinstance(v, (int, float)) else "(withheld)"
            for v in (rec.args if isinstance(rec.args, tuple) else ()))
        if not rec.args and (rec.levelno >= logging.WARNING or not _PLAIN.fullmatch(text)):
            text, literal = f"(text withheld) logged at {rec.filename}:{rec.lineno}", True
        elif rec.args:
            try:
                _ = text % kept
            except (TypeError, ValueError, KeyError, OverflowError):
                kept, literal = (), True    # the values do not fit the template: keep only its words, with no `%`
        if rec.exc_info and rec.exc_info[1] is not None:
            text, kept = (text.replace("%", "%%") if literal else text) + " (%s)", (*kept, _where(rec.exc_info[1]))
        elif literal:
            kept = ()      # with no args, logging does not apply `%`, so the words print as they are
        rec.msg, rec.args, rec.exc_info, rec.exc_text = text, kept, None, None
    return rec


@contextlib.contextmanager
def failure_said(name: str) -> Iterator[None]:
    """Log a failed call: that it failed, the tool and the type of the error, never its text.

    For a fault (the error is no `ProximoError` and no refusal of an argument), also log where it was
    raised."""
    try:
        yield
    except Exception as e:
        cause = e.__cause__ if type(e).__name__ == "ToolError" and e.__cause__ is not None else e   # unwrap ToolError
        said = isinstance(cause, ProximoError) or type(cause).__name__ == "ValidationError"
        logging.getLogger("proximo").log(logging.INFO if said else logging.ERROR, "tool %s failed: %s", name,
                                         type(cause).__name__ if said else _where(cause))
        raise


def start() -> None:
    """Set up the log of a door that serves, one time for the process.

    It applies the rule (`withhold`) and writes each line at INFO and above to standard error as `LEVEL: message`.
    A door calls this before it serves (`start.main_of` for a network door, `stdio.main` for the MCP door on
    standard input and output).

    Proximo sets this up itself, because without it a door logs no line below a warning. A process that has its
    own handlers on the root logger keeps them: `logging.basicConfig` then does nothing."""
    withhold()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")


def withhold() -> None:
    """Set the rule in this process, one time. `start` calls it, and `build_server` calls it."""
    make = logging.getLogRecordFactory()
    if make not in _MADE:
        def record(*args: Any, **kwargs: Any) -> logging.LogRecord:
            return _withheld(make(*args, **kwargs))
        _MADE.append(record)
        logging.setLogRecordFactory(record)
