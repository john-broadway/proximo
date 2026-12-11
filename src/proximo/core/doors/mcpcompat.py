"""The mcp SDK major seam — resolved ONCE, at import, by the surface we actually use.

Proximo runs on mcp 1.x (FastMCP) and 2.x (MCPServer) from one build. Everything that is
spelled differently between the majors crosses through this module; no other proximo module
may import from `mcp.server.fastmcp` or `mcp.server.mcpserver` directly, and no proximo code
reads a spelled model attribute (`.inputSchema` / `.input_schema`, `.isError` / `.is_error`,
`.readOnlyHint` / `.read_only_hint`) off an SDK object outside the accessors below.

Detection is by IMPORT, not version parse: the 1.x branch imports the exact surface the 1.x
code path uses, so a package that merely CLAIMS a version can't mis-route us — we bind to
what is actually importable (probed against mcp 1.x and 2.0.0, 2026-08-12; the surface facts
live in .scratch/a13-mcp-dual-support-plan-2026-08-12.md).

What is deliberately NOT here: `_tool_manager._tools` access. The private registry survives
2.x with the same spelling and the same internal Tool shape (`.name`/`.parameters`/`.fn`),
so the scoping ladder in door.py stays single-spelled. If a future major renames it, the
loud import failure above is where that port starts.

The accessors are major-aware, never getattr-with-default: a fallback that quietly returns
a default on BOTH majors is the vacuous-guard shape — an AttributeError here means this
module's map is wrong, and it should be loud.
"""

from __future__ import annotations

import contextlib
import contextvars
import functools
import inspect
import json
import logging
import os
import re
import traceback
import weakref
from collections.abc import Callable, Iterator
from typing import TYPE_CHECKING, Any

from proximo.core.engine import rawdoor, unwritable
from proximo.core.engine.errors import ProximoError
from proximo.core.engine.secretfile import redact

if TYPE_CHECKING:  # the checker reads the LOCKED major (2.x); the runtime picks below
    from mcp.server import MCPServer as ServerClass
    from mcp.server.mcpserver.exceptions import ToolError

    MCP_MAJOR = 2
else:
    try:  # mcp 1.x — the fastmcp module IS the 1.x marker; 2.0.0 deleted it.
        from mcp.server.fastmcp import FastMCP as ServerClass
        from mcp.server.fastmcp.exceptions import ToolError

        MCP_MAJOR = 1
    except ImportError:  # mcp 2.x — MCPServer is the FastMCP analog (same decorator/tool()/run surface).
        from mcp.server import MCPServer as ServerClass
        from mcp.server.mcpserver.exceptions import ToolError

        MCP_MAJOR = 2

__all__ = [
    "MCP_MAJOR",
    "compact_result",
    "compact_text_blocks",
    "seal_result",
    "slim_schemas",
    "ServerClass",
    "ToolError",
    "annotations_read_only",
    "in_process_result",
    "init_server_info",
    "make_server",
    "result_is_error",
    "streamable_http_app",
    "tool_annotations_kwargs",
    "tool_input_schema",
]

# Does this SDK's tool() decorator accept `annotations=`? The kwarg arrived well after the 1.24
# floor, so passing it unconditionally is a TypeError on the floor — and CI's 1.x leg runs the
# lock's pin, not the floor, so only this gate (not a green build) protects that path.
TOOL_SUPPORTS_ANNOTATIONS = "annotations" in inspect.signature(ServerClass.tool).parameters


def compact_text_blocks(blocks: Any) -> list[Any]:
    """The same blocks with every text block that holds a JSON object or array re-spelled COMPACT.

    Both SDK majors serialize a tool's dict with `indent=2`, and the text block carries that
    indentation. The answer
    is unchanged (same keys, same order, same values; non-ASCII left whole, not `\\u`-escaped), and
    the structured copy a client reads beside it is not touched. Anything that is not an object or
    an array (a refusal's sentence, a bare number, plain text) is left exactly as it was."""
    out = []
    for block in blocks:
        text = getattr(block, "text", None)
        if isinstance(text, str) and getattr(block, "type", None) == "text":
            try:
                parsed = json.loads(text)
            except ValueError:
                parsed = None
            if isinstance(parsed, (dict, list)):
                squeezed = rawdoor.dumps(parsed, separators=(",", ":"))
                if squeezed != text:
                    block = block.model_copy(update={"text": squeezed})
        out.append(block)
    return out


def compact_result(result: Any) -> Any:
    """`compact_text_blocks` over what an in-process `call_tool` returns, per SDK major: 2.x a
    `CallToolResult`, 1.x the content list or the `(content, structured)` pair."""
    if isinstance(result, tuple) and len(result) == 2 and isinstance(result[0], (list, tuple)):
        return (compact_text_blocks(result[0]), result[1])
    if isinstance(result, (list, tuple)):
        return compact_text_blocks(result)
    content = getattr(result, "content", None)
    if isinstance(content, (list, tuple)):
        return result.model_copy(update={"content": compact_text_blocks(content)})
    return result


#: The MCP library cannot write a lone surrogate in a frame: pydantic refuses it, in the structured copy and the
#: text block alike, and the tools declare an output schema, so a frame without the structured copy is not one
#: to send. An answer holding one is refused on an MCP frame (`unwritable`), and the door goes on.
_ANSWERED_AS_TEXT: contextvars.ContextVar[bool] = contextvars.ContextVar("proximo_answered_as_text", default=False)


@contextlib.contextmanager
def answered_as_text() -> Iterator[None]:
    """An in-process call whose caller writes the answer as text itself (`rawdoor.dumps`: REST, A2A), so an
    answer holding a lone surrogate is handed over, not refused as an MCP frame must refuse it."""
    token = _ANSWERED_AS_TEXT.set(True)
    try:
        yield
    finally:
        _ANSWERED_AS_TEXT.reset(token)


#: The answer a tool body handed the SDK, kept for the server's `call_tool` (a list it sets per call: a worker thread
#: runs the body in a copy of the context, and appends to the same list). Whatever fails after the body returned
#: (the SDK's own model of a result, past the depth it serialises) is then said as `unwritable.failed` of that
#: answer: for a call that ran, that it ran.
_HELD: contextvars.ContextVar[list[Any] | None] = contextvars.ContextVar("proximo_held_answer", default=None)


def _unwritten(e: Any, held: list[Any]) -> ProximoError | None:
    """When the tool body had returned an answer and `e` is not one of Proximo's own sentences, `e` came from the
    SDK's writing of that answer: Proximo's sentence for it (`unwritable.failed`), else None."""
    if held and not isinstance(_bounded_cause(e), ProximoError):
        return unwritable.failed(held[-1], e)
    return None


def whole(fn: Callable[..., Any]) -> Callable[..., Any]:
    """A tool as registered: `fn` itself, except that an answer holding a lone surrogate is handed to the SDK as a
    result Proximo built (its text from `rawdoor.dumps`), since the SDK's own text for a dict cannot write one.
    Every other answer is the dict `fn` returned, untouched. The signature and name are `fn`'s."""
    @functools.wraps(fn)
    def tool(*args: Any, **kwargs: Any) -> Any:
        answer = fn(*args, **kwargs)
        said = unwritable.why(answer, frames=False)   # what no door can write: every door says so, the same way
        if said:
            raise said
        held = _HELD.get()
        if held is not None:
            held.append(answer)
        if not (isinstance(answer, dict) and rawdoor.holds_lone_surrogate(answer)):
            return answer
        from mcp.types import CallToolResult, TextContent
        text = TextContent(type="text", text=rawdoor.dumps(answer, separators=(",", ":")))
        return CallToolResult.model_validate({"content": [text], "structuredContent": answer})  # the wire's names
    return tool


def seal_result(name: str, result: Any) -> Any:
    """THE EXIT: `compact_result`. The answer leaves whole; the structured copy a client reads beside
    the text is the same object. An answer holding a lone surrogate leaves only to a caller that writes it as
    text itself (`answered_as_text`); on an MCP frame it is refused with `unwritable.LONE_SURROGATE`."""
    said = None if _ANSWERED_AS_TEXT.get() else unwritable.why(_structured(result), frames=True)
    if said:
        raise said
    return compact_result(result)


def _structured(result: Any) -> Any:
    if isinstance(result, tuple) and len(result) == 2:
        return result[1]
    return getattr(result, "structured_content" if MCP_MAJOR == 2 else "structuredContent", None)


def _invalid(tool: str, error: Any) -> str:
    """A validation failure as ONE fixed sentence and at most three argument names, escaped and within the
    bound in total that every echo of a caller's names holds (`rawdoor.said_names`), then the count of the
    rest. Pydantic's own text quotes the input (233 KB for a thousand undeclared keys); the names are all a
    caller needs."""
    found = error.errors(include_input=False, include_url=False)
    names = [".".join(str(p) for p in item.get("loc", ())) for item in found]
    more = f" (and {len(names) - 3} more)" if len(names) > 3 else ""
    shown = ", ".join(rawdoor.said_names(names[:3])) + more
    extra = all(item.get("type") == "extra_forbidden" for item in found)
    what = "unexpected arguments" if extra else "invalid arguments"
    return f"Error executing tool {tool}: {what}: {shown}"


def _bounded_cause(e: Any) -> Any:
    """The cause a bounded ToolError keeps: the ProximoError at the bottom of the chain when there is one
    (governed.py reads type(__cause__).__name__), else the SDK error's own cause."""
    cause = e
    while isinstance(cause, ToolError) and cause.__cause__ is not None:
        cause = cause.__cause__
    return cause if isinstance(cause, ProximoError) else e.__cause__


def _bounded(name: str, e: Any) -> Any:
    """THE EXIT FOR AN ERROR, both majors: a ToolError whose text is escaped (`rawdoor.plain`).

    2.x sanitizes every non-ToolError raised inside a tool to "Error executing tool <name>"
    (UnexpectedToolError), so an adopter on that SDK read every refusal (lease expired, consent
    missing, scope, did-you-mean, the read door) as a bare tool name (2026-09-19, dogfood server on
    2.2.0). ProximoError is the caller-safe channel by design (backends.py: never carries secrets;
    _audited_run scrubs URLs into it); its text is kept under the SDK's prefix. Argument validation
    runs in the SDK before the tool body, so a caller value echoed by pydantic never met target_aware's
    checks: such an error becomes one fixed sentence. Anything else is redacted. An unknown tool's
    name is refused by its length (`check_input`) before any refusal quotes it."""
    cause = e
    while isinstance(cause, ToolError) and cause.__cause__ is not None:
        cause = cause.__cause__
    if isinstance(cause, ProximoError):
        said = f"Error executing tool {rawdoor.plain(str(name))}: {rawdoor.plain(str(cause))}"
        facts = getattr(cause, "shape", None)
        # a call that ran: a fixed first line a program reads (`unwritable.CODE` and its facts), then the sentence
        return ToolError(f"{unwritable.first_line(facts)}\n{said}" if facts else said)
    if type(cause).__name__ == "ValidationError":
        return ToolError(rawdoor.plain(_invalid(name, cause)))
    return ToolError(rawdoor.plain(redact(str(e))))


#: Where a library runs a tool call (the MCP server, either major; the A2A server's task events hold the answer) and
#: where the vendor is called (httpx's line: the URL a call asked for, the vendor's reason phrase). A record from these
#: keeps its fixed words, its numbers and the names of the tools served here: no error text, argument, vendor word or
#: exception message.
#: The transports and the access log are held to it too: a session, a path and a query are a caller's text. A line a
#: library built whole (no values to withhold) keeps its words only below WARNING and only if it is plain words.
_CALL_LOGGERS = ("mcp", "a2a", "httpx", "httpcore", "uvicorn.access")
_PLAIN = re.compile(r"[A-Za-z0-9 .,()/_-]*")
#: The MCP library of major 1 also logs on the ROOT logger (`logging.warning(f"...")`, a frame it could not read,
#: whole), so a root record is held by the file that logged it.
_CALL_FILES = tuple(f"{os.sep}{lib}{os.sep}" for lib in ("mcp", "a2a"))
_SERVERS: weakref.WeakSet[Any] = weakref.WeakSet()
_MADE: list[Callable[..., logging.LogRecord]] = []     # the factories `_served` set: one per process


def _where(exc: BaseException) -> str:
    frames = traceback.extract_tb(exc.__traceback__)       # its type and the place it was raised, never its message
    return type(exc).__name__ + (f" at {frames[-1].filename}:{frames[-1].lineno}" if frames else "")


def _withheld(rec: logging.LogRecord) -> logging.LogRecord:      # every record in a process that serves (`_served`)
    name = rec.name if isinstance(rec.name, str) else ""        # a record made with no name: not ours to fault
    if name.startswith(_CALL_LOGGERS) or (name == "root" and any(d in (rec.pathname or "") for d in _CALL_FILES)):
        try:
            names = {n for s in list(_SERVERS) for n in s._tool_manager._tools}
        except (AttributeError, TypeError):
            names = set()       # a server shaped another way: no name is kept, and a log call never raises
        text = rec.msg if isinstance(rec.msg, str) else "(withheld)"
        # THE VALUES STAY WHERE THEY WERE, each withheld in place: a formatter that reads them by position (the
        # access log's does) still finds as many as it was given.
        kept: tuple[Any, ...] = tuple(
            v if (isinstance(v, str) and v in names) or isinstance(v, (int, float)) else "(withheld)"
            for v in (rec.args if isinstance(rec.args, tuple) else ()))
        if not rec.args and (rec.levelno >= logging.WARNING or not _PLAIN.fullmatch(text)):
            text = f"(text withheld) logged at {rec.filename}:{rec.lineno}"
        elif rec.args:
            try:
                _ = text % kept
            except (TypeError, ValueError, KeyError, OverflowError):
                text, kept = text.replace("%", "%%"), ()    # a template its values no longer fit: its fixed words alone
        if rec.exc_info and rec.exc_info[1] is not None:
            text, kept = text + " (%s)", (*kept, _where(rec.exc_info[1]))
        rec.msg, rec.args, rec.exc_info, rec.exc_text = text, kept, None, None
    return rec


@contextlib.contextmanager
def _said_in_log(name: str) -> Iterator[None]:
    """A failed call in the door's log: that it failed, which tool, the type of what stopped it, and for a fault (no
    ProximoError and no argument refusal in its chain) the place it was raised. Never its text."""
    try:
        yield
    except Exception as e:
        cause = e.__cause__ if isinstance(e, ToolError) and e.__cause__ is not None else e   # what `_bounded` kept
        said = isinstance(cause, ProximoError) or type(cause).__name__ == "ValidationError"
        logging.getLogger("proximo").log(logging.INFO if said else logging.ERROR, "tool %s failed: %s", name,
                                         type(cause).__name__ if said else _where(cause))
        raise


def withhold_logs() -> None:
    """Stand the rule in this process, once. A network door calls it before it serves (`guard.serve`): a door that
    builds its server on first use would otherwise log its first requests whole."""
    make = logging.getLogRecordFactory()
    if make not in _MADE:
        def record(*args: Any, **kwargs: Any) -> logging.LogRecord:
            return _withheld(make(*args, **kwargs))
        _MADE.append(record)
        logging.setLogRecordFactory(record)


def _served(server: Any) -> Any:
    _SERVERS.add(server)
    withhold_logs()
    return server


def tool_annotations_kwargs(read_only: bool) -> dict[str, Any]:
    """`annotations=` kwarg for ServerClass.tool(), or {} when this SDK predates the kwarg.

    Construction by camelCase kwargs is alias-safe on both majors (see annotations_read_only);
    on a pre-annotations SDK the hint degrades to absent, same as the derived-marker path."""
    if not TOOL_SUPPORTS_ANNOTATIONS:
        return {}
    from mcp.types import ToolAnnotations

    return {"annotations": ToolAnnotations(readOnlyHint=read_only)}  # pyright: ignore[reportCallIssue] -- alias kwarg


def make_server(name: str, version: str, unknown_tool: Callable[[str], str] | None = None,
                instructions: str | None = None,
                admit: Callable[[], contextlib.AbstractContextManager[Any]] | None = None) -> Any:
    """Construct the per-major server, advertising Proximo's OWN version in `initialize`, and the
    operator's `instructions` there when given (both majors take the same kwarg; None sends none).

    1.x FastMCP leaves the low-level Server.version=None (the handshake would advertise the
    SDK's version); setting the private attribute after construction is the only seam. 2.x
    takes `version=` as a constructor kwarg. On 2.x the returned instance is a subclass whose
    `call_tool` override is the H1 hook: `_handle_call_tool` (the wire) awaits the PUBLIC
    `call_tool`, and a non-MCPError raised there reaches the client as an is_error result —
    so a non-resident name gets the recoverable did-you-mean pointer instead of the SDK's
    dead-end "Unknown tool" (on 1.x, H1 is the low-level handler re-registration at the
    bottom of server.py; this subclass is its 2.x twin, sanctioned seam). `unknown_tool` is
    the door's own pointer text for a name it does not have; the default names the tools
    that ARE registered. `admit` (a door's) is entered around each call to a registered tool: it may refuse the
    call (a ProximoError) and learns when the call ends; a stdio door ending on SIGTERM waits on it.

    Equivalence is WIRE-scoped, deliberately: a client sees the same pointer on both majors.
    The IN-PROCESS `server.call_tool()` differs for a non-resident name — 1.x H1 rewires only
    the wire handler, so in-process callers get the SDK's ToolError("Unknown tool: X"); the
    2.x override intercepts every call, so they get ProximoError(pointer). Embedders calling
    in-process should catch both; the delta is pinned by
    tests/test_mcpcompat.py::test_the_in_process_unknown_tool_delta_is_the_documented_one.
    (proximo's own faces are unaffected: governed 404s on non-residents before dispatching.)
    """
    if MCP_MAJOR == 1:
        class _CompactFastMCP(ServerClass):  # type: ignore[misc,valid-type]
            async def call_tool(self, name: str, arguments: dict, *args: Any, **kwargs: Any) -> Any:
                # The same exit as 2.x: 1.x's own ToolError for a non-resident name quotes it whole
                # (90 KB for a 90,000-character name), so it is raised here after the length check; the
                # class stays the SDK's ToolError (the in-process delta make_server's docstring names).
                if name not in self._tool_manager._tools:  # noqa: SLF001
                    try:
                        rawdoor.check_input("name", name)     # the length is said, the name is not quoted
                    except ProximoError as e:
                        raise ToolError(str(e)) from None
                    raise ToolError(f"Unknown tool: {rawdoor.plain(str(name))}")
                with _said_in_log(name), (admit or contextlib.nullcontext)():
                    held: list[Any] = []
                    token = _HELD.set(held)
                    try:
                        return seal_result(name, await super().call_tool(name, arguments, *args, **kwargs))
                    except unwritable.AnswerUnwritable as e:   # the exit's own refusal (`seal_result`), bounded
                        raise _bounded(name, e) from e
                    except ProximoError:
                        raise
                    except Exception as e:      # ToolError, or anything the SDK raised writing a result
                        said = _unwritten(e, held)
                        if said is not None:
                            raise _bounded(name, said) from said
                        if not isinstance(e, ToolError):
                            raise
                        raise _bounded(name, e) from _bounded_cause(e)
                    finally:
                        _HELD.reset(token)

        server = _CompactFastMCP(name, instructions=instructions)
        server._mcp_server.version = version  # noqa: SLF001  # pyright: ignore[reportAttributeAccessIssue] -- 1.x only
        return _served(server)

    class _GovernedMCPServer(ServerClass):  # type: ignore[misc,valid-type]
        async def call_tool(self, name: str, arguments: dict, context: Any = None) -> Any:  # noqa: A002
            if name not in self._tool_manager._tools:  # noqa: SLF001
                rawdoor.check_input("name", name)             # the length is said, the name is not quoted
                if unknown_tool is not None:
                    raise ProximoError(rawdoor.plain(unknown_tool(str(name))))
                known = ", ".join(sorted(self._tool_manager._tools))  # noqa: SLF001
                raise ProximoError(f"unknown tool {repr(rawdoor.plain(str(name)))}; this server has: {known}")
            with _said_in_log(name), (admit or contextlib.nullcontext)():
                held: list[Any] = []
                token = _HELD.set(held)
                try:
                    return seal_result(name, await super().call_tool(name, arguments, context))
                except unwritable.AnswerUnwritable as e:   # the exit's own refusal (`seal_result`), bounded
                    raise _bounded(name, e) from e
                except ProximoError:
                    raise
                except Exception as e:          # ToolError, or anything the SDK raised writing a result
                    said = _unwritten(e, held)
                    if said is not None:
                        raise _bounded(name, said) from said
                    if not isinstance(e, ToolError):
                        raise
                    raise _bounded(name, e) from _bounded_cause(e)
                finally:
                    _HELD.reset(token)

    return _served(_GovernedMCPServer(name, instructions=instructions, version=version))


def tool_input_schema(tool: Any) -> Any:
    """The JSON schema of a WIRE Tool (mcp.types.Tool) — 1.x `.inputSchema`, 2.x `.input_schema`.

    Not for the internal registry Tool (`_tool_manager._tools` values): that one spells its
    schema `.parameters` on BOTH majors and never crosses this seam.
    """
    return tool.inputSchema if MCP_MAJOR == 1 else tool.input_schema


def init_server_info(init_result: Any) -> Any:
    """InitializeResult's server-identity block — 1.x `.serverInfo`, 2.x `.server_info`."""
    return init_result.serverInfo if MCP_MAJOR == 1 else init_result.server_info


def result_is_error(result: Any) -> bool:
    """CallToolResult's error flag — 1.x `.isError`, 2.x `.is_error`."""
    return result.isError if MCP_MAJOR == 1 else result.is_error


def annotations_read_only(annotations: Any) -> bool | None:
    """ToolAnnotations' read-only hint — 1.x `.readOnlyHint`, 2.x `.read_only_hint`.

    CONSTRUCTION by camelCase kwargs stays alias-safe on both majors and does not cross this
    seam; only reads do.
    """
    if annotations is None:
        return None
    return annotations.readOnlyHint if MCP_MAJOR == 1 else annotations.read_only_hint


def in_process_result(result: Any) -> Any:
    """Normalize the IN-PROCESS `server.call_tool()` return for the faces' renderer.

    1.x FastMCP returns the `(content_blocks, structured_content)` tuple governed._normalize
    already understands — passed through untouched. 2.x returns a CallToolResult; hand back
    its structured dict when the SDK produced one, else the content-block list (a plain-dict
    tool return arrives as one JSON TextContent on 2.x — probed — and _normalize's existing
    parse path renders it identically to 1.x's structured dict).
    """
    if MCP_MAJOR == 1:
        structured = getattr(result, "structuredContent", None)    # a result `whole` built is passed through
        return structured if isinstance(structured, dict) else result
    structured = result.structured_content
    if isinstance(structured, dict):
        return structured
    return list(result.content)


def streamable_http_app(server: Any, *, path: str, stateless: bool, json_response: bool,
                        transport_security: Any) -> Any:
    """The Streamable-HTTP ASGI app, configured per major: 1.x mutates `server.settings`
    before calling (and needs its cached-manager quirk reset); 2.x has no settings object,
    takes the same knobs as kwargs, and builds a fresh manager per call (probed)."""
    if MCP_MAJOR == 1:
        server.settings.streamable_http_path = path
        server.settings.stateless_http = stateless
        server.settings.json_response = json_response
        server.settings.transport_security = transport_security
        # Fresh session manager per app: 1.x FastMCP caches its manager on first use, and a
        # manager's run() is once-per-instance — a second build (tests, embedders) would
        # otherwise crash at lifespan start, and the settings above would silently not apply.
        # Private-attr reach; the 1.x SDK exposes no reset. 2.x needs none of this.
        server._session_manager = None  # noqa: SLF001
        return server.streamable_http_app()
    return server.streamable_http_app(
        streamable_http_path=path,
        stateless_http=stateless,
        json_response=json_response,
        transport_security=transport_security,
    )


_SCHEMA_MAPS = ("properties", "$defs", "definitions", "patternProperties")   # name -> schema
_VALUES = ("enum", "const", "default", "examples", "required")                    # data, not schema


def _slim(node: Any, names: bool = False) -> Any:
    """A schema as a model needs it: no `title` (pydantic repeats every name as one), no `default:
    null` and no `anyOf [X, null]` wrapper (an argument that may be left out is simply not required),
    no `additionalProperties`. Only SCHEMA KEYWORDS go: the keys of a `properties` map are argument
    NAMES (an argument called `title` or `default` stays), and an enum, a default or a required list
    is data. The ARGUMENT MODEL is untouched: validation and the undeclared-name refusal read that,
    not this."""
    if isinstance(node, list):
        return [_slim(x) for x in node]
    if not isinstance(node, dict):
        return node
    if names:                                   # a name -> schema map: every key is a name, kept
        return {k: _slim(v) for k, v in node.items()}
    out: dict[str, Any] = {}
    for k, v in node.items():
        if k in ("title", "additionalProperties") or (k == "default" and v is None):
            continue
        out[k] = v if k in _VALUES else _slim(v, names=k in _SCHEMA_MAPS)
    options = out.get("anyOf")
    if isinstance(options, list) and len(options) == 2 and {"type": "null"} in options:
        keep = next(o for o in options if o != {"type": "null"})
        out.pop("anyOf")
        out.update(keep if isinstance(keep, dict) else {})
    return out


def slim_schemas(server: Any) -> None:
    """Hand the model the slim schema of every registered tool (see `_slim`). The registry Tool's
    `.parameters` is what both majors put on the wire as the input schema."""
    for tool in server._tool_manager.list_tools():  # noqa: SLF001 -- the seam's sanctioned reach
        tool.parameters = _slim(tool.parameters)


def forbid_undeclared(server: Any) -> None:
    """Every registered tool REFUSES an argument its signature does not declare (both majors).

    The SDK's argument model ignores an unknown key by default, so a call carrying one ran as if
    the key were absent. On a box where the core door does not advertise `target`, `proximo_call ...
    target=<box> confirm=true` dropped the target and ran on the ENV box under the env box's arm.
    The class is wider than that one name: a misspelt `wait` or `fields` vanished the same way.
    Applied after registration, so the published input schema is unchanged; the refusal is
    pydantic's `extra_forbidden`, which the REST and A2A dispatch already maps to a 400.
    """
    for tool in server._tool_manager.list_tools():  # noqa: SLF001 -- the seam's sanctioned reach
        model = tool.fn_metadata.arg_model
        model.model_config["extra"] = "forbid"
        model.model_rebuild(force=True)
