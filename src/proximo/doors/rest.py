"""The core door as plain HTTP: the six tools as `POST /tools/{name}`, discoverable at
`/openapi.json`, for the apps, dashboards and no-code clients that speak REST and not MCP.

    PROXIMO_REST_HOST=0.0.0.0 PROXIMO_REST_TOKEN_FILE=/etc/proximo/door.token proximo-rest

The door is built from the definitions of the tools (`proximo.core.tools.TOOLS`): the OpenAPI
document has one path for each tool, and its request body is the schema of that tool. Each call
runs `tools.run` (through `doors/dispatch.py`). This door imports no MCP library.

The Host guard, the cross-origin guard and the bearer check are the shared perimeter
(`doors/perimeter.py`). `PROXIMO_SURFACES` is refused, and what else the three network
doors share is said in `doors/start.py`. A door with no token
never starts, on any host. A refused mutation answers 502 with the sentence of the core ("not
armed", the sentence of a held path, the consent id). A rejected request (unknown tool, malformed body)
answers 4xx and leaves a `call_rejected` row.
"""
from __future__ import annotations

import json
from typing import Any

from proximo import __version__, echo
from proximo.core import tools, unwritable
from proximo.core.ledger import clean
from proximo.doors.start import main_of, record_rejection, recorder
from proximo.operator import instructions, runbooks, settings, sites
from proximo.vendor import api_tree

DOOR = "rest"
PROG = "proximo-rest"
_HELP = f"the REST door needs the [rest] extra: pip install '{api_tree.PACKAGE}[rest]'"
DESCRIPTION = (
    "Proximo's governed core over HTTP: six tools that reach every path the four products publish "
    "(find, plan, read, call, and the ledger's entries and verify), the same engine, pillars and "
    "receipts the MCP doors serve. Mutations are PLAN-by-default: without confirm=true you get a "
    "recorded plan, never a change; with it, the call runs only armed."
)
_DEFAULT_HOST = "127.0.0.1"
_DEFAULT_PORT = 41242  # A2A uses 41241, and the REST door uses the next port
_TOKEN_FILE_ENV = "PROXIMO_REST_TOKEN_FILE"  # noqa: S105 -- the name of a variable, not a secret
_WORDS = ("/instructions", "/runbooks")     # the operator's words: protected like the tools


#: The body of a 200 answer when the door cannot give back the answer of a confirmed call (`unwritable.shape`,
#: `unwritable.unknown`): the sentence, `code` and the four facts.
_RAN_BODY: dict[str, Any] = {
    "type": "object",
    "required": ["error", "code", "ran", "intent", "undo", "recorded"],
    "properties": {
        "error": {"type": "string", "description": "The sentence."},
        "code": {"enum": ["ran_answer_unwritable", "ran_unknown"]},
        "ran": {"type": ["boolean", "null"], "description": "true: it ran; null: not known whether it did."},
        "intent": {"type": "string", "description": "The id the call's ledger rows carry."},
        "undo": {"oneOf": [{"type": "object", "required": ["id"], "properties": {"id": {"type": "string"}}},
                           {"type": "null"}], "description": "Its undo capture, as an answer carries it."},
        "recorded": {"type": "boolean", "description": "Whether its outcome (or error) row is in the ledger."},
    },
}


def build_openapi(estate: sites.Estate) -> dict[str, Any]:
    """Build the OpenAPI 3.1 document of the door from the definitions of the tools. It reads nothing.

    Each tool has one path, ``POST /tools/{name}``. The schema of the request body is the schema of
    the tool for `estate` (``Tool.schema``): the arguments that the tool takes on this Proximo. The
    document declares the bearer scheme, so a client knows to authenticate before it gets a 401.
    """
    paths: dict[str, Any] = {}
    for tool in tools.TOOLS:
        schema = tool.schema(estate)
        paths[f"/tools/{tool.name}"] = {
            "post": {
                "operationId": tool.name,
                "summary": tool.name,
                "description": tool.description or "",
                "requestBody": {
                    "required": bool(schema.get("required")),
                    "content": {"application/json": {"schema": schema}},
                },
                "responses": {
                    "200": {"description": "Result (a PLAN for an unconfirmed mutation). Or, for a confirmed call "
                                           "whose answer cannot be handed back, its facts: `code` "
                                           "`ran_answer_unwritable` (the call ran) or `ran_unknown` (the request "
                                           "was sent and no status came back), never to be sent again unread "
                                           "(docs/outcomes.md).",
                            "content": {"application/json": {"schema": {"oneOf": [
                                {"type": "object", "description": "The tool's answer."}, _RAN_BODY]}}}},
                    "400": {"description": "Malformed request (non-object body / missing param)."},
                    "401": {"description": "Missing/invalid bearer token."},
                    "404": {"description": "Unknown tool."},
                    "413": {"description": "Request body too large."},
                    "415": {"description": "Content-Type must be application/json."},
                    "502": {"description": "A refusal (nothing ran), the vendor's error, or a read whose answer "
                                           "could not be written or read: `error` (sanitized). When the vendor "
                                           "answered an error status, its reason beside it under `code` "
                                           "`vendor_error`: `ran` false, `status`, `message`, `errors`."},
                },
            }
        }

    doc: dict[str, Any] = {
        "openapi": "3.1.0",
        "info": {
            "title": "Proximo",
            "version": __version__,
            "description": DESCRIPTION,
        },
        "paths": paths,
    }
    doc["components"] = {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}}
    doc["security"] = [{"bearerAuth": []}]
    return doc


def _refusal_status(facts: dict, status: int) -> int:
    """Return 400 when the vendor answered 400 (a bad request), else `status`. The facts hold the vendor's reason."""
    return 400 if facts.get("status") == 400 else status


# The perimeter serves the tools as plain HTTP:
# - `POST /tools/{name}` with a JSON body
# - `GET /openapi.json`, the OpenAPI document
# - `GET /healthz`
# Each call runs `tools.run`, so it takes the same path through the engine as on each other door. The perimeter
# adds no tools and has no second path for a mutation.
#
# It fails closed. No bind is served without a bearer token. It compares the bearer in
# constant time on each path except `/healthz`. It checks the Host header against an allowlist and refuses a
# cross-origin POST. `proximo.doors.perimeter` holds these checks, and the A2A and MCP-over-HTTP doors mount the
# same ones.
def perimeter(url: str | None = None, *, token: str,
              allowed_hosts: list[str] | None = None, record, estate: sites.Estate | None = None,
              instructions: str | None = None, runbooks: tuple = ()):
    """Build the ASGI application of the REST door, for a caller that gives its own row writer.

    Args:
        url:   The advertised base URL (default ``http://127.0.0.1:41242/``). Its hostname goes into the
               default Host allowlist.
        token: The inbound bearer token, required. Each ``/tools/*`` operation requires it, and the served
               OpenAPI document declares the bearer scheme. With no token, this function refuses on any host.
               This function does not read the token from the environment: the door (``build_app`` below,
               through ``start.main_of``) loads the token and passes it in.
        allowed_hosts: The Host allowlist for the DNS-rebind guard (all modes). The default is the served
               host and the loopback forms. Use ``["*"]`` only behind a trusted reverse proxy (it warns).
        record: The writer of the rejection rows, required: the core door's own (``start.recorder``), or an
               embedder's.
        estate: The estate of this Proximo. When it is not given, this function reads the sites file
               (``sites.at_start``) one time. The arguments of each tool come from it.
        instructions, runbooks: The words of the operator, as the door read them at its start
               (``operator.instructions.read_at_start``, ``operator.runbooks.read_at_start``). Three GET routes serve
               them behind the bearer: ``/instructions``, ``/runbooks``, ``/runbooks/{name}``. With nothing to serve,
               these paths answer the app's own 404 to the bearer, and 401 without it, as each other path. They
               are never in ``/openapi.json``: the document does not say if an operator has words.
    """
    import anyio.to_thread  # noqa: PLC0415, F401 -- only the [rest] extra installs these libraries
    from starlette.applications import Starlette  # noqa: PLC0415
    from starlette.responses import JSONResponse  # noqa: PLC0415
    from starlette.routing import Route  # noqa: PLC0415

    from proximo.doors.perimeter import everything_but, guard_middleware  # noqa: PLC0415

    estate = sites.at_start() if estate is None else estate   # read one time, when the door is built

    if url is None:
        url = f"http://{_DEFAULT_HOST}:{_DEFAULT_PORT}/"

    document = build_openapi(estate)

    async def _serve_openapi(_request):
        return JSONResponse(document)

    async def _healthz(_request):
        return JSONResponse({"ok": True})

    routes = [
        Route("/openapi.json", _serve_openapi, methods=["GET"]),
        Route("/healthz", _healthz, methods=["GET"]),
        Route("/tools/{tool_name}", _tool_route(record, estate), methods=["POST"]),
        *_word_routes(instructions, runbooks),
    ]

    # The shared perimeter stack: TrustedHost, then CrossOriginGuard, then the bearer check. Each network door
    # mounts it, and chooses only its protected paths and its 401 body.
    middleware = guard_middleware(
        url, door="REST", token=token, token_env=_TOKEN_FILE_ENV,
        # a trailing slash on the words' paths meets the bearer before the router
        protect=everything_but("/healthz"),     # each other path, known or not, asks for the bearer
        unauthorized_body={"error": "unauthorized"},
        allowed_hosts=allowed_hosts,
    )
    return Starlette(routes=routes, middleware=middleware)


def _tool_route(record, estate: sites.Estate):
    """The function that answers `POST /tools/{tool_name}`: it runs one call and writes its answer."""
    from starlette.responses import JSONResponse  # noqa: PLC0415

    from proximo.doors import dispatch  # noqa: PLC0415

    class _Answer(JSONResponse):
        """A tool's answer as `JSONResponse` writes it, through `echo.dumps`, the one serialiser at the exit of
        a door. It writes a hidden character as its JSON escape and changes nothing else."""

        def render(self, content: Any) -> bytes:
            return echo.dumps(content, allow_nan=False, indent=None, separators=(",", ":")).encode("utf-8")

    def _ran(message: str, facts: dict, status: int = 502) -> _Answer:
        """Answer for a call whose facts are in `unwritable.shape`: it ran, it did not, or that is not known.

        When the call ran or that is not known, the status is 200, with `code` and the facts as fields beside
        the sentence. A client that retries sends a 5xx call again. For an error status of the vendor (`ran` false:
        it did not run), the answer keeps `status` and has the vendor's reason as the facts."""
        return _Answer({"error": message, "code": unwritable.code_of(facts), **facts},
                       status_code=_refusal_status(facts, status) if facts.get("ran") is False else 200)

    async def _tool(request):
        name = request.path_params["tool_name"]
        raw = await request.body()
        if raw:
            try:
                args = json.loads(raw)
            except ValueError:
                record_rejection(record, DOOR, clean(name), "request body is not valid JSON")
                return JSONResponse({"error": "request body must be a JSON object"}, status_code=400)
        else:
            args = {}
        try:
            result = await dispatch.call(name, args, estate=estate)
        except dispatch.DispatchError as exc:
            if exc.status in (400, 404):
                record_rejection(record, DOOR, clean(name), exc.message)
            if exc.shape:
                return _ran(exc.message, exc.shape, exc.status)
            return _Answer({"error": exc.message}, status_code=exc.status)
        try:
            return _Answer(result)
        except Exception as exc:   # each error from the write: never a bare 500, and a call that ran says that it ran
            said = unwritable.failed(result, exc)
            if said.shape:
                return _ran(str(said), said.shape)
            return _Answer({"error": str(said)}, status_code=500)

    return _tool


def _word_routes(text: str | None, runbooks: tuple) -> list:
    """The routes for the words of the operator, behind the bearer or not at all. No decision uses the words.

    A route exists only when there is something to serve. Else the app answers these paths, with the bearer, with
    its own 404 for each method."""
    from starlette.responses import JSONResponse, PlainTextResponse  # noqa: PLC0415
    from starlette.routing import Route  # noqa: PLC0415

    books = {book.name: book for book in runbooks}

    async def _instructions(_request):
        return PlainTextResponse(text)

    async def _runbooks(_request):
        return JSONResponse([{"name": b.name, "title": b.title, "product": b.product} for b in books.values()])

    async def _runbook(request):
        book = books.get(request.path_params["name"])
        if book is None:                 # the app's own 404, which does not repeat the unknown name
            return PlainTextResponse("Not Found", status_code=404)
        return PlainTextResponse(book.text)

    routes = []
    if text is not None:
        routes.append(Route(_WORDS[0], _instructions, methods=["GET"]))
    if books:
        routes += [Route(_WORDS[1], _runbooks, methods=["GET"]),
                   Route(_WORDS[1] + "/{name}", _runbook, methods=["GET"])]
    return routes


def build_app(url: str | None = None, *, token: str,
              allowed_hosts: list[str] | None = None) -> Any:
    """Build the ASGI application: the six tools behind the perimeter of the REST door."""
    from proximo.doors.start import require_token  # noqa: PLC0415
    token = require_token(token, door="REST", token_env=_TOKEN_FILE_ENV)   # first: with no token, nothing is read
    settings.say_not_read()
    # read the words one time, at build; only the bearer gets them
    return perimeter(url, token=token, allowed_hosts=allowed_hosts, record=recorder(PROG),
                     instructions=instructions.read_at_start(), runbooks=runbooks.read_at_start())


def main(argv: list[str] | None = None) -> int:
    return main_of(PROG, DOOR, prefix="REST", default_port=_DEFAULT_PORT, token_env=_TOKEN_FILE_ENV, help_=_HELP,
                   doc=__doc__ or "", extra_env="", argv=argv,
                   build=lambda url, token, allowed: build_app(url, token=token, allowed_hosts=allowed))


if __name__ == "__main__":
    raise SystemExit(main())
