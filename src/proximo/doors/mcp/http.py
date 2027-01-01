"""The core door over the network: the six tools, served where the credentials are.

THIS IS THE DOOR THE TOPOLOGY NEEDS. The stdio door runs where the agent runs, so the token that it serves is on
the box of the agent. The agent could also write the files of the pillars there (the consent grants, the contain
trip, the rate reservations, the arm pair). So serve the same six tools from a host that the agent cannot reach
into. The agent then holds only an endpoint and a bearer. The Proxmox token, the arm pair and the grants stay
behind the door.

    PROXIMO_MCP_HTTP_HOST=0.0.0.0 PROXIMO_MCP_HTTP_TOKEN_FILE=/etc/proximo/door.token \\
        proximo-mcp-http

One perimeter, not two: the app is `perimeter` (below) around the server of the core. The Host guard, the
cross-origin guard and the bearer check are the same code that every network door mounts. The door has its own
variables (`PROXIMO_MCP_HTTP_*`), its own port and its own name in the ledger. `doors/start.py` says which
variables stop a door. A door with no token never starts, on any host. Every row this process writes says
`door: mcp-http`, and the name tag of the process (`PROXIMO_PRINCIPAL`) says who asked. The REST and A2A doors
(`doors/rest.py`, `doors/a2a.py`) are this door's shape over their own perimeters; `doors/start.py` is what the
three share.
"""
from __future__ import annotations

import os
from typing import Any

from proximo.doors.start import main_of, recorder
from proximo.operator import instructions, runbooks, settings
from proximo.vendor import api_tree

DOOR = "mcp-http"
PROG = "proximo-mcp-http"
_HELP = f"the network door needs the [mcp-http] extra: pip install '{api_tree.PACKAGE}[mcp-http]'"
_DEFAULT_HOST = "127.0.0.1"
_DEFAULT_PORT = 41243  # A2A uses 41241 and REST uses 41242; this door uses the next port
_TOKEN_FILE_ENV = "PROXIMO_MCP_HTTP_TOKEN_FILE"  # noqa: S105 -- the name of a variable, not a secret
_MCP_PATH = "/mcp"  # the SDK's default streamable-HTTP path, set here because the guards match it


# The perimeter serves a given MCP server over the Streamable HTTP transport of the SDK. No adapter sits between
# the transport and the server, so a network client gets the same tools, engine and error text as a stdio client.
#
# It fails closed. No bind is served without a bearer token. It compares the bearer in
# constant time on each path except `/healthz`. It checks the Host header against an allowlist and refuses a
# cross-origin POST. `proximo.doors.perimeter` holds these checks, and the REST and A2A doors mount the same ones.
# It turns off the SDK's own DNS-rebind check, so that the allowlist is in one place (see the note in `perimeter`).
def perimeter(url: str | None = None, *, token: str,
              allowed_hosts: list[str] | None = None,
              stateless: bool = True, json_response: bool = False, instance):
    """Build the ASGI application of MCP over streamable HTTP: the perimeter, for a caller that gives its own
    server. `instance` has no default: a perimeter with no server is a TypeError.

    Args:
        url:   The advertised base URL (default ``http://127.0.0.1:41243/``). Its hostname goes into the
               default Host allowlist.
        token: The inbound bearer token, required. Each request to ``/mcp`` (POST message, GET SSE stream,
               DELETE session) requires it. With no token, this function refuses on any host. It does not read
               the environment: the door (``build_app`` below, through ``start.main_of``) loads the token and
               passes it in.
        allowed_hosts: The Host allowlist for the DNS-rebind guard (all modes). The default is the served
               host and the loopback forms. Use ``["*"]`` only behind a trusted reverse proxy (it warns).
        stateless: Serve in the SDK's stateless mode: no session state, and each request is complete. The
               default is True, because this door is for many clients behind a proxy, and no tool needs a
               session. Pass False to serve with sessions.
        json_response: Answer a POST with a plain JSON body and not an SSE stream, for a client that wants it.
        instance: The MCP server to serve (``proximo.doors.mcp.server.build_server()``). Required.

    The returned application has a lifespan (the session manager of the SDK). Serve it with a host that runs the
    lifespan: uvicorn does, and a bare ``httpx.ASGITransport`` does not.
    """
    from starlette.responses import JSONResponse  # noqa: PLC0415
    from starlette.routing import Route  # noqa: PLC0415

    from proximo.doors.mcp import sdk  # noqa: PLC0415
    from proximo.doors.perimeter import escaped_routes, everything_but, guard_middleware  # noqa: PLC0415

    if url is None:
        url = f"http://{_DEFAULT_HOST}:{_DEFAULT_PORT}/"

    # Keep one perimeter. By default, the SDK has its own DNS-rebind guard with a fixed list of loopback hosts
    # with ports. It answers 421 to correct deployments: a public bind with a token, a reverse proxy, or
    # PROXIMO_MCP_HTTP_ALLOWED_HOSTS. It cannot express our list (no bare host, no "*"). The `guard_middleware`
    # stack below does both of its checks (Host, then Origin and Content-Type), so `sdk.http_app` turns it off.
    # The SDK's Content-Type check of a POST stays on.
    app = sdk.http_app(instance, path=_MCP_PATH, stateless=stateless, json_response=json_response)

    async def _healthz(_request):
        return JSONResponse({"ok": True})

    app.router.routes.append(Route("/healthz", _healthz, methods=["GET"]))

    # The shared perimeter stack: TrustedHost, then CrossOriginGuard, then the bearer check. This door chooses
    # only its open path and its 401 body. The SDK builds the Starlette application, so mount the stack after
    # that. `add_middleware` puts each one first, so add them in reverse to get the order of `guard_middleware`.
    # /healthz stays open, as the discovery routes of the other doors do. /mcp is the whole protocol endpoint,
    # and it is protected.
    stack = guard_middleware(
        url, door="MCP-HTTP", token=token, token_env=_TOKEN_FILE_ENV,
        protect=everything_but("/healthz"),     # each other path, known or not, asks for the bearer
        # MCP streamable HTTP is JSON-RPC over HTTP, so its 401 body has the form of the A2A door's.
        unauthorized_body={"jsonrpc": "2.0", "id": None,
                           "error": {"code": -32001, "message": "unauthorized"}},
        allowed_hosts=allowed_hosts,
    )
    # Each answer of a route (frames and structured copy of the SDK, JSON and SSE) leaves with each hidden
    # character as its JSON escape (escape.py). The endpoints and this stack do not change.
    app.router.routes[:] = escaped_routes(list(app.router.routes))
    for cls, args, kwargs in reversed(stack):
        app.add_middleware(cls, *args, **kwargs)
    return app


def build_app(url: str | None = None, *, token: str,
              allowed_hosts: list[str] | None = None, stateless: bool = True,
              json_response: bool = False) -> Any:
    """Build the ASGI application: the six tools behind the shared perimeter. It needs a lifespan host.

    The door serves the operator's instructions and runbooks behind the bearer, and it always has a bearer."""
    from proximo.doors.start import require_token  # noqa: PLC0415
    token = require_token(token, door="MCP-HTTP", token_env=_TOKEN_FILE_ENV)   # first: with no token, nothing is read
    from proximo.doors.mcp.server import build_server  # noqa: PLC0415
    settings.say_not_read()
    return perimeter(url, token=token, allowed_hosts=allowed_hosts, stateless=stateless,
                     json_response=json_response,
                     instance=build_server(instructions=instructions.read_at_start(), runbooks=runbooks.read_at_start(),
                                           record=recorder(PROG), door=DOOR))


def _flag(name: str) -> str:
    return os.environ.get(f"PROXIMO_MCP_HTTP_{name}", "").strip().lower()


def _build(url: str, token: str, allowed: list[str] | None) -> Any:
    return build_app(url, token=token, allowed_hosts=allowed,
                     stateless=_flag("STATELESS") not in {"0", "false", "no", "off"},
                     json_response=_flag("JSON") in {"1", "true", "yes", "on"})


def main(argv: list[str] | None = None) -> int:
    return main_of(PROG, DOOR, prefix="MCP_HTTP", default_port=_DEFAULT_PORT, token_env=_TOKEN_FILE_ENV,
                   help_=_HELP, doc=__doc__ or "", extra_env=", _STATELESS, _JSON", argv=argv,
                   build=_build)


if __name__ == "__main__":
    raise SystemExit(main())
