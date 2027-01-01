"""What checks a caller of a network door: the token, the host, the origin, the size of the body.

The three network doors (MCP on HTTP, REST, A2A) control Proxmox. So they share the checks here, and no door
has its own copy:

  - The bearer token is compared in constant time. Each door names the paths that it leaves open: `/healthz` on
    REST and on MCP on HTTP, the card routes on A2A. Each other path asks for the bearer.
  - The Host header is checked against the allowed hosts, and a request from another origin is refused.
  - A body larger than the limit is refused.

This module needs the extra of a network door (it imports starlette). How a door starts, and the
rule that a network door does not start without a token, are in `doors/start.py`, which needs no extra.
"""

from __future__ import annotations

import hmac
import ipaddress
import warnings
from collections.abc import Callable
from urllib.parse import urlparse

from starlette.middleware import Middleware
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.responses import JSONResponse
from starlette.routing import Route

from proximo.doors.escape import EscapeHidden
from proximo.doors.start import require_token

LOCALHOST_ADDRS = frozenset({"127.0.0.1", "localhost", "::1"})

# A browser request with one of these `Sec-Fetch-Site` values is a cross-origin forgery against our loopback door.
# Modern browsers set the header. Other clients (curl, the a2a-sdk, the OpenAPI client) never send it, so the check
# does not affect them. "same-origin" (a same-origin XHR) and "none" (a URL that the user typed) are allowed.
_CROSS_ORIGIN_FETCH_SITES = frozenset({"cross-site", "same-site"})


def _origin_is_cross(origin: str, host: str | None) -> bool:
    """True when the ``Origin`` header does not match the server's own host.

    This check adds to the ``Sec-Fetch-Site`` check. A browser that sends no Fetch Metadata still sends ``Origin``
    on a cross-origin POST, also on a POST with no body and no Content-Type. Other clients (curl, the a2a-sdk, the
    OpenAPI client) send no ``Origin``, so this function does not see them. ``Origin: null`` (a sandboxed iframe
    or file://) counts as cross-origin.
    """
    parts = urlparse(origin)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        return True  # "null", protocol-relative or malformed: fail closed
    return parts.netloc.lower() != (host or "").strip().lower()

def _guarded_paths(scope) -> tuple[str, ...]:
    """Return each spelling of the request's path that `protect` must check.

    It returns the full path. When an embedder mounts the door under a prefix (a Starlette `Mount` sets
    `root_path`), it also returns the path that the mounted application routes on. It removes the prefix by whole
    segments, as the router of Starlette does. A guard that checks only the full path misses `/tools/...` under a
    mount at `/proximo`, and lets the request pass with no check. With both spellings, a mount can add protection
    and can never remove it.
    """
    path = scope["path"]
    root = scope.get("root_path") or ""
    if root and path.startswith(root) and path[len(root):len(root) + 1] in ("/", ""):
        return (path, path[len(root):] or "/")
    return (path,)


class EverythingBut:
    """A `protect` for a door that opens only the discovery routes that it names before the bearer check.

    Each other path, known or unknown, asks for the bearer. So a caller with no bearer does not learn which paths
    exist: each gets a 401, never a 404. It matches the exact spelling, so a path with a trailing slash is not the
    route."""

    def __init__(self, open_paths: tuple[str, ...]) -> None:
        self.open_paths = frozenset(open_paths)

    def __call__(self, path: str) -> bool:
        return path not in self.open_paths


def everything_but(*open_paths: str) -> EverythingBut:
    return EverythingBut(open_paths)


def _is_protected(protect: Callable[[str], bool], scope) -> bool:
    if isinstance(protect, EverythingBut):   # open only on the route's own spelling, so a mount only adds protection
        return not any(p in protect.open_paths for p in _guarded_paths(scope)[-1:])
    return any(protect(p) for p in _guarded_paths(scope))


# The largest request body of a call. Parameters are small: a larger body is a mistake or an attempt to fill memory.
# The guard refuses it before it buffers the body, a cheap defence against denial of service.
MAX_BODY_BYTES = 128 * 1024


def default_allowed_hosts(url: str) -> list[str]:
    """The Host allowlist for the DNS-rebind guard: the served host and the loopback forms, each one time."""
    hosts = set(LOCALHOST_ADDRS)
    host = urlparse(url).hostname
    if host:
        hosts.add(host)
    return sorted(hosts)


def host_patterns(hosts: list[str]) -> list[str]:
    """*hosts* as the Host check sees them: each IPv6 literal also in its bracketed forms.

    A client that dials ``http://[::1]:8080/`` sends ``Host: [::1]:8080``, and the Host check compares ``[::1]``
    with the brackets. The loopback default, ``urlparse(url).hostname`` and the list of an operator name the
    address without brackets. Without the bracketed forms, a caller cannot reach a door on an IPv6 address by
    that address.

    Each IPv6 literal keeps its own spelling and gets two bracketed forms: as written, and compressed. A client
    sends the compressed form, also when it dialed ``[0:0:0:0:0:0:0:1]``. The bracketed forms have no zone id,
    because a Host header has none and the check cannot parse one. A name, an IPv4 address and a wildcard pass
    through as they are, in order. This function never adds a wildcard.
    """
    out: list[str] = []
    for h in hosts:
        forms = [h]
        bare = h[1:-1] if h.startswith("[") and h.endswith("]") else h
        if ":" in bare:
            unzoned = bare.split("%", 1)[0]
            try:
                addr = ipaddress.IPv6Address(unzoned)
            except ValueError:
                pass                              # for example `name:port`: do not rewrite it
            else:
                forms += [f"[{unzoned.lower()}]", f"[{addr.compressed}]"]
        out.extend(f for f in forms if f not in out)
    return out


def guard_middleware(url: str, *, door: str, token: str, token_env: str, protect: Callable[[str], bool],
                     unauthorized_body: dict, allowed_hosts: list[str] | None = None) -> list[Middleware]:
    """The one perimeter stack that each network door mounts. The order matters.

    From the outside to the inside, each always on:

    1. ``TrustedHostMiddleware``, the DNS-rebind guard: it refuses a bad Host before anything else runs.
    2. :class:`CrossOriginGuardMiddleware`, the defence against cross-site request forgery on loopback.
    3. :class:`BearerAuthMiddleware`: discovery paths stay open through *protect*.

    A door chooses only *protect* (which paths it guards) and the 401 body of its protocol. The doors share all
    else, so they cannot drift apart. ``allowed_hosts=["*"]`` turns the Host guard off and warns. Use it only
    behind a trusted reverse proxy that checks Host.
    """
    token = require_token(token, door=door, token_env=token_env)
    hosts = host_patterns(allowed_hosts or default_allowed_hosts(url))
    if "*" in hosts:
        warnings.warn(
            f"PROXIMO {door} host allowlist contains '*': the DNS-rebind and Host protection is off; "
            "any Host header is accepted. Only safe behind a trusted reverse-proxy that validates "
            "Host.", stacklevel=2,
        )
    return [
        Middleware(TrustedHostMiddleware, allowed_hosts=hosts),
        Middleware(CrossOriginGuardMiddleware, protect=protect),
        Middleware(BearerAuthMiddleware, token=token, protect=protect, unauthorized_body=unauthorized_body),
    ]


class BearerAuthMiddleware(BaseHTTPMiddleware):
    """Require ``Authorization: Bearer <token>`` on the paths that *protect* selects.

    Discovery routes that name no path (agent card, healthz) stay open, so that a client can learn how to
    authenticate. Each door gives the body of its 401 (*unauthorized_body*): a JSON-RPC error for A2A, a plain
    error object for HTTP.
    """

    def __init__(self, app, *, token: str, protect: Callable[[str], bool],
                 unauthorized_body: dict) -> None:
        super().__init__(app)
        self._token = token
        self._protect = protect
        self._body = unauthorized_body

    async def dispatch(self, request, call_next):
        if _is_protected(self._protect, request.scope):
            scheme, _, presented = request.headers.get("authorization", "").partition(" ")
            if scheme.lower() != "bearer" or not presented or not hmac.compare_digest(presented, self._token):
                return JSONResponse(self._body, status_code=401,
                                    headers={"WWW-Authenticate": "Bearer"})
        return await call_next(request)


class CrossOriginGuardMiddleware(BaseHTTPMiddleware):
    """Refuse a cross-origin POST from a browser to a path that can mutate (defence against forgery on localhost).

    Each web page that the operator opens can reach an HTTP server on loopback. A cross-origin page can send a
    form or a ``fetch`` with a Content-Type that CORS safelists (text/plain, form-urlencoded, multipart). The
    browser sends no CORS preflight, and the page needs no response, so the same-origin policy does not stop it.
    The Host allowlist does not stop it, because the page calls 127.0.0.1 with the correct Host. These checks
    on protected POSTs fail closed:

      1. ``Sec-Fetch-Site: cross-site`` or ``same-site``: refuse (403). Modern browsers set it on a forged
         request. API clients that are not browsers never send it.
      1b. An ``Origin`` header that does not match the server's own host: refuse (403). A browser that sends no
         Fetch Metadata still sends ``Origin`` on a cross-origin POST, also on a POST with no body and no
         Content-Type. Clients that are not browsers send no ``Origin``.
      2. A request with a body whose Content-Type is not ``application/json``: refuse (415). A browser cannot set
         ``application/json`` cross-origin without a preflight. This application serves no CORS headers, so the
         preflight fails and the browser does not send the request. Each correct client (the generated OpenAPI
         client, curl with ``-H``, the a2a-sdk) sends ``application/json``. A request with no body carries no
         parameters of a mutation, so this check passes it.

    It also refuses a body that is too large (413) before it buffers the body. It guards only POST: GET discovery
    routes cannot mutate.
    """

    def __init__(self, app, *, protect: Callable[[str], bool]) -> None:
        super().__init__(app)
        self._protect = protect

    async def dispatch(self, request, call_next):
        if request.method == "POST" and _is_protected(self._protect, request.scope):
            if request.headers.get("sec-fetch-site", "").lower() in _CROSS_ORIGIN_FETCH_SITES:
                return JSONResponse({"error": "cross-origin request refused"}, status_code=403)

            origin = request.headers.get("origin")
            if origin is not None and _origin_is_cross(origin, request.headers.get("host")):
                return JSONResponse({"error": "cross-origin request refused"}, status_code=403)

            cl = request.headers.get("content-length")
            has_body = (cl not in (None, "0")) or "transfer-encoding" in request.headers
            if has_body:
                media_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
                if media_type != "application/json":
                    return JSONResponse(
                        {"error": "Content-Type must be application/json"}, status_code=415)
                # Before it buffers, the guard can check the size only from a declared Content-Length. A chunked
                # body has none, and the handler can then buffer it without a limit. So each body needs a
                # usable Content-Length.
                if cl is None or not cl.isdigit():
                    return JSONResponse(
                        {"error": "Content-Length required (chunked request bodies are not accepted)"},
                        status_code=411)
                if int(cl) > MAX_BODY_BYTES:
                    return JSONResponse({"error": "request body too large"}, status_code=413)
        return await call_next(request)


def escaped_routes(routes: list) -> list:
    """Return the same routes, each with `EscapeHidden` (escape.py) on its answer.

    A hidden character in a JSON or SSE body that a library writes leaves as its JSON escape. This function builds
    each route again from its public parts, with the wrapper as its middleware. The endpoint and the perimeter
    stack do not change. It refuses a route of another type, because it cannot wrap it."""
    out = []
    for route in routes:
        if type(route) is not Route:
            raise TypeError(f"cannot cover a {type(route).__name__} at its exit")
        out.append(Route(route.path, route.endpoint, methods=route.methods, name=route.name,
                         include_in_schema=route.include_in_schema, middleware=[Middleware(EscapeHidden)]))
    return out
