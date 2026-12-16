"""Proximo A2A server application factory + ``proximo-a2a`` entrypoint.

Wires the A2A SDK's request-handler stack into a Starlette ASGI app. The executor
(``ProximoAgentExecutor``) is imported from the sibling ``.executor`` module; this module owns
the plumbing (routes, card, handler, auth); the ``proximo-a2a`` entry is ``proximo.core.doors.a2a.door``.

Security model (fail-closed, like the rest of Proximo):
  - Default bind is loopback (``127.0.0.1``) — not reachable off-box.
  - The A2A face is a network CONTROL PLANE over Proxmox. Binding it to any non-localhost address
    is REFUSED unless an auth token is configured (``PROXIMO_A2A_TOKEN_FILE``) — a hard error, not a
    warning. "Exposed by accident" is structurally impossible.
  - When a token is configured, the JSON-RPC control endpoint requires ``Authorization: Bearer
    <token>`` (constant-time compared). The agent card stays readable so A2A clients can discover
    how to authenticate.
"""

from __future__ import annotations

import os
from urllib.parse import urlparse

from a2a.server.agent_execution import AgentExecutor
from a2a.server.request_handlers import DefaultRequestHandler
from a2a.server.routes.agent_card_routes import create_agent_card_routes
from a2a.server.routes.jsonrpc_routes import create_jsonrpc_routes
from a2a.types.a2a_pb2 import Task
from a2a.utils.errors import TaskNotCancelableError, UnsupportedOperationError
from starlette.applications import Starlette
from starlette.responses import JSONResponse
from starlette.routing import Route

from proximo.core.engine.principal import ledger_principal
from proximo.core.engine.secretfile import refuse_exposed_secret

from ..guard import escaped_routes, everything_but, guard_middleware, require_auth_for_public
from . import store as door_store
from .card import RUNBOOK_PREFIX, build_agent_card, extended_card
from .executor import ProximoAgentExecutor
from .signing import OperatorKey, jwks, load_operator_key
from .store import DoorTaskStore

_DEFAULT_HOST = "127.0.0.1"
_DEFAULT_PORT = 41241
_TOKEN_FILE_ENV = "PROXIMO_A2A_TOKEN_FILE"  # noqa: S105 -- env var NAME, not a secret value
_SIGNING_KEY_ENV = "PROXIMO_A2A_SIGNING_KEY_FILE"  # noqa: S105 -- env var NAME, not a secret value
_JWKS_PATH = "/.well-known/jwks.json"

# The perimeter primitives (is_public / default_allowed_hosts / token loading / the bearer
# middleware / the public-bind refusal) live in ``proximo.core.doors.guard`` — shared with the HTTP
# face so the fail-closed contract cannot drift between transports.


def _load_signing_key() -> OperatorKey | None:
    """Load the operator's A2A signing key from ``PROXIMO_A2A_SIGNING_KEY_FILE`` (by path).

    Returns None when the env var is unset (the card is served unsigned — opt-in). Fails LOUD
    (RuntimeError) if the var is set but the key is missing/unreadable or not an EC P-256 key —
    never silently serve unsigned when signing was intended.
    """
    path = os.environ.get(_SIGNING_KEY_ENV)
    if not path:
        return None
    refuse_exposed_secret(path, f"{_SIGNING_KEY_ENV} signing-key file")
    try:
        return load_operator_key(path)
    except (OSError, ValueError) as e:
        raise RuntimeError(f"{_SIGNING_KEY_ENV}={path!r} could not be loaded: {e}") from e


def _jwks_url(rpc_url: str) -> str:
    """Absolute URL of the JWKS endpoint (root ``/.well-known/jwks.json``) for the signature's jku."""
    p = urlparse(rpc_url)
    return f"{p.scheme}://{p.netloc}{_JWKS_PATH}"


def _require_auth_for_public(host: str | None, token: str | None, *, where: str) -> None:
    """FAIL-CLOSED guard: refuse a non-localhost A2A control plane that has no auth token.

    Delegates to the shared guard refusal (raises ValueError, never a warning). Fires from BOTH
    the bind path (the console shim) and the application factory (``build_app``, on the advertised URL) so it
    can't be sidestepped via the uvicorn ``--factory`` path (defense-in-depth).
    """
    require_auth_for_public(host, token, where=where, face="A2A", token_env=_TOKEN_FILE_ENV)


ONE_MESSAGE_PER_TASK = "this door takes one message per task; send a new message without a task id"
CANCEL_REFUSED = "this door does not cancel a call; it runs to its end"
LIST_REFUSED = "this door lists tasks only to a verified caller; read a task by its id with GetTask"


def _without_history(result):
    """The handler's answer with no message in it: a copy of a task, its history cleared. The SDK
    answers a send from its own copy of the task, which the store's seam does not see."""
    if isinstance(result, Task):
        out = Task()
        out.CopyFrom(result)
        out.ClearField("history")
        return out
    return result


def _verified_caller() -> str:
    """The caller the perimeter's badge camera verified for this request, or "" (a bare bearer)."""
    who = ledger_principal()
    return who["id"] if who is not None and who.get("via") == "verified" else ""


class _EndsItsTask(AgentExecutor):
    """The door's executor, telling the store when each call has returned, however it ended."""

    def __init__(self, inner: AgentExecutor, store: DoorTaskStore) -> None:
        super().__init__()
        self._inner, self._store = inner, store

    async def execute(self, context, event_queue) -> None:
        try:
            await self._inner.execute(context, event_queue)
        finally:
            self._store.ended(context.task_id or "")

    async def cancel(self, context, event_queue) -> None:
        await self._inner.cancel(context, event_queue)


class _OneMessagePerTask(DefaultRequestHandler):
    """The SDK's handler, refusing a message that names a task id before anything runs.

    Every call this door takes opens its own task. A message naming a task id (one still running,
    one finished, or none at all) is refused here, before the task is looked up or the executor
    runs, so nothing is dispatched for it and nothing of it is kept in any task's history. A
    message the store has no place for is refused the same way, with the store's sentence for its
    bound or, for a verified caller, its own bound, as they stand then. The caller's context id is
    dropped, so the task gets the door's own: a call here is one message, with no conversation for
    a context to group, and the caller's text is not kept.

    A cancel is refused before the SDK reaches the task: the call it names is left to run to its
    end and keeps its answer.

    A caller reads only its own tasks (the store keeps each under the caller that sent it). With
    no verified caller every holder of the bearer is one caller, so ListTasks is refused there:
    a task is read by the id its send was given.
    """

    def __init__(self, *, agent_executor: AgentExecutor, task_store: DoorTaskStore, **kwargs) -> None:
        super().__init__(agent_executor=_EndsItsTask(agent_executor, task_store), task_store=task_store, **kwargs)
        self._door_store = task_store

    def _admit(self, params) -> door_store.Place:
        if params.message.task_id:
            raise UnsupportedOperationError(ONE_MESSAGE_PER_TASK)
        place = self._door_store.reserve(_verified_caller(),
                                         blocking=not params.configuration.return_immediately)
        if isinstance(place, str):
            raise UnsupportedOperationError(place)
        params.message.context_id = ""
        return place

    async def on_cancel_task(self, params, context):
        raise TaskNotCancelableError(CANCEL_REFUSED)

    async def on_list_tasks(self, params, context):
        if not _verified_caller():
            raise UnsupportedOperationError(LIST_REFUSED)
        return await super().on_list_tasks(params, context)

    async def on_message_send(self, params, context):
        place = self._admit(params)
        door_store.enter(place)
        try:
            return _without_history(await super().on_message_send(params, context))
        finally:
            try:
                await self._door_store.release(place)
            finally:
                door_store.leave()

    async def on_message_send_stream(self, params, context):
        place = self._admit(params)
        door_store.enter(place)
        try:
            async for event in super().on_message_send_stream(params, context):
                yield _without_history(event)
        finally:
            try:
                await self._door_store.release(place)
            finally:
                door_store.leave()


def build_app(rpc_url: str | None = None, *, token: str | None = None,
              allowed_hosts: list[str] | None = None,
              signing_key: OperatorKey | None = None, dispatch, record, words=None) -> Starlette:
    """Build the Proximo A2A ASGI application.

    Args:
        rpc_url: Fully-qualified JSON-RPC endpoint URL (default ``http://127.0.0.1:41241/``). Used
                 as the card's interface URL and (path-only) as the Starlette route path.
        token:   Inbound bearer token. When set, the JSON-RPC endpoint requires it, the card declares
                 the bearer scheme, and the bearer middleware is added to the stack. When None and
                 ``rpc_url`` advertises a non-localhost host, construction is REFUSED (fail-closed).
                 NOTE: this factory does NOT read the environment; the ``proximo-a2a`` door
                 (``doors.a2a`` through ``network.main_of``) loads the token and passes it in.
                 Embedders must pass ``token=`` explicitly.
        allowed_hosts: Host allowlist for the DNS-rebind guard (applied in ALL modes, with or without a
                 token). Defaults to the served host + loopback forms. Pass ``["*"]`` only behind a
                 trusted reverse-proxy that validates Host (emits a loud warning when ``"*"`` present).
        dispatch: What a skill call runs on. Required: the governed core's A2A door passes a
                 ``proximo.core.doors.dispatch.Core``, so the card advertises
                 the six core tools and every call lands on the core's engine behind THIS perimeter.
        record:  How the perimeter's badge camera and the executor's rejection rows are written.
                 Required: the core door's own (``network.recorder``), or an embedder's.
        words:   The operator's words as the door read them at its start (``core.words.Words``:
                 ``.instructions`` and ``.runbooks``). Served ONLY when *token* is set: in the
                 authenticated extended card, and each runbook's text by a call to its skill.
                 With no token they are dropped here, whoever handed them in: nothing would stand
                 between them and anyone who reaches the port.
    """
    if rpc_url is None:
        rpc_url = f"http://{_DEFAULT_HOST}:{_DEFAULT_PORT}/"

    # Defense-in-depth: refuse a public advertised URL without a token, whoever built the app.
    _require_auth_for_public(urlparse(rpc_url).hostname, token, where="advertised URL")

    rpc_path = urlparse(rpc_url).path or "/"
    jwks_url = _jwks_url(rpc_url) if signing_key is not None else None
    card = build_agent_card(rpc_url, secured=bool(token), signing_key=signing_key, jwks_url=jwks_url,
                            tools=dispatch.list_sync())

    books: tuple = ()
    extended = {}
    if token:   # the ONE place the words pass: the flag on the open card says an extended card
        # exists, and with no words it is the open card itself. With no token nothing is read off
        # `words` at all, so nothing can be listed, described or fetched.
        books = tuple(getattr(words, "runbooks", ()))
        extended["extended_agent_card"] = extended_card(
            card, instructions=getattr(words, "instructions", None), runbooks=books,
            signing_key=signing_key, jwks_url=jwks_url)
    handler = _OneMessagePerTask(
        agent_executor=ProximoAgentExecutor(dispatch=dispatch, record=record,
                                            runbooks={RUNBOOK_PREFIX + b.name: b.text for b in books}),
        task_store=DoorTaskStore(_verified_caller),
        agent_card=card,
        **extended,
    )
    routes = (
        create_jsonrpc_routes(request_handler=handler, rpc_url=rpc_path)
        + create_agent_card_routes(agent_card=card)
    )
    if signing_key is not None:
        # Publish the operator's public key so A2A clients can verify the seal (jku target).
        # Stays OUTSIDE the bearer guard — like the card, discovery must be readable pre-auth.
        async def _serve_jwks(_request):
            return JSONResponse(jwks(signing_key))

        routes = [*routes, Route(_JWKS_PATH, _serve_jwks, methods=["GET"])]

    # The shared perimeter stack (TrustedHost → CrossOriginGuard → Bearer-with-token) — one
    # contract for every face. This face protects the exact RPC path only; the agent-card /
    # well-known / jwks discovery routes stay open so A2A clients can read the card (and its
    # declared auth) before authenticating.
    rpc = rpc_path.rstrip("/")
    middleware = guard_middleware(
        rpc_url, face="A2A", token=token,
        # every other path, known or not, meets the bearer
        protect=everything_but(*(r.path for r in routes if r.path.rstrip("/") != rpc)),
        unauthorized_body={"jsonrpc": "2.0", "id": None,
                           "error": {"code": -32001, "message": "unauthorized"}},
        allowed_hosts=allowed_hosts, record=record,
    )
    # Every answer a route writes (the A2A SDK's own) leaves with a hidden character as its JSON escape.
    return Starlette(routes=escaped_routes(list(routes)), middleware=middleware)
