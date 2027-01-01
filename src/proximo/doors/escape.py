"""The exit of the network doors: a hidden character in a response body that a library wrote leaves as its JSON
escape.

The A2A SDK and the MCP SDK write their own answers (a starlette `JSONResponse`, pydantic's `model_dump_json`, an
SSE frame). They take no serialiser of ours. So this wrapper goes around our app object, where each door builds
it. It filters the bytes of a response with the content type `application/json` or `text/event-stream` with
`echo.escape_hidden`, the escaper that `echo.dumps` also uses. A raw hidden character in such a body can only be
inside a JSON string, where its `\\uXXXX` spelling parses back to the same character. So the value that a client
parses is the value of the vendor, byte for byte, and only the text changes. A raw carriage return there is only
framing, never content of a string, so the escaper keeps it (see `escape_hidden`).

The wrapper does not touch a request, a websocket, the lifespan or any other response. It filters a body that comes
in one message whole, and sets `Content-Length` to the new length. It filters a body in several messages message by
message and drops `Content-Length`. An incremental UTF-8 decoder keeps a character that two messages split, so the
wrapper holds at most the three bytes of an unfinished character.
"""
from __future__ import annotations

import codecs
from typing import Any

from proximo import echo

FILTERED = frozenset({"application/json", "text/event-stream"})


def _filtered(headers: list[tuple[bytes, bytes]]) -> bool:
    kind = encoded = None
    for name, value in headers:
        low = name.lower()
        if low == b"content-type":
            kind = value.decode("latin-1").split(";")[0].strip().lower()
        elif low == b"content-encoding":
            encoded = value.decode("latin-1").strip().lower()
    return kind in FILTERED and encoded in (None, "", "identity")


class EscapeHidden:
    """Pure ASGI: pass the app's responses as they are, but escape a hidden character in a JSON or SSE body."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http" or scope.get("method") == "HEAD":
            await self.app(scope, receive, send)
            return
        await self.app(scope, receive, _Exit(send).send)


class _Exit:
    """The exit of one response."""

    def __init__(self, send: Any) -> None:
        self._send = send
        self._start: dict[str, Any] | None = None     # a JSON start, held until the first body gives its length
        self._decoder: Any = None                      # set while the wrapper filters the body

    def _text(self, body: bytes, final: bool) -> bytes:
        """Filter `body`. Bytes that are not UTF-8 stop the filter, and all bytes pass as they came from there."""
        pending = self._decoder.getstate()[0]
        try:
            text = self._decoder.decode(body, final)
        except UnicodeDecodeError:
            self._decoder = None
            return pending + body
        return echo.escape_hidden(text).encode("utf-8")

    async def send(self, message: dict[str, Any]) -> None:
        kind = message["type"]
        if kind == "http.response.start":
            if not _filtered(list(message.get("headers", []))):
                await self._send(message)
                return
            self._decoder = codecs.getincrementaldecoder("utf-8")()
            sse = any(n.lower() == b"content-type" and b"event-stream" in v.lower()
                      for n, v in message.get("headers", []))
            if sse:      # for a stream, send the headers now, with no length
                await self._send(_without_length(message))
            else:
                self._start = message
            return
        if kind != "http.response.body" or self._decoder is None:
            await self._flush_start_as_is()
            await self._send(message)
            return
        more = bool(message.get("more_body", False))
        body = self._text(message.get("body", b""), final=not more)
        if self._start is not None:
            start, self._start = self._start, None
            await self._send(_without_length(start) if more else _with_length(start, len(body)))
        await self._send({**message, "body": body})

    async def _flush_start_as_is(self) -> None:
        if self._start is not None:
            start, self._start = self._start, None
            await self._send(start)


def _without_length(start: dict[str, Any]) -> dict[str, Any]:
    return {**start, "headers": [(n, v) for n, v in start.get("headers", []) if n.lower() != b"content-length"]}


def _with_length(start: dict[str, Any], length: int) -> dict[str, Any]:
    head = _without_length(start)["headers"]
    return {**start, "headers": [*head, (b"content-length", str(length).encode("latin-1"))]}
