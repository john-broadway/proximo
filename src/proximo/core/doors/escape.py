"""The network doors' exit: a hidden character in a response body a library wrote, shown as its JSON escape.

The A2A SDK and the MCP SDK write their own answers (a starlette `JSONResponse`, pydantic's `model_dump_json`, an
SSE frame): there is no serialiser of ours to hand them. This wrapper sits around OUR app object, where each door
builds it, and filters the finished bytes of a response whose content type is `application/json` or
`text/event-stream` with `rawdoor.escape_hidden`, the one escaper `rawdoor.dumps` uses too. A raw hidden character
in such a body can only be inside a JSON string, where its `\\uXXXX` spelling parses back to the same character:
the value a client parses is the vendor's, byte for byte; only the text changes. (A raw carriage return is framing
there, never string content, and the escaper leaves it: see `escape_hidden`.)

It never touches a request, a websocket, the lifespan, or any other response. A body that comes in one message
is filtered whole and its `Content-Length` set to the new length; a body in several messages is filtered message
by message (an incremental UTF-8 decoder carries a character split between two of them) with `Content-Length`
dropped, so the wrapper never holds more than the at most three bytes of an unfinished character.
"""
from __future__ import annotations

import codecs
from typing import Any

from proximo.core.engine import rawdoor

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
    """Pure ASGI: the app's responses as they were, with a hidden character in a JSON or SSE body escaped."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http" or scope.get("method") == "HEAD":
            await self.app(scope, receive, send)
            return
        await self.app(scope, receive, _Exit(send).send)


class _Exit:
    """One response's way out."""

    def __init__(self, send: Any) -> None:
        self._send = send
        self._start: dict[str, Any] | None = None     # a JSON start, held until its first body says its length
        self._decoder: Any = None                      # set while the body is being filtered

    def _text(self, body: bytes, final: bool) -> bytes:
        """`body` filtered; bytes that are not UTF-8 stop the filter and pass as they came from there on."""
        pending = self._decoder.getstate()[0]
        try:
            text = self._decoder.decode(body, final)
        except UnicodeDecodeError:
            self._decoder = None
            return pending + body
        return rawdoor.escape_hidden(text).encode("utf-8")

    async def send(self, message: dict[str, Any]) -> None:
        kind = message["type"]
        if kind == "http.response.start":
            if not _filtered(list(message.get("headers", []))):
                await self._send(message)
                return
            self._decoder = codecs.getincrementaldecoder("utf-8")()
            sse = any(n.lower() == b"content-type" and b"event-stream" in v.lower()
                      for n, v in message.get("headers", []))
            if sse:      # a stream: its headers go now, without a length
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
