"""The two exits a library serialises: the A2A door's whole answer and MCP over HTTP (its frames and the
structured copy, JSON and SSE). Each route of both apps answers through `perimeter.escape.EscapeHidden`, a text
filter on the finished bytes: a character `rawdoor._hidden` names leaves as its JSON escape, the value a client
parses is the vendor's, visible non-ASCII is left as it is. MCP over stdio's structured copy is not covered (the
SDK offers no public way to give its stdio transport our stream); the docs say so.
"""
from __future__ import annotations

import asyncio
import json
import uuid
from typing import Any

import httpx
import pytest

import test_core_a2a as ca  # without the [a2a] extra this skips the module, as it skips its own
import test_hidden_characters_in_vendor_data as thc
import test_safety_holds_at_every_door as seam
from proximo.core.doors.escape import EscapeHidden
from proximo.core.engine import rawdoor

vendor = thc.vendor
S, VISIBLE, STATUS, CONFIG = thc.S, thc.VISIBLE, thc.STATUS, thc.CONFIG


def _no_raw(body: bytes) -> bool:
    return not any(ch.encode() in body for ch in thc.RAW)


# --- the drivers: the bytes on the wire ----------------------------------------------------------------------

async def _a2a_post(app: Any, body: dict[str, Any]) -> httpx.Response:
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=seam.BASE,
                                 headers={**seam.BEARER, "A2A-Version": "1.0"}, timeout=30) as hx:
        return await hx.post("/", content=json.dumps(body), headers={"Content-Type": "application/json"})


def _a2a(tool: str, params: dict[str, Any]) -> tuple[httpx.Response, dict[str, Any]]:
    """A blocking SendMessage to the A2A door as built; (the response, the answer the task carries)."""
    from proximo.core.doors.a2a import door as a2a
    app = a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER)
    body = {"jsonrpc": "2.0", "id": "call", "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                   "parts": [{"data": {"tool": tool, "params": params}}]}}}
    r = asyncio.run(_a2a_post(app, body))
    task = r.json()["result"]["task"]
    assert task["status"]["state"] == "TASK_STATE_COMPLETED", r.text[:400]
    return r, task["artifacts"][0]["parts"][0]["data"]


async def _mcp_post(json_response: bool, tool: str, args: dict[str, Any]) -> httpx.Response:
    from proximo.core.doors import mcphttp
    app = mcphttp.build_app(token=seam.NET_BEARER, json_response=json_response)
    head = {**seam.BEARER, "Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    async with app.router.lifespan_context(app), httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url=seam.BASE, headers=head, timeout=30) as hx:
        hello = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}}
        r = await hx.post("/mcp", content=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                                       "params": hello}))
        assert r.status_code == 200, r.text[:300]
        more = {"mcp-protocol-version": "2025-06-18"}
        ready = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        await hx.post("/mcp", headers=more, content=json.dumps(ready))
        return await hx.post("/mcp", headers=more, content=json.dumps(
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": tool, "arguments": args}}))


MODES = {"sse": False, "json": True}


def _mcp(mode: str, tool: str, args: dict[str, Any]) -> tuple[httpx.Response, dict[str, Any]]:
    """`tools/call` over MCP HTTP in one of the SDK's two response modes; (the response, the structured copy)."""
    r = asyncio.run(_mcp_post(MODES[mode], tool, args))
    assert r.status_code == 200, r.text[:300]
    if mode == "sse":
        assert r.headers["content-type"].startswith("text/event-stream")
        (line,) = [x for x in r.text.splitlines() if x.startswith("data: ")]
        frame = json.loads(line[len("data: "):])
    else:
        assert r.headers["content-type"].startswith("application/json")
        frame = r.json()
    result = frame["result"]
    assert not result.get("isError"), result
    return r, result["structuredContent"]


EXITS = {"a2a": lambda tool, args: _a2a(tool, args), "mcp-http-sse": lambda tool, args: _mcp("sse", tool, args),
         "mcp-http-json": lambda tool, args: _mcp("json", tool, args)}


# --- (a) no raw hidden character on the wire, (b) parsed as the vendor sent it, (c) visible text as before --------

@pytest.mark.parametrize("which", EXITS)
def test_a_read_leaves_escaped_and_parses_to_the_vendors_value(vendor, which):
    r, answer = EXITS[which]("proximo_read", {"plane": "pve", "path": STATUS})
    assert _no_raw(r.content)
    assert answer["data"] == thc._vendor_answer()
    assert VISIBLE.encode() in r.content


@pytest.mark.parametrize("which", EXITS)
def test_a_plans_change_and_arguments_leave_escaped_and_parse_whole(vendor, which):
    r, plan = EXITS[which]("proximo_plan", {"plane": "pve", "method": "PUT", "path": CONFIG,
                                            "args": {"description": "n" + S, "tags": VISIBLE}})
    assert _no_raw(r.content)
    assert plan["arguments"] == {"description": "n" + S, "tags": VISIBLE}
    assert plan["change"]["description"] == {"from": S, "to": "n" + S}
    assert VISIBLE.encode() in r.content


@pytest.mark.parametrize("which", EXITS)
def test_an_undo_result_leaves_escaped_and_parses_to_the_vendors_value(vendor, which):
    _, done = thc._call_on("rest", "PUT", CONFIG, {"description": "new"})
    vendor.answers[CONFIG] = {"description": "new", "memory": "4096", "visible": VISIBLE}
    r, plan = EXITS[which]("proximo_call", {"plane": "pve", "method": "undo", "path": done["undo"]["id"],
                                            "confirm": False})
    assert _no_raw(r.content)
    assert plan["change"]["description"] == {"from": "new", "to": S}
    assert plan["arguments"]["description"] == S


def test_the_mcp_sse_answer_parses_in_the_sdks_own_client(vendor):
    """A real SSE client (the MCP SDK's) reads the filtered stream: the text block and the structured copy."""
    async def call(session):
        return await session.call_tool("proximo_read", {"plane": "pve", "path": STATUS})
    from proximo.core.doors import mcpcompat
    result = asyncio.run(seam._http_session(call))
    structured = getattr(result, "structured_content" if mcpcompat.MCP_MAJOR == 2 else "structuredContent")
    assert structured["data"] == thc._vendor_answer()                  # each major's own name for the copy
    (text,) = [b.text for b in result.content if getattr(b, "text", None) is not None]
    assert json.loads(text)["data"] == thc._vendor_answer() and thc._no_raw(text)


# --- the CR exception lets nothing of a value through raw ---------------------------------------------------------

@pytest.mark.parametrize("which", EXITS)
def test_a_cr_inside_a_vendor_value_leaves_as_its_escape(vendor, which):
    vendor.answers[STATUS] = {"note": "x\ry"}
    r, answer = EXITS[which]("proximo_read", {"plane": "pve", "path": STATUS})
    assert answer["data"] == {"note": "x\ry"}
    assert b"x\\ry" in r.content
    assert r.content.count(b"\r") == r.content.count(b"\r\n")      # a raw CR is only ever a line end
    if which != "mcp-http-sse":
        assert b"\r" not in r.content


# --- Content-Length on a filtered body sent whole -------------------------------------------------------------------

@pytest.mark.parametrize("which", ["a2a", "mcp-http-json"])
def test_content_length_is_the_bodys_real_length(vendor, which):
    r, _ = EXITS[which]("proximo_read", {"plane": "pve", "path": STATUS})
    assert int(r.headers["content-length"]) == len(r.content)


def test_a_3mb_answer_goes_through_whole(vendor):
    big = {f"k{i:06d}": (S if i % 97 == 0 else "v" * 40) for i in range(65_000)}
    vendor.answers[STATUS] = big
    r, answer = _a2a("proximo_read", {"plane": "pve", "path": STATUS})
    assert len(r.content) > 3_000_000 and _no_raw(r.content)
    assert answer["data"] == big
    assert int(r.headers["content-length"]) == len(r.content)


# --- what the A2A door already promised, through the wrapper ------------------------------------------------------

def test_another_callers_id_answers_byte_equal_to_an_unknown_id(vendor, monkeypatch, tmp_path):
    """A check, with an answer full of hidden characters in the store: through the filter the answer B
    gets for A's task is byte for byte the answer for an id nobody holds."""
    from a2a.types.a2a_pb2 import SendMessageConfiguration, SendMessageRequest

    from proximo.core.doors.a2a.app import build_app
    from proximo.core.doors.dispatch import Core
    pins, (badge_a, badge_b) = ca._badges(tmp_path, ("agent-a", "agent-b"))
    monkeypatch.setenv("PROXIMO_CALLER_KEYS_DIR", str(pins))
    app = build_app(None, token="t0k", dispatch=Core(), record=lambda *a, **k: None, words=None)

    async def run() -> tuple[Any, bytes, list[bytes]]:
        async with ca._as(app, badge_a) as hx:
            a = ca._client(hx, await ca.A2ACardResolver(hx, ca.BASE).get_agent_card())
            ask = ca.new_data_message({"tool": "proximo_read", "params": {"plane": "pve", "path": STATUS}})
            task = await ca._finished(a, SendMessageRequest(
                message=ask, configuration=SendMessageConfiguration(return_immediately=True)))
            mine = await ca._raw_get(hx, task.id)
        async with ca._as(app, badge_b) as hx:
            theirs = [await ca._raw_get(hx, t) for t in (task.id, str(uuid.uuid4()))]
        return task, mine, theirs
    task, mine, (b_on_a, b_on_unknown) = asyncio.run(run())
    assert task.status.state == ca.TaskState.TASK_STATE_COMPLETED
    assert b"\\u202e" in mine and _no_raw(mine)          # A's own read is escaped
    assert b_on_a == b_on_unknown == ca.TASK_NOT_FOUND


def test_a_non_json_answer_of_the_door_passes_as_it_was():
    from proximo.core.doors.a2a import door as a2a
    app = a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER)

    async def get() -> httpx.Response:
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url=seam.BASE) as hx:
            return await hx.get("/no-such-route")
    r = asyncio.run(get())
    assert (r.status_code, r.headers["content-type"], r.content) == (404, "text/plain; charset=utf-8", b"Not Found")
    assert r.headers["content-length"] == "9"


# --- the wrapper itself, on an app that writes exactly what a test says ---------------------------------------------

def _run(app: Any, scope_type: str = "http", request: list[bytes] | None = None) -> list[dict[str, Any]]:
    sent: list[dict[str, Any]] = []
    asked = [{"type": "http.request", "body": b, "more_body": i < len(request or []) - 1}
             for i, b in enumerate(request or [b""])]

    async def receive() -> dict[str, Any]:
        return asked.pop(0)

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)
    asyncio.run(EscapeHidden(app)({"type": scope_type, "method": "GET", "path": "/"}, receive, send))
    return sent


def _writes(kind: str, chunks: list[bytes], length: bool = True, trace: list[Any] | None = None) -> Any:
    async def app(scope, receive, send):
        head = [(b"content-type", kind.encode())]
        if length:
            head.append((b"content-length", str(sum(map(len, chunks))).encode()))
        await send({"type": "http.response.start", "status": 200, "headers": head})
        for i, chunk in enumerate(chunks):
            if trace is not None:
                trace.append(("in", i))
            await send({"type": "http.response.body", "body": chunk, "more_body": i < len(chunks) - 1})
    return app


def _body(sent: list[dict[str, Any]]) -> bytes:
    return b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")


def _header(sent: list[dict[str, Any]], name: bytes) -> bytes | None:
    (start,) = [m for m in sent if m["type"] == "http.response.start"]
    found = [v for n, v in start["headers"] if n.lower() == name]
    return found[0] if found else None


VALUE = {"name": S, S: [S], "visible": VISIBLE}
JSON_BYTES = json.dumps(VALUE, ensure_ascii=False).encode()


def test_a_body_sent_whole_is_escaped_with_its_real_length():
    sent = _run(_writes("application/json; charset=utf-8", [JSON_BYTES]))
    body = _body(sent)
    assert _no_raw(body) and json.loads(body) == VALUE and VISIBLE.encode() in body
    assert _header(sent, b"content-length") == str(len(body)).encode() and len(body) > len(JSON_BYTES)


@pytest.mark.parametrize("ch", ["\u202e", "\U000e0041"], ids=["U+202E", "U+E0041"])
def test_a_character_split_across_two_chunks_comes_out_escaped(ch):
    whole = json.dumps({"v": "a" + ch + "b"}, ensure_ascii=False).encode()
    cut = whole.index(ch.encode()) + 1                       # inside the character's bytes
    sent = _run(_writes("application/json", [whole[:cut], whole[cut:]]))
    body = _body(sent)
    assert ch.encode() not in body and json.loads(body) == {"v": "a" + ch + "b"}
    assert _header(sent, b"content-length") is None          # streamed: the length could not be known up front


def test_a_3mb_stream_is_passed_on_chunk_by_chunk_never_held():
    piece = json.dumps({"v": "x" * 1000 + S}, ensure_ascii=False).encode()
    stream = b"[" + b",".join([piece] * 3000) + b"]"
    chunks = [stream[i:i + 65_521] for i in range(0, len(stream), 65_521)]   # an odd size: cuts characters
    trace: list[Any] = []
    app = _writes("application/json", chunks, trace=trace)

    async def run() -> list[dict[str, Any]]:
        sent: list[dict[str, Any]] = []

        async def receive():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def send(message):
            if message["type"] == "http.response.body":
                trace.append(("out", len(sent)))
            sent.append(message)
        await EscapeHidden(app)({"type": "http", "method": "GET", "path": "/"}, receive, send)
        return sent
    sent = asyncio.run(run())
    body = _body(sent)
    assert len(stream) > 3_000_000 and _no_raw(body) and json.loads(body) == json.loads(stream)
    assert [kind for kind, _ in trace] == ["in", "out"] * len(chunks)     # each chunk out before the next comes in
    outs = [m["body"] for m in sent if m["type"] == "http.response.body"]
    taken = given = 0
    for chunk, out in zip(chunks, outs, strict=True):        # what is held back is at most an unfinished character
        taken += len(chunk)
        given += len(_unescaped(out))
        assert 0 <= taken - given <= 3


def _unescaped(out: bytes) -> bytes:
    """`out` with the filter's escapes of `S` put back as the characters they spell (the length it took in)."""
    return out.decode().replace("\\u202e", "\u202e").replace("\\udb40\\udc41", "\U000e0041").encode()


def test_an_sse_stream_keeps_its_cr_lf_framing_byte_for_byte():
    frame = b"event: message\r\ndata: " + JSON_BYTES + b"\r\n\r\n"
    sent = _run(_writes("text/event-stream", [frame[:30], frame[30:], b": ping\r\n\r\n"], length=False))
    body = _body(sent)
    assert body == rawdoor.escape_hidden(frame.decode()).encode() + b": ping\r\n\r\n"
    assert body.startswith(b"event: message\r\ndata: ") and body.endswith(b"\r\n\r\n: ping\r\n\r\n")
    assert body.count(b"\r") == body.count(b"\r\n") == 5
    assert json.loads(body.split(b"\r\n")[1][len(b"data: "):]) == VALUE


@pytest.mark.parametrize("kind", ["text/plain; charset=utf-8", "text/html", "application/octet-stream"])
def test_any_other_content_type_passes_untouched(kind):
    chunks = [b"<p>a" + "\u202e".encode() + b"b</p>"]
    app = _writes(kind, chunks)
    plain = []

    async def direct():
        async def send(m):
            plain.append(m)
        await app({"type": "http"}, None, send)
    asyncio.run(direct())
    assert _run(app) == plain


def test_a_compressed_json_body_passes_untouched():
    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200,
                    "headers": [(b"content-type", b"application/json"), (b"content-encoding", b"gzip")]})
        await send({"type": "http.response.body", "body": JSON_BYTES})
    assert _body(_run(app)) == JSON_BYTES


def test_bytes_that_are_not_utf8_pass_as_they_came():
    raw = b'{"v":"\xff\xfe' + "\u202e".encode() + b'"}'
    assert _body(_run(_writes("application/json", [raw]))) == raw


@pytest.mark.parametrize("scope_type", ["websocket", "lifespan"])
def test_a_websocket_and_the_lifespan_pass_with_the_callers_own_send(scope_type):
    seen = []

    async def app(scope, receive, send):
        seen.append((scope["type"], send))

    async def send(message):
        raise AssertionError("never called")
    asyncio.run(EscapeHidden(app)({"type": scope_type}, None, send))
    assert seen == [(scope_type, send)]


def test_a_request_is_never_touched():
    asked = [("a" + "\u202e" + "b").encode()[:2], ("a" + "\u202e" + "b").encode()[2:]]
    got: list[bytes] = []

    async def app(scope, receive, send):
        while True:
            m = await receive()
            got.append(m["body"])
            if not m["more_body"]:
                break
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})
    _run(app, request=asked)
    assert got == asked
