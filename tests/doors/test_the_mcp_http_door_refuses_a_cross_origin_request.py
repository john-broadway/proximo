"""The MCP HTTP door refuses a cross-origin (CSRF) request on the protocol endpoint.

A web page that the operator loads can send a POST to a door on localhost.
The shared CrossOriginGuardMiddleware refuses cross-origin POSTs to /mcp, exactly as it does for
/tools/* on the REST door and the RPC path on A2A. Rejections fire in middleware, BEFORE the SDK's
session manager. These tests never start the app lifespan. So a request that passes the guard fails on
the unstarted manager, never with the 4xx asserted here. (That an MCP client
passes the guard is shown by test_the_mcp_http_door_runs_the_six_tools.py, which drives the official
client through this same middleware stack.)
"""
from __future__ import annotations

from starlette.testclient import TestClient

DOOR = "mcp-http"  # which perimeter this file tests: see conftest `build_app`
LOCAL = "http://localhost"

_RPC = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "pve_guest_power", "arguments": {"vmid": "102", "action": "stop"}}}


def _client(build_app) -> TestClient:
    return TestClient(build_app(token="t0k"), base_url=LOCAL, headers={"Authorization": "Bearer t0k"})


def test_text_plain_post_is_refused(build_app):
    # The CORS-safelisted Content-Type a forged cross-origin fetch() can carry with no preflight.
    r = _client(build_app).post("/mcp", content=b"{}", headers={"content-type": "text/plain"})
    assert r.status_code == 415


def test_form_urlencoded_post_is_refused(build_app):
    r = _client(build_app).post("/mcp", content=b"{}",
                       headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 415


def test_sec_fetch_site_cross_site_is_refused_even_with_json(build_app):
    r = _client(build_app).post("/mcp", json=_RPC, headers={"sec-fetch-site": "cross-site"})
    assert r.status_code == 403


def test_sec_fetch_site_same_site_is_refused(build_app):
    r = _client(build_app).post("/mcp", json=_RPC, headers={"sec-fetch-site": "same-site"})
    assert r.status_code == 403


def test_cross_origin_header_without_sec_fetch_is_refused(build_app):
    # A browser that omits Fetch-Metadata still sends Origin on a cross-origin POST.
    r = _client(build_app).post("/mcp", headers={"origin": "http://evil.example"})
    assert r.status_code == 403


def test_origin_null_is_refused(build_app):
    # Sandboxed iframe / file:// pages send `Origin: null`: never same-origin, so refuse.
    r = _client(build_app).post("/mcp", headers={"origin": "null"})
    assert r.status_code == 403


def test_oversized_body_is_refused(build_app):
    big = b'{"x":"' + b"a" * 200_000 + b'"}'
    r = _client(build_app).post("/mcp", content=big, headers={"content-type": "application/json"})
    assert r.status_code == 413


def test_health_get_is_never_csrf_checked(build_app):
    assert _client(build_app).get("/healthz", headers={"sec-fetch-site": "cross-site"}).status_code == 200


def test_chunked_body_without_content_length_is_refused(build_app):
    # A Transfer-Encoding: chunked body carries no Content-Length, so the pre-buffer size cap
    # (MAX_BODY_BYTES) cannot fire. The guard must refuse it (411) rather than let the downstream
    # handler buffer it with no limit and use all the memory.
    def _gen():
        yield b"{}"

    r = _client(build_app).post("/mcp", content=_gen(), headers={"content-type": "application/json"})
    assert r.status_code == 411
