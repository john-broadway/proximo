"""An unauthenticated caller learns nothing, including which paths exist.

With a bearer set, a request with no bearer or a wrong one gets 401 on every path of a network door, known or
unknown. A 404 for an unknown path would tell the caller which paths do not exist. One control per door: with the
right bearer an unknown path is still the app's own 404.

Each door publishes one discovery route by design, and it stays readable before the bearer, as the docs say:

- REST: `/healthz`
- MCP over HTTP: `/healthz`
- A2A: the agent card
"""
from __future__ import annotations

import os

import pytest
from starlette.testclient import TestClient

from proximo.core import principal

TOKEN = "t0k-for-the-door-test"  # noqa: S105 -- a test's own bearer
UNKNOWN = ["/nope", "/tools", "/tools/", "/nope/deeper/still", "/.env", "/mcp/x", "/a2a/x", "//x"]


@pytest.fixture
def env(monkeypatch, tmp_path):
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES"):
            monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    yield
    principal.set_serving_door("mcp-stdio")


def _rest():
    from proximo.doors import rest as http
    return http.build_app("http://localhost:8080/", token=TOKEN), "/tools/proximo_read", ["/healthz"]


def _mcp_http():
    from proximo.doors.mcp import http as mcphttp
    return mcphttp.build_app("http://localhost:8080/", token=TOKEN), "/mcp", ["/healthz"]


def _a2a():
    pytest.importorskip("a2a", reason="the [a2a] extra is not installed")
    from proximo.doors import a2a as door
    return door.build_app("http://localhost:8080/", token=TOKEN), "/", ["/.well-known/agent-card.json"]


DOORS = {"rest": _rest, "mcp-http": _mcp_http, "a2a": _a2a}


@pytest.mark.parametrize("door", DOORS)
@pytest.mark.parametrize("path", UNKNOWN)
@pytest.mark.parametrize("bearer", [None, "wrong-bearer"], ids=["no-bearer", "bad-bearer"])
@pytest.mark.parametrize("method", ["GET", "POST"])
def test_every_unknown_path_is_401_without_the_bearer(env, door, path, bearer, method):
    app, _known, _open = DOORS[door]()
    headers = {"Authorization": f"Bearer {bearer}"} if bearer else {}
    r = TestClient(app, base_url="http://localhost").request(method, path, headers=headers)
    assert r.status_code == 401, (door, method, path, r.status_code)


@pytest.mark.parametrize("door", DOORS)
def test_a_known_and_an_unknown_path_answer_alike_without_the_bearer(env, door):
    app, known, _open = DOORS[door]()
    client = TestClient(app, base_url="http://localhost")
    a, b = client.post(known), client.post("/not-a-path")
    assert a.status_code == b.status_code == 401 and a.json() == b.json()


@pytest.mark.parametrize("door", DOORS)
def test_with_the_bearer_an_unknown_path_is_still_the_apps_own_404(env, door):
    app, _known, _open = DOORS[door]()
    r = TestClient(app, base_url="http://localhost").get("/not-a-path", headers={"Authorization": f"Bearer {TOKEN}"})
    assert r.status_code == 404


@pytest.mark.parametrize("door", DOORS)
def test_the_doors_own_discovery_stays_readable_before_the_bearer(env, door):
    app, _known, opened = DOORS[door]()
    client = TestClient(app, base_url="http://localhost")
    assert [client.get(p).status_code for p in opened] == [200] * len(opened)


def test_the_rest_document_lists_every_path_so_it_is_behind_the_bearer(env):
    app, _known, _open = _rest()
    client = TestClient(app, base_url="http://localhost")
    unknown = client.get("/not-a-path")
    for headers in ({}, {"Authorization": "Bearer wrong-bearer"}):
        r = client.get("/openapi.json", headers=headers)
        assert r.status_code == 401 and r.json() == unknown.json()
    served = client.get("/openapi.json", headers={"Authorization": f"Bearer {TOKEN}"})
    assert served.status_code == 200 and "/tools/proximo_read" in served.json()["paths"]
