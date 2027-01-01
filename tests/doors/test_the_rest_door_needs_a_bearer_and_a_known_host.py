"""The perimeter of the REST door fails closed: a token, a bearer and a Host (DNS-rebind) allowlist.

The REST door controls Proxmox over a network, as the A2A door does, and it obeys the same rules:
  - an app with no token is refused on every host, a loopback host included
  - every /tools operation requires a correct Bearer token; the health path (/healthz)
    stays open, like the A2A agent card; the document (/openapi.json)
    lists every path, so it is behind the bearer
  - a Host that the door does not serve is refused before the bearer is read
"""
from __future__ import annotations

import pytest
from starlette.testclient import TestClient

PUBLIC_URL = "http://10.1.2.3:41242/"
DOOR = "http"  # which perimeter this file tests: see conftest `build_app`
LOCAL = "http://localhost"


# --- fail-closed bind -----------------------------------------------------------------------

@pytest.mark.parametrize("url", [PUBLIC_URL, "http://0.0.0.0:41242/", "http://127.0.0.1:41242/",
                                 "http://localhost:41242/", "http://[::1]:41242/", None])
@pytest.mark.parametrize("token", [None, "", "   ", "\n"])
def test_a_door_with_no_token_is_not_built_on_any_host(build_app, url, token):
    with pytest.raises(ValueError, match="does not start without a token, on any host"):
        build_app(url, token=token)


@pytest.mark.parametrize("url", [PUBLIC_URL, "http://127.0.0.1:41242/", None])
def test_a_door_with_a_token_is_built(build_app, url):
    assert build_app(url, token="s3cret") is not None


# --- bearer auth ----------------------------------------------------------------------------


def test_health_stays_open_and_the_document_is_behind_the_bearer_with_token_set(build_app):
    client = TestClient(build_app(token="s3cret"), base_url=LOCAL)
    assert client.get("/healthz").status_code == 200
    # The document lists every path: no or a bad bearer is the same 401 as any other path.
    nobody, wrong = client.get("/openapi.json"), client.get("/openapi.json", headers={"Authorization": "Bearer no"})
    assert (nobody.status_code, wrong.status_code) == (401, 401)
    assert nobody.json() == client.get("/not-a-path").json()
    r = client.get("/openapi.json", headers={"Authorization": "Bearer s3cret"})
    assert r.status_code == 200
    # And the doc DECLARES the bearer scheme, so clients learn how to authenticate.
    assert r.json()["security"] == [{"bearerAuth": []}]


def test_no_path_but_the_health_path_answers_with_no_bearer(build_app):
    """Each path of the door, known or not, is behind the bearer. `/healthz` says only that the door runs."""
    client = TestClient(build_app(token="s3cret"), base_url=LOCAL)
    assert client.get("/healthz").status_code == 200
    for path in ("/openapi.json", "/instructions", "/runbooks", "/not-a-path"):
        assert client.get(path).status_code == 401, path
    for tool in ("proximo_find", "proximo_read", "proximo_ledger_entries", "no_such_tool"):
        assert client.post(f"/tools/{tool}", json={}).status_code == 401, tool


# --- Host (DNS-rebind) guard ----------------------------------------------------------------

def test_host_guard_rejects_non_loopback_host_before_the_bearer_is_read(build_app):
    client = TestClient(build_app(token="s3cret"), base_url=LOCAL)
    for headers in ({"Host": "evil.example"}, {"Host": "evil.example", "Authorization": "Bearer s3cret"}):
        assert client.get("/healthz", headers=headers).status_code == 400


def test_host_guard_star_warns_loudly(build_app):
    with pytest.warns(UserWarning, match="DNS-rebind"):
        build_app(allowed_hosts=["*"], token="s3cret")


# --- the control: the fixture hands back the door this file names ---------------------------------

def test_the_fixture_builds_the_core_door(build_app):
    """Six paths, the six core tools: the door behind every test here is the core's REST door.
    A fixture that hands back something else fails here by its count."""
    client = TestClient(build_app(token="s3cret"), base_url=LOCAL, headers={"Authorization": "Bearer s3cret"})
    paths = client.get("/openapi.json").json()["paths"]
    assert len(paths) == 6, len(paths)
