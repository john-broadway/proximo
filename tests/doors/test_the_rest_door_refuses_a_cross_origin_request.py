"""The REST door refuses a cross-origin (CSRF) request on the endpoint that can mutate.

A web page that the operator loads can send a POST to a door on localhost, with a CORS-safelisted
Content-Type (text/plain) and no preflight. The shared CrossOriginGuardMiddleware refuses cross-origin
POSTs to /tools/*; these tests hold that, and that a client with JSON passes. The guard runs BEFORE
dispatch, so a rejected request never reaches `tools.run` (`_spy` records each call that does).
"""
from __future__ import annotations

from starlette.testclient import TestClient

DOOR = "http"  # which perimeter this file tests: see conftest `build_app`
LOCAL = "http://localhost"
#: the arguments of a mutation, as a caller of the REST door sends them
STOP = {"remote": "pve", "method": "POST", "path": "/nodes/x/qemu/1/status/stop", "confirm": True}


def _spy(monkeypatch) -> list:
    """Record each call that reaches the tools: `tools.run`, the one function that each door calls."""
    calls: list = []

    def _rec(name, arguments, *, estate):
        calls.append((name, arguments))
        return {"ok": True}

    from proximo.core import tools
    monkeypatch.setattr(tools, "run", _rec)
    return calls


def _client(build_app) -> TestClient:
    return TestClient(build_app(token="t0k"), base_url=LOCAL, headers={"Authorization": "Bearer t0k"})


# --- the attack is blocked, and the tool is NEVER reached --------------------------------------

def test_text_plain_mutation_is_refused_and_not_dispatched(build_app, monkeypatch):
    calls = _spy(monkeypatch)
    r = _client(build_app).post("/tools/proximo_call",
                       content=b'{"remote":"pve","method":"POST","path":"/nodes/x/qemu/1/status/stop","confirm":true}',
                       headers={"content-type": "text/plain"})
    assert r.status_code == 415
    assert calls == []


def test_form_urlencoded_body_is_refused(build_app, monkeypatch):
    calls = _spy(monkeypatch)
    r = _client(build_app).post("/tools/pve_snapshot_delete",
                       content=b'{"vmid":"102","snapname":"x","confirm":true}',
                       headers={"content-type": "application/x-www-form-urlencoded"})
    assert r.status_code == 415
    assert calls == []


def test_sec_fetch_site_cross_site_is_refused_even_with_json(build_app, monkeypatch):
    calls = _spy(monkeypatch)
    r = _client(build_app).post("/tools/proximo_call",
                       json=STOP,
                       headers={"sec-fetch-site": "cross-site"})
    assert r.status_code == 403
    assert calls == []


def test_sec_fetch_site_same_site_is_refused(build_app, monkeypatch):
    calls = _spy(monkeypatch)
    r = _client(build_app).post("/tools/proximo_call",
                       json=STOP,
                       headers={"sec-fetch-site": "same-site"})
    assert r.status_code == 403
    assert calls == []


# --- legit clients are NOT caught --------------------------------------------------------------

def test_application_json_client_passes(build_app, monkeypatch):
    calls = _spy(monkeypatch)
    r = _client(build_app).post("/tools/proximo_call",
                       json=STOP)
    assert r.status_code == 200
    assert calls and calls[0][0] == "proximo_call"


def test_discovery_get_is_never_csrf_checked(build_app):
    c = _client(build_app)
    assert c.get("/openapi.json", headers={"sec-fetch-site": "cross-site"}).status_code == 200
    assert c.get("/healthz", headers={"sec-fetch-site": "cross-site"}).status_code == 200
