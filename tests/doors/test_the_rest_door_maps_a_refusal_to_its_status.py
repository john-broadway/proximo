"""The REST door's HTTP mapping of the dispatch: unknown tool 404, malformed request 400, a
refused or failed call 502 (sanitized). The dispatch itself is pinned in
`test_the_rest_door_runs_the_six_tools.py`; here only the mapping.
"""
from __future__ import annotations

from starlette.testclient import TestClient

from proximo.doors.rest import build_app

LOCAL = "http://localhost"


def _client() -> TestClient:
    return TestClient(build_app(token="t0k"), base_url=LOCAL, headers={"Authorization": "Bearer t0k"})


async def _ok(name, args):
    return {"tool": name, "args": args, "ok": True}


def test_unknown_tool_is_404():
    r = _client().post("/tools/definitely_not_a_tool", json={})
    assert r.status_code == 404
    assert "unknown tool" in r.json()["error"]


def test_missing_required_param_is_400():
    # proximo_read requires a remote and a path: an empty body is a malformed request.
    r = _client().post("/tools/proximo_read", json={})
    assert r.status_code == 400
    assert r.json()["error"] == "proximo_read needs: remote, path"


def test_non_object_body_is_400():
    r = _client().post("/tools/proximo_find", json=[1, 2])
    assert r.status_code == 400


def test_invalid_json_body_is_400():
    r = _client().post("/tools/proximo_find", content=b"{not json",
                       headers={"content-type": "application/json"})
    assert r.status_code == 400


def test_valid_call_without_backend_is_502_sanitized(estate, tmp_path):
    # The token file of the remote is not there. So a well-formed read fails inside the engine, before
    # it sends a request. The door answers 502 with one sentence, never a traceback and never the path of the file.
    absent = tmp_path / "absent-token"
    estate.change("pve", token_path=str(absent))
    r = _client().post("/tools/proximo_read", json={"remote": "pve", "path": "/nodes"})
    assert r.status_code == 502
    assert r.json() == {"error": "tool 'proximo_read' failed: remote lab/pve cannot be called: the file of "
                                 "its secret is not there, or this process cannot read it (FileNotFoundError)"}
    assert "traceback" not in r.text.lower() and str(absent) not in r.text and str(tmp_path) not in r.text


def test_healthz():
    assert _client().get("/healthz").json() == {"ok": True}
