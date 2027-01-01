"""The REST door: the six tools behind the shared perimeter, the core's engine behind them, and who
asked on the row.

These tests hold five rules:

- The OpenAPI document lists the six and nothing else.
- A refused mutation answers the spine's own sentence.
- A rejected request leaves its row in the CORE ledger.
- The perimeter is the shared one.
- In a fresh interpreter, the door builds, refuses a mutation and rejects an unknown tool.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

import pytest

from conftest import give_door_tokens

pytest.importorskip("starlette", reason="the [rest] extra is not installed")

from starlette.testclient import TestClient  # noqa: E402

from proximo.core import principal  # noqa: E402
from proximo.doors import rest as door  # noqa: E402

SIX = ["proximo_call", "proximo_find", "proximo_ledger_entries", "proximo_ledger_verify", "proximo_plan",
       "proximo_read"]
MUTATE = {"remote": "pve", "method": "DELETE", "path": "/nodes/x/qemu/1", "confirm": True}
TOKEN = "t0k"  # noqa: S105 -- a test's own bearer
BEARER = {"Authorization": f"Bearer {TOKEN}"}


@pytest.fixture
def env(monkeypatch, tmp_path):
    for var in list(os.environ):
        # the pin on the real env file stays, and so does the sites file of the test
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES"):
            monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    give_door_tokens(monkeypatch, tmp_path)          # a network door does not start without a token
    yield tmp_path
    principal.set_serving_door("mcp-stdio")


def _rows(tmp_path):
    log = tmp_path / "audit.log"
    return [json.loads(x) for x in log.read_text().splitlines() if x.strip()] if log.exists() else []


def _client(token=TOKEN) -> TestClient:
    return TestClient(door.build_app(token=token), base_url="http://localhost")


def test_the_document_lists_the_six_core_tools_and_speaks_for_the_core(env):
    doc = _client().get("/openapi.json", headers={"Authorization": f"Bearer {TOKEN}"}).json()
    assert sorted(p.removeprefix("/tools/") for p in doc["paths"]) == SIX
    assert doc["info"]["description"] == door.DESCRIPTION
    assert "PROXIMO_SURFACES" not in doc["info"]["description"]
    assert doc["security"] == [{"bearerAuth": []}]
    schema = doc["paths"]["/tools/proximo_call"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    assert {"remote", "method", "path"} <= set(schema["required"])    # the estate has four remotes


def test_a_refused_mutation_answers_the_spines_sentence_and_its_row_says_the_door(env, monkeypatch):
    """A refusal that reads "ProximoError" tells the caller nothing. The door shows the spine's own text."""
    monkeypatch.setenv("PROXIMO_PRINCIPAL", "agent-a")
    principal.set_serving_door(door.DOOR)
    r = _client().post("/tools/proximo_call", json=MUTATE, headers=BEARER)
    assert r.status_code == 502
    assert "not armed" in r.json()["error"]
    assert "ProximoError" not in r.json()["error"]
    row = _rows(env)[-1]
    assert row["action"] == "refuse"
    assert row["principal"] == {"id": "agent-a", "via": "spawn", "door": "rest"}


def test_a_read_only_tool_answers_through_the_door(env):
    r = _client().post("/tools/proximo_find", json={"query": "list datastores", "limit": 2}, headers=BEARER)
    assert r.status_code == 200
    assert {"matches", "total", "products"} <= set(r.json())


def test_rejections_land_in_the_core_ledger(env):
    c = _client()
    unknown = c.post("/tools/pve_list_guests", json={}, headers=BEARER)
    missing = c.post("/tools/proximo_read", json={}, headers=BEARER)
    broken = c.post("/tools/proximo_find", content=b"{not json", headers={**BEARER, "content-type": "application/json"})
    assert (unknown.status_code, missing.status_code, broken.status_code) == (404, 400, 400)
    assert "unknown tool" in unknown.json()["error"]
    assert missing.json()["error"] == "proximo_read needs: remote, path"
    rows = [(r["action"], r["detail"]["tool"], r["outcome"]) for r in _rows(env)]
    assert {r["part"] for r in _rows(env)} == {"door/rest"}
    assert rows == [("call_rejected", "pve_list_guests", "rejected"),
                    ("call_rejected", "proximo_read", "rejected"),
                    ("call_rejected", "proximo_find", "rejected")]


def test_the_bearer_is_the_shared_perimeter(env):
    c = _client()
    wrong = c.post("/tools/proximo_find", json={"query": "x"}, headers={"Authorization": "Bearer nope"})
    none = c.post("/tools/proximo_find", json={"query": "x"})
    assert (wrong.status_code, none.status_code) == (401, 401)
    assert (c.get("/healthz").status_code, c.get("/openapi.json").status_code) == (200, 401)   # it lists paths
    assert c.get("/openapi.json", headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 200
    assert [m.cls.__name__ for m in door.build_app(token="t0k").user_middleware] == [
        "TrustedHostMiddleware", "CrossOriginGuardMiddleware", "BearerAuthMiddleware"]


@pytest.mark.parametrize("host", ["0.0.0.0", "127.0.0.1", "::1", "localhost", ""])  # noqa: S104 -- the refusal
@pytest.mark.parametrize("held", [None, "", "   \n"])
def test_a_door_with_no_token_never_starts_on_any_host(env, monkeypatch, capsys, host, held):
    """No token variable, or a token file that is empty or only spaces: the door does not start, on
    a loopback host also. Nothing is served and no `door_start` row is written."""
    import uvicorn
    ran = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: ran.append(1))
    monkeypatch.setenv("PROXIMO_REST_HOST", host)
    if held is None:
        monkeypatch.delenv("PROXIMO_REST_TOKEN_FILE")
    else:
        (env / "blank.token").write_text(held)
        (env / "blank.token").chmod(0o600)
        monkeypatch.setenv("PROXIMO_REST_TOKEN_FILE", str(env / "blank.token"))
    assert door.main([]) == 3
    said = capsys.readouterr().err
    assert ran == [] and ("does not start without a token, on any host" in said or "is empty" in said), said
    assert "PROXIMO_REST_TOKEN_FILE" in said
    assert not [r for r in _rows(env) if r["action"] == "door_start"]


def test_a_door_with_a_token_starts_on_loopback(env, monkeypatch):
    """The control of the test before: the same start with the token file of the fixture."""
    import uvicorn
    ran = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: ran.append(1))
    assert door.main([]) == 0
    assert ran == [1] and [r["action"] for r in _rows(env) if r["action"].startswith("door_")] == [
        "door_start", "door_end"]


def test_session_rows_land_even_when_serving_crashes(env, monkeypatch):
    import uvicorn

    def boom(*a, **k):
        raise RuntimeError("bind failed")

    monkeypatch.setattr(uvicorn, "run", boom)
    with pytest.raises(RuntimeError, match="bind failed"):
        door.main([])
    kinds = [(r["action"], r["detail"].get("door"), r["part"]) for r in _rows(env)
             if r["action"].startswith("door_")]
    assert kinds == [("door_start", "rest", "door/rest"), ("door_end", "rest", "door/rest")]


def test_an_unknown_argument_refuses_and_help_exits_clean(env, capsys):
    assert door.main(["--port", "1"]) == 3
    assert door.main(["--help"]) == 0
    assert "PROXIMO_REST_HOST" in capsys.readouterr().out


_PROBE = """
import sys
from starlette.testclient import TestClient
{build}
c = TestClient(app, base_url="http://localhost")
r1 = c.post("/tools/proximo_call", json={mutate!r}, headers={{"Authorization": "Bearer t0k"}})
r2 = c.post("/tools/no_such_tool", json={{}}, headers={{"Authorization": "Bearer t0k"}})
print(r1.status_code, r2.status_code)
"""


def _probe(env, build: str) -> list[str]:
    code = _PROBE.format(build=build, mutate=MUTATE)
    out = subprocess.run([sys.executable, "-c", code],  # noqa: S603 -- our own interpreter, our literal
                         env={**os.environ, "PROXIMO_LEDGER_LOG": str(env / "audit.log")},
                         capture_output=True, text=True, check=True).stdout.strip()
    return out.splitlines()


def test_the_door_serves_refuses_and_rejects_in_a_fresh_interpreter(env):
    """A fresh interpreter: build the door, be refused by it, reject an unknown tool. Both rows go to
    the core's ledger."""
    (statuses,) = _probe(env, "from proximo.doors import rest as f; app = f.build_app(token='t0k')")
    assert statuses == "502 404"
    assert {r["action"] for r in _rows(env)} == {"refuse", "call_rejected"}


def test_a_remote_that_cannot_be_used_says_so_through_the_door(env, estate):
    """The secret file of the remote is one that other users can read. The check raises a
    RuntimeError; a caller must read the sentence of the core, not "RuntimeError", and not the path."""
    token = estate.secret("open.token")
    os.chmod(token, 0o644)
    estate.change("pve", token_path=token)
    r = _client().post("/tools/proximo_read", json={"remote": "pve", "path": "/nodes"}, headers=BEARER)
    err = r.json()["error"]
    assert r.status_code == 502
    assert "remote lab/pve is not usable" in err and "chmod 600" in err and token not in err
    assert not err.endswith("failed: RuntimeError")


def test_surfaces_set_for_the_044_door_refuse_this_door(env, monkeypatch, capsys):
    """Proximo has no surfaces. An operator who sets PROXIMO_SURFACES is told so: the door does not start
    and does not silently serve more tools than the operator expects."""
    import uvicorn
    ran = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: ran.append(1))
    monkeypatch.setenv("PROXIMO_SURFACES", "pve")
    assert door.main([]) == 3
    assert ran == [] and "no surfaces" in capsys.readouterr().err
    assert _rows(env) == []
