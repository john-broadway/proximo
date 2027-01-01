"""The path that Proximo governs is the path that is sent, and the path that a door guards is the path it serves.

1. `path_check.reject_malformed` refuses a lone `.` segment (or `%2e`), as it refuses `..`. httpx
   removes a dot segment: `PUT /nodes/localhost/network/.` on pbs matches the row
   `PUT /nodes/{node}/network/{iface}`, but httpx sends `PUT /nodes/localhost/network`, which is a
   different path (on pbs, the network reload).

2. The guards of the perimeter keep their protection when an embedder mounts a door under a Starlette
   `Mount` prefix. The request then has the FULL path (`/prefix/tools/...`), which no door's `protect`
   selects. So the guards ask about the path that the mounted app routes on, and about the full
   path too: a mount can only add protection, never remove it.
"""

from __future__ import annotations

import os

import pytest

pytest.importorskip("starlette")

from starlette.applications import Starlette  # noqa: E402
from starlette.routing import Mount  # noqa: E402
from starlette.testclient import TestClient  # noqa: E402

from proximo.core import engine, governance, path_check, principal  # noqa: E402
from proximo.doors import rest as door  # noqa: E402
from proximo.errors import ProximoError  # noqa: E402

DOT_SHAPES = [
    "/nodes/localhost/network/.",          # pbs: sent, it is the network reload
    "/nodes/localhost/network/%2e",
    "/nodes/localhost/network/%2E",
    "/remotes/remote/.",                   # pdm
    "/nodes/localhost/qemu/.",             # pve
    "/nodes/./qemu/100/status/current",    # a dot in the middle
    "/.",
]


@pytest.mark.parametrize("path", DOT_SHAPES)
def test_a_dot_segment_is_refused_at_the_spelling(path):
    with pytest.raises(ProximoError, match="malformed path"):
        path_check.reject_malformed(path)
    with pytest.raises(ProximoError, match="malformed path"):
        path_check.reject_malformed(path, allow_placeholders=True)


def test_a_pbs_put_with_a_dot_segment_reaches_no_row():
    with pytest.raises(ProximoError, match="malformed path"):
        engine.resolve("pbs", "PUT", "/nodes/localhost/network/.")


@pytest.mark.parametrize("path", [
    "/nodes/pve1/storage/local/content/local:iso/Windows 11 Pro.iso".replace(" ", "%20"),
    "/nodes/pve1/qemu/100/status/current",
    "/nodes/pve1/storage/local/content/local%3Aiso%2Fa..b.iso",   # dots inside a value stay legal
    "/nodes/pve1/network/.vmbr0",
])
def test_a_dot_inside_a_value_is_still_legal(path):
    path_check.reject_malformed(path)


# --- 2. a door mounted under a prefix keeps its guards ---------------------------------------

TOKEN = "t0k"  # noqa: S105 -- a test's own bearer


@pytest.fixture
def env(monkeypatch, tmp_path):
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES"):
            monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    yield tmp_path
    principal.set_serving_door("mcp-stdio")


def _mounted(prefix: str = "/proximo") -> TestClient:
    outer = Starlette(routes=[Mount(prefix, app=door.build_app(token=TOKEN))])
    return TestClient(outer, base_url="http://localhost")


def test_the_bearer_holds_under_a_mount_prefix(env):
    r = _mounted().post("/proximo/tools/proximo_find", json={"query": "datastore"})
    assert r.status_code == 401, r.text


def test_the_bearer_still_lets_the_right_caller_in_under_a_mount_prefix(env):
    r = _mounted().post("/proximo/tools/proximo_find", json={"query": "datastore"},
                        headers={"Authorization": f"Bearer {TOKEN}"})
    assert r.status_code == 200, r.text


def test_the_cross_origin_guard_holds_under_a_mount_prefix(env):
    r = _mounted().post("/proximo/tools/proximo_find", content=b'{"query":"x"}',
                        headers={"Authorization": f"Bearer {TOKEN}", "Content-Type": "text/plain"})
    assert r.status_code == 415, r.text


def test_the_document_is_behind_the_bearer_and_health_stays_open_under_a_mount_prefix(env):
    assert _mounted().get("/proximo/openapi.json").status_code == 401
    assert _mounted().get("/proximo/openapi.json", headers={"Authorization": f"Bearer {TOKEN}"}).status_code == 200
    assert _mounted().get("/proximo/healthz").status_code == 200


def test_the_route_path_strips_only_a_whole_segment_prefix():
    from proximo.doors.perimeter import _guarded_paths
    assert _guarded_paths({"path": "/p/tools/x", "root_path": "/p"}) == ("/p/tools/x", "/tools/x")
    assert _guarded_paths({"path": "/px/tools", "root_path": "/p"}) == ("/px/tools",)
    assert _guarded_paths({"path": "/tools/x", "root_path": ""}) == ("/tools/x",)
    assert _guarded_paths({"path": "/tools/x"}) == ("/tools/x",)


def test_the_cross_origin_fetch_metadata_check_holds_under_a_mount_prefix(env):
    r = _mounted().post("/proximo/tools/proximo_find", json={"query": "x"},
                        headers={"Authorization": f"Bearer {TOKEN}", "Sec-Fetch-Site": "cross-site"})
    assert r.status_code == 403, r.text


def test_the_mcp_http_door_holds_under_a_mount_prefix(env):
    pytest.importorskip("mcp")
    from proximo.doors.mcp import http as mcphttp
    outer = Starlette(routes=[Mount("/proximo", app=mcphttp.build_app(token=TOKEN))])
    r = TestClient(outer, base_url="http://localhost").post("/proximo/mcp", json={})
    assert r.status_code == 401, r.text


def test_the_a2a_door_holds_under_a_mount_prefix(env):
    pytest.importorskip("a2a")
    from proximo.doors import a2a as a2a
    outer = Starlette(routes=[Mount("/proximo", app=a2a.build_app(token=TOKEN))])
    r = TestClient(outer, base_url="http://localhost").post("/proximo/", json={})
    assert r.status_code == 401, r.text


# --- a brace that is not a whole segment --------------------------------------------------------

@pytest.mark.parametrize("path", ["/nodes/localhost/network/{/x}", "/nodes/{/qemu/100}", "/nodes/a{b}/status",
                                  "/nodes/{node}x/status", "/nodes/{}/status"])
def test_a_brace_that_is_not_a_whole_segment_is_refused(path):
    with pytest.raises(ProximoError, match="malformed path"):
        path_check.reject_malformed(path, allow_placeholders=True)


def test_every_published_path_still_passes_the_spelling():
    for _product, _method, path in governance.table():
        path_check.reject_malformed(path, allow_placeholders=True)
