"""Four rules that a small local model needs, held on every door.

1. A path with no leading slash can be EXACTLY one published path when a slash is put in front (a template
   counts). It is then that path. Any other words are still words to find. A write needs its leading slash.
2. A plan that is refused keeps exit 2 on the shell.
3. The `fields=` refusal on an untrusted path names how many keys the rows carry and never which: the build
   publishes no response keys, so what a row carries is data a guest may have authored.
4. A /cluster/resources-sized answer comes back whole on every door.
All names and values below are invented.
"""
from __future__ import annotations

import asyncio
import contextlib
import io
import json
import uuid
from typing import Any

import pytest

import test_hidden_characters_in_vendor_data as thc
import test_safety_holds_at_every_door as seam
import test_the_library_exits_escape_hidden_characters as lib
from conftest import mcp_result

vendor = thc.vendor

RESOURCES = "/cluster/resources"
STATUS = "/nodes/pve1/status"
CONFIG = "/nodes/pve1/qemu/101/config"
DOORS = ["rest", "mcp-stdio", "mcp-http", "a2a", "shell"]


def _rows(n: int = 45) -> list[dict[str, Any]]:
    """A /cluster/resources-sized answer, every field the vendor sends and invented names."""
    return [{"id": f"qemu/{100 + i}", "type": "qemu" if i % 2 else "lxc", "node": "pve1", "vmid": 100 + i,
             "name": f"guest-{i}-with-a-longish-invented-name", "status": "running", "maxcpu": 4, "maxmem": 8 << 30,
             "mem": i << 20, "disk": 0, "maxdisk": 32 << 30, "uptime": 1000 + i, "template": 0, "tags": "a;b"}
            for i in range(n)]


def _a2a(tool: str, args: dict[str, Any]) -> tuple[bool, Any]:
    """(completed, the answer's JSON text part when it did, else the failure's sentence)."""
    from proximo.doors import a2a as a2a
    app = a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER)
    body = {"jsonrpc": "2.0", "id": "f", "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                   "parts": [{"data": {"tool": tool, "params": args}}]}}}
    task = asyncio.run(lib._a2a_post(app, body)).json()["result"]["task"]
    if task["status"]["state"] == "TASK_STATE_COMPLETED":
        (text,) = [p for p in task["artifacts"][0]["parts"] if p.get("mediaType") == "application/json"]
        return True, json.loads(text["text"])
    return False, task["status"]["message"]["parts"][0]["text"]


def _shell(argv: list[str]) -> tuple[int, str, str]:
    from proximo.doors import shell as shell
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = shell.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _drive(which: str, tool: str, remote: str, method: str, path: str, args: dict[str, Any] | None = None,
           fields: str | None = None) -> tuple[bool, Any]:
    """The same call on one door, on one remote of the default estate: (it answered, the answer's JSON,
    or the refusal's sentence)."""
    args = args or {}
    if which == "shell":
        argv = [method, path, *[f"{k}={v}" for k, v in args.items()], "--remote", remote]
        argv += ["--plan"] if tool == "proximo_plan" else []
        argv += ["--fields", fields] if fields else []
        rc, out, err = _shell(argv)
        if rc == 0 or (tool == "proximo_plan" and out.strip().startswith("{")):
            return True, json.loads(out)
        return False, err
    params: dict[str, Any] = {"remote": remote, "path": path, **({"args": args} if args else {})}
    if tool != "proximo_read":
        params["method"] = method
    if fields:
        params["fields"] = fields
    if tool == "proximo_call":
        params.update(confirm=True, wait=0)
    if which == "a2a":
        return _a2a(tool, params)
    if which == "rest":
        from proximo.doors import rest as http
        status, text = asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER), f"/tools/{tool}", params))
        body = json.loads(text)
        return ("error" not in body), body if "error" not in body else body["error"]
    if which == "mcp-http":
        r = asyncio.run(lib._mcp_post(lib.MODES["json"], tool, params))
        result = json.loads(r.text)["result"]
        text = result["content"][0]["text"]
        return (not result.get("isError")), json.loads(text) if not result.get("isError") else text
    result = asyncio.run(mcp_result(tool, params))
    (text,) = [block["text"] for block in result["content"]]
    return (False, text) if result["isError"] else (True, json.loads(text))


@pytest.fixture
def sent(vendor):
    """Every call the vendor was dialled with, reads too."""
    calls: list[tuple[str, str, Any]] = []
    inner = vendor.call

    def call(method, path, params=None):
        calls.append((method, path, params))
        return inner(method, path, params)

    vendor.call = call
    vendor.answers[RESOURCES] = _rows()
    vendor.answers[STATUS] = {"uptime": 7, "kversion": "invented"}
    return calls


# ---- 1. a path with no leading slash -------------------------------------------------------------------------

@pytest.mark.parametrize("which", DOORS)
@pytest.mark.parametrize("words,wanted", [("cluster/resources", RESOURCES), ("nodes/pve1/status", STATUS)])
def test_an_exact_path_without_its_slash_is_read(sent, which, words, wanted):
    ok, out = _drive(which, "proximo_read", "pve", "GET", words)
    assert ok, out
    assert "matches" not in out and out["data"], str(out)[:300]
    assert [c[1] for c in sent] == [wanted]


@pytest.mark.parametrize("which", DOORS)
def test_an_exact_path_without_its_slash_is_planned(sent, which):
    ok, out = _drive(which, "proximo_plan", "pve", "GET", "cluster/resources")
    assert ok, out
    assert (out["method"], out["published_path"]) == ("GET", "/cluster/resources"), str(out)[:300]


@pytest.mark.parametrize("which", ["rest", "mcp-stdio", "mcp-http", "a2a"])
def test_ordinary_words_still_find(sent, which):
    ok, out = _drive(which, "proximo_read", "pve", "GET", "cluster resources")
    assert ok, out
    assert "matches" in out and "data" not in out, str(out)[:300]
    assert sent == []


@pytest.mark.parametrize("which", ["rest", "mcp-stdio", "mcp-http", "a2a"])
def test_a_word_that_is_no_path_with_a_slash_in_front_is_still_words(sent, which):
    ok, out = _drive(which, "proximo_read", "pve", "GET", "cluster/nonesuch")
    assert not ok and "no published path matched" in str(out), str(out)[:300]
    assert sent == []


SLASHLESS_WRITE = "nodes/pve1/lxc/100/status/stop"


@pytest.mark.parametrize("which", DOORS)
@pytest.mark.parametrize("method,tool", [("POST", "proximo_plan"), ("POST", "proximo_call"),
                                         ("PUT", "proximo_plan"), ("DELETE", "proximo_call")])
def test_a_write_without_its_leading_slash_is_refused_as_malformed_on_every_door(sent, which, method, tool):
    """A slashless path is accepted for READS and finding only: a write names its exact path, slash and all,
    on every door, the shell included, and the refusal is the same sentence."""
    path = {"POST": SLASHLESS_WRITE, "PUT": "nodes/pve1/qemu/101/config", "DELETE": "nodes/pve1/qemu/101"}[method]
    ok, out = _drive(which, tool, "pve", method, path, {"description": "x"} if method == "PUT" else None)
    assert not ok and "malformed path" in str(out) and path in str(out), (which, str(out)[:300])
    assert [c for c in sent if c[0] != "GET"] == []


def test_the_shell_refuses_a_slashless_write_with_the_exit_of_a_malformed_path(sent):
    rc, out, err = _shell(["POST", "/nodes//pve1/lxc/100/status/stop", "--confirm", "--wait", "0", *thc.ON])
    rc2, out2, err2 = _shell(["POST", SLASHLESS_WRITE, "--confirm", "--wait", "0", *thc.ON])
    assert rc2 == rc and rc2 != 0 and out2 == "" and "malformed path" in err2, (rc, rc2, err2)
    assert [c for c in sent if c[0] != "GET"] == []


def test_the_shell_still_reads_a_slashless_exact_path(sent):
    rc, out, err = _shell(["GET", "cluster/resources", *thc.ON])
    assert rc == 0 and [c[1] for c in sent] == [RESOURCES], (rc, err)


# ---- 2. a refused plan keeps its exit -------------------------------------------------------------------------

def test_the_other_plan_refusals_keep_exit_2(sent):
    """Only a name that Proxmox does not publish is the caller's mistake by kind: a plan refused for another
    reason (a path placeholder given twice with different values) stays a refused plan, 2, and carries no kind."""
    rc, out, err = _shell(["POST", "/nodes/pve1/lxc/100/status/stop", "vmid=999", "--plan", *thc.ON])
    plan = json.loads(out)
    assert plan["allowed"] is False and plan["needs"] == "arguments" and "refusal" not in plan, plan
    assert rc == 2, (rc, err)


# ---- 3. the fields refusal on an untrusted path --------------------------------------------------------------

@pytest.mark.parametrize("which", ["rest", "mcp-stdio"])
def test_a_fields_refusal_on_an_untrusted_path_counts_the_keys_and_never_names_them(sent, which):
    ok, out = _drive(which, "proximo_read", "pve", "GET", RESOURCES, fields="nonesuch")
    assert not ok, out
    text = str(out)
    assert "no row carries 'nonesuch'" in text and "14 keys" in text and "fields='all'" in text, text
    assert "maxdisk" not in text and "uptime" not in text, text


# ---- 4. the answer is whole on every door ---------------------------------------------------------------------

@pytest.mark.parametrize("which", DOORS)
def test_a_cluster_resources_sized_answer_comes_back_whole_on_every_door(sent, which):
    rows = _rows()
    assert len(json.dumps(rows)) > 10_000
    ok, out = _drive(which, "proximo_read", "pve", "GET", RESOURCES)
    assert ok, out
    assert out["data"] == rows
