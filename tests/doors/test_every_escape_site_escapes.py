"""The escape sites below escape the characters a person cannot see.

The sites driven here are of three kinds:

- refusals and errors: the MCP door's, the A2A door's, the validation sentence
- a caller's own bytes said back: a called path, a plan's change values, a fields refusal
- the other sites named below: a diagnosis's flags, a consult's guest names as each door writes them, the path of a
  container command

Each is driven with a right-to-left override, a tag character and an ANSI escape, and its output is searched for
the raw character. These tests make no claim about the vendor's data in an answer; that is driven at the doors'
exits in `test_hidden_characters_in_vendor_data.py`.
"""
from __future__ import annotations

import asyncio
import json
import os
from typing import Any

import pytest

import test_a_download_lands_on_disk_never_in_an_answer as tdl
import test_hidden_characters_in_vendor_data as thc
import test_safety_holds_at_every_door as seam
from conftest import McpRefused, mcp_call
from proximo import echo
from proximo.core import diagnose, engine, task_wait
from proximo.errors import ProximoError

HIDDEN = {"right-to-left override": "\u202e", "tag character": "\U000e0041", "ANSI escape": "\x1b[31m"}
#: the hidden characters a path can carry: a control character is refused by the path's spelling first
PATH_SAFE = {k: v for k, v in HIDDEN.items() if not v.startswith("\x1b")}

lane, config = tdl.lane, tdl.config


def _raw(text: str, ch: str) -> bool:
    """`ch` is in `text` as itself (its first character is enough: an escape spells it in ASCII)."""
    return ch[0] in text


class _Rows:
    def __init__(self, body: Any):
        self.body = body

    def call(self, method, path, params=None):
        return json.loads(json.dumps(self.body))


def _serve(monkeypatch, body):
    monkeypatch.setattr(engine, "_client", lambda product, c: _Rows(body))


def _mcp_error(tool: str, args: dict[str, Any]) -> str:
    pytest.importorskip("mcp")
    try:
        asyncio.run(mcp_call(tool, args))
    except McpRefused as e:
        return str(e)
    raise AssertionError("the call was not refused")


@pytest.mark.parametrize("ch", HIDDEN.values(), ids=HIDDEN.keys())
def test_a_fields_refusal_escapes_a_key_it_names(armed_remote, monkeypatch, ch):
    _serve(monkeypatch, [{"name": "a", f"k{ch}y": 1}])
    with pytest.raises(ProximoError) as e:
        engine.execute(engine.resolve("pve", "GET", "/nodes"), {}, config=armed_remote, path="/nodes",
                       fields="nope")
    assert "k" in str(e.value) and not _raw(str(e.value), ch)


@pytest.mark.parametrize("ch", HIDDEN.values(), ids=HIDDEN.keys())
def test_the_mcp_door_escapes_a_refusals_text(armed_remote, monkeypatch, ch):
    def refuse(*a, **k):
        raise ProximoError(f"no{ch}pe")
    monkeypatch.setattr(engine, "execute", refuse)
    text = _mcp_error("proximo_read", {"remote": "pve", "path": "/version"})
    assert echo.plain(f"no{ch}pe") in text and not _raw(text, ch)


@pytest.mark.parametrize("ch", HIDDEN.values(), ids=HIDDEN.keys())
def test_the_mcp_door_escapes_an_undeclared_arguments_name(ch):
    text = _mcp_error("proximo_read", {"remote": "pve", "path": "/version", f"x{ch}y": 1})
    assert text.startswith("proximo_read takes no argument named 'x") and not _raw(text, ch)


@pytest.mark.parametrize("ch", HIDDEN.values(), ids=HIDDEN.keys())
def test_the_mcp_door_gives_the_type_of_any_other_error_and_not_its_text(monkeypatch, ch):
    def fail(*a, **k):
        raise LookupError(f"odd{ch}one")
    monkeypatch.setattr(engine, "execute", fail)
    text = _mcp_error("proximo_read", {"remote": "pve", "path": "/version"})
    assert text == "tool 'proximo_read' failed: LookupError"


@pytest.mark.parametrize("ch", HIDDEN.values(), ids=HIDDEN.keys())
def test_the_a2a_door_escapes_a_failed_tasks_text(ch):
    pytest.importorskip("a2a")
    from a2a.helpers.proto_helpers import get_text_parts

    from proximo.doors.a2a_agent import DoorTaskStore, ProximoAgentExecutor

    class Updater:
        def new_agent_message(self, parts):
            return parts

        async def failed(self, message):
            self.message = message
    u = Updater()
    asyncio.run(ProximoAgentExecutor(estate=None, record=None, store=DoorTaskStore())._fail(u, f"bad{ch}tool"))
    text = "".join(get_text_parts(u.message))
    assert "tool" in text and not _raw(text, ch)


@pytest.mark.parametrize("ch", HIDDEN.values(), ids=HIDDEN.keys())
def test_a_diagnosis_escapes_its_flags(armed_remote, monkeypatch, ch):
    storage = [{"storage": f"nfs{ch}a", "type": "nfs", "active": 0, "enabled": 1}]
    class Node:
        def call(self, method, path, params=None):
            return storage if path.endswith("/storage") else [] if path.endswith("/tasks") else \
                {"cpu": 0.1, "memory": {"used": 1, "total": 2}, "rootfs": {"used": 1, "total": 2}}
    monkeypatch.setattr(engine, "_client", lambda product, c: Node())
    flags = diagnose.run("pve", "/nodes/pve1", config=armed_remote)["flags"]
    said = [f for f in flags if f.startswith("storage nfs")]
    assert said and not any(_raw(f, ch) for f in said)


# --- a VALUE leaves whole, and the door's exit writes its hidden characters as escapes --------------------
#
# A path a caller sent and a plan's change are values a client may send back, so the answer object holds them
# whole. Each test drives the three doors whose serialisation is ours: the shell, the MCP text block and REST.
# It asserts two things:
# - No raw hidden character is in the text the door emits.
# - The parsed value is the original.


@pytest.fixture
def at_doors(armed_remote, monkeypatch):
    """The doors read the remote `lab/pve` from the sites file: the armed one, with a token file in the
    form of the vendor. A call names it with `remote="pve"`."""
    with open(armed_remote.token_path, "w") as f:
        f.write("test@pam!t=00000000-0000-0000-0000-000000000000")
    os.chmod(armed_remote.token_path, 0o600)
    return armed_remote


def _every_door(tool: str, args: dict[str, Any], argv: list[str]) -> list[tuple[str, str, dict[str, Any]]]:
    """(door, the text it emitted, that text parsed) on the shell, the MCP text block (stdio, HTTP) and REST."""
    return [("shell", *thc._shell_emitted(argv)), *((w, *thc._emitted(w, tool, args)) for w in thc.EXITS)]


@pytest.mark.parametrize("ch", PATH_SAFE.values(), ids=PATH_SAFE.keys())
def test_a_reads_path_is_whole_and_emitted_escaped(at_doors, monkeypatch, ch):
    _serve(monkeypatch, {"cpu": 0.1})
    path = f"/nodes/pv{ch}e1/status"
    for door_, text, out in _every_door("proximo_read", {"remote": "pve", "path": path},
                                        ["GET", path, "--remote", "pve"]):
        assert not _raw(text, ch) and out["path"] == path, door_


@pytest.mark.parametrize("ch", PATH_SAFE.values(), ids=PATH_SAFE.keys())
def test_a_recalls_path_is_whole_and_emitted_escaped(at_doors, monkeypatch, ch):
    monkeypatch.setenv("PROXIMO_STORE", "on")
    path = f"/nodes/pv{ch}e1/qemu"
    row = engine.resolve("pve", "GET", path)
    for body in ([{"vmid": 1, "status": "running"}], [{"vmid": 1, "status": "stopped"}]):
        _serve(monkeypatch, body)
        engine.execute(row, {}, config=at_doors, path=path)
    for door_, text, out in _every_door("proximo_read", {"remote": "pve", "path": path, "since": "1h"},
                                        ["GET", path, "--since", "1h", "--remote", "pve"]):
        assert not _raw(text, ch) and out["path"] == path, door_


@pytest.mark.parametrize("ch", PATH_SAFE.values(), ids=PATH_SAFE.keys())
def test_a_diagnosis_path_is_whole_and_emitted_escaped(at_doors, monkeypatch, ch):
    _serve(monkeypatch, [])
    path = f"/nodes/pv{ch}e1"
    for door_, text, out in _every_door("proximo_read", {"remote": "pve", "path": path, "diagnose": True},
                                        ["GET", path, "--diagnose", "--remote", "pve"]):
        assert not _raw(text, ch) and out["path"] == path, door_


@pytest.mark.parametrize("ch", PATH_SAFE.values(), ids=PATH_SAFE.keys())
def test_a_downloads_path_is_whole_and_emitted_escaped(at_doors, lane, monkeypatch, ch):
    tdl._wire(monkeypatch, tdl._Fake(tdl._streaming(b"bytes")))
    path = f"/nodes/pv{ch}e1/storage/pbs/file-restore/download"
    args = dict(tdl.PVE_ARGS)
    for door_, text, out in _every_door("proximo_read", {"remote": "pve", "path": path, "args": args},
                                        ["GET", path, *(f"{k}={v}" for k, v in args.items()), "--remote", "pve"]):
        assert not _raw(text, ch) and out["path"] == path, door_


@pytest.mark.parametrize("ch", PATH_SAFE.values(), ids=PATH_SAFE.keys())
def test_a_container_command_on_a_node_with_a_hidden_character_is_refused_before_its_snapshot(
        at_doors, monkeypatch, ch):
    """A container command finds the SSH destination of its node in `nodes` of the remote before the
    snapshot. A node name with a hidden character is not a node name, so the call is refused there: no snapshot
    lands, no capture is written, and no rollback path can carry the character. The refusal does not say the
    character raw."""
    import test_a_container_command_takes_a_snapshot_first as tss
    monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1")
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", tss.CT)
    monkeypatch.setattr(task_wait, "_SLEEP", lambda s: None)
    api, sh = tss._wire(monkeypatch)
    path = f"/nodes/pv{ch}e1/lxc/{tss.CT}/exec"
    with pytest.raises(ProximoError, match="a shell path must be concrete and must name a PVE node") as e:
        engine.execute(engine.resolve("pve", "POST", path), {"command": ["id"], "snapshot": True},
                       config=at_doors, path=path)
    assert not _raw(str(e.value), ch)
    assert api.calls == [] and sh.calls == []
    assert not [r for r in tss._rows() if r["action"] == "undo_point"]


@pytest.mark.parametrize("ch", HIDDEN.values(), ids=HIDDEN.keys())
def test_a_plans_change_values_are_whole_and_emitted_escaped(at_doors, monkeypatch, ch):
    _serve(monkeypatch, {"memory": "4096", "description": "old"})
    path = "/nodes/pve1/qemu/101/config"
    value = f"new{ch}one"
    for door_, text, out in _every_door("proximo_plan", {"remote": "pve", "method": "PUT", "path": path,
                                                         "args": {"description": value}},
                                        ["PUT", path, f"description={value}", "--plan", "--remote", "pve"]):
        assert not _raw(text, ch) and out["change"]["description"]["to"] == value, door_


def _a2a_plan_text(args: dict[str, Any]) -> str:
    """A2A's application/json text part for a plan, as the door sent it."""
    import uuid

    import test_the_library_exits_escape_hidden_characters as lib
    from proximo.doors import a2a as a2a
    body = {"jsonrpc": "2.0", "id": "c", "method": "SendMessage", "params": {"message": {
        "messageId": str(uuid.uuid4()), "role": "ROLE_USER", "parts": [{"data": {"tool": "proximo_plan",
                                                                                  "params": args}}]}}}
    r = asyncio.run(lib._a2a_post(a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER), body))
    (result,) = [a for a in r.json()["result"]["task"]["artifacts"] if a.get("name") == "result"]
    return result["parts"][-1]["text"]


def test_the_plain_helper_is_what_every_site_calls():
    """The control: `plain` escapes each of the three, so a site that calls it cannot pass one through."""
    assert all(not _raw(echo.plain(f"a{ch}b"), ch) for ch in HIDDEN.values())
