"""The escape sites below escape the characters a person cannot see.

The sites driven here are refusals and errors (the MCP door's, the A2A door's, the validation sentence), a
caller's own bytes said back (a called path, a plan's change values, a fields refusal), and the sites named
below (a diagnosis's flags, a consult's guest names as each door writes them, an undo rollback's path, the mcp
1.x branch's unknown tool). Each is driven with a right-to-left override, a tag character and an ANSI escape,
and its output is searched for the raw character. These tests make no claim about the vendor's data in an
answer; that is driven at the doors' exits in `test_hidden_characters_in_vendor_data.py`.
"""
from __future__ import annotations

import asyncio
import json
import os
from typing import Any

import pytest

import test_consult as tcon
import test_core_download as tdl
import test_hidden_characters_in_vendor_data as thc
import test_safety_holds_at_every_door as seam
from proximo.core.doors import mcp as door
from proximo.core.engine import diagnose, engine, rawdoor
from proximo.core.engine.errors import ProximoError

HIDDEN = {"right-to-left override": "\u202e", "tag character": "\U000e0041", "ANSI escape": "\x1b[31m"}
#: the hidden characters a path can carry: a control character is refused by the path's spelling first
PATH_SAFE = {k: v for k, v in HIDDEN.items() if not v.startswith("\x1b")}

lane, cfg = tdl.lane, tdl.cfg


def _raw(text: str, ch: str) -> bool:
    """`ch` is in `text` as itself (its first character is enough: an escape spells it in ASCII)."""
    return ch[0] in text


class _Rows:
    def __init__(self, body: Any):
        self.body = body

    def call(self, method, path, params=None):
        return json.loads(json.dumps(self.body))


def _serve(monkeypatch, body):
    monkeypatch.setattr(engine, "_client", lambda product, c=None: _Rows(body))


def _mcp_error(tool: str, args: dict[str, Any]) -> str:
    pytest.importorskip("mcp")
    try:
        asyncio.run(door.build_server().call_tool(tool, args))
    except Exception as e:  # noqa: BLE001 -- the refusal's text is what a caller reads
        return str(e)
    raise AssertionError("the call was not refused")


@pytest.mark.parametrize("ch", HIDDEN.values(), ids=HIDDEN.keys())
def test_a_fields_refusal_escapes_a_key_it_names(armed_plane, monkeypatch, ch):
    _serve(monkeypatch, [{"name": "a", f"k{ch}y": 1}])
    with pytest.raises(ProximoError) as e:
        engine.execute(engine.resolve("pve", "GET", "/nodes"), {}, cfg=armed_plane, path="/nodes", fields="nope")
    assert "k" in str(e.value) and not _raw(str(e.value), ch)


@pytest.mark.parametrize("ch", HIDDEN.values(), ids=HIDDEN.keys())
def test_the_mcp_door_escapes_a_refusals_text(armed_plane, monkeypatch, ch):
    def refuse(*a, **k):
        raise ProximoError(f"no{ch}pe")
    monkeypatch.setattr(engine, "execute", refuse)
    assert "pe" in (text := _mcp_error("proximo_read", {"plane": "pve", "path": "/version"})) and not _raw(text, ch)


@pytest.mark.parametrize("ch", HIDDEN.values(), ids=HIDDEN.keys())
def test_the_mcp_door_escapes_an_undeclared_arguments_name(ch):
    text = _mcp_error("proximo_read", {"plane": "pve", "path": "/version", f"x{ch}y": 1})
    assert "unexpected arguments" in text and not _raw(text, ch)


@pytest.mark.parametrize("ch", HIDDEN.values(), ids=HIDDEN.keys())
def test_the_mcp_door_escapes_any_other_tool_error(monkeypatch, ch):
    from proximo.core.doors.mcpcompat import ToolError

    def fail(*a, **k):
        raise ToolError(f"odd{ch}one")
    monkeypatch.setattr(engine, "execute", fail)
    text = _mcp_error("proximo_read", {"plane": "pve", "path": "/version"})
    assert "one" in text and not _raw(text, ch)


@pytest.mark.parametrize("ch", HIDDEN.values(), ids=HIDDEN.keys())
def test_the_mcp_1x_branch_escapes_an_unknown_tools_name(monkeypatch, ch):
    """Only one SDK major is installed per run, so the 1.x branch is driven over a stand-in for its SDK base
    (the two attributes the branch reads): the branch's own refusal of a name it does not have is what runs."""
    from types import SimpleNamespace

    from proximo.core.doors import mcpcompat

    class Base:
        def __init__(self, name, instructions=None):
            self._mcp_server = SimpleNamespace()
            self._tool_manager = SimpleNamespace(_tools={})
    monkeypatch.setattr(mcpcompat, "MCP_MAJOR", 1)
    monkeypatch.setattr(mcpcompat, "ServerClass", Base)
    with pytest.raises(Exception, match="Unknown tool") as e:
        asyncio.run(mcpcompat.make_server("t", "0").call_tool(f"bad{ch}tool", {}))
    assert "tool" in str(e.value) and not _raw(str(e.value), ch)


@pytest.mark.parametrize("ch", HIDDEN.values(), ids=HIDDEN.keys())
def test_the_a2a_door_escapes_a_failed_tasks_text(ch):
    pytest.importorskip("a2a")
    from a2a.helpers.proto_helpers import get_text_parts

    from proximo.core.doors.a2a.executor import ProximoAgentExecutor

    class Updater:
        def new_agent_message(self, parts):
            return parts

        async def failed(self, message):
            self.message = message
    u = Updater()
    asyncio.run(ProximoAgentExecutor(dispatch=None, record=None)._fail(u, f"bad{ch}tool"))
    text = "".join(get_text_parts(u.message))
    assert "tool" in text and not _raw(text, ch)


@pytest.mark.parametrize("ch", HIDDEN.values(), ids=HIDDEN.keys())
def test_a_diagnosis_escapes_its_flags(armed_plane, monkeypatch, ch):
    storage = [{"storage": f"nfs{ch}a", "type": "nfs", "active": 0, "enabled": 1}]
    class Node:
        def call(self, method, path, params=None):
            return storage if path.endswith("/storage") else [] if path.endswith("/tasks") else \
                {"cpu": 0.1, "memory": {"used": 1, "total": 2}, "rootfs": {"used": 1, "total": 2}}
    monkeypatch.setattr(engine, "_client", lambda product, c=None: Node())
    flags = diagnose.run("pve", "/nodes/pve1", cfg=armed_plane)["flags"]
    said = [f for f in flags if f.startswith("storage nfs")]
    assert said and not any(_raw(f, ch) for f in said)


# --- a VALUE leaves whole, and the door's exit writes its hidden characters as escapes --------------------
# A path a caller sent and a plan's change are values a client may send back, so the answer object holds them
# whole; each test drives the three doors whose serialisation is ours (the shell, the MCP text block, REST) and
# asserts (a) no raw hidden character in the text the door emits, (b) the parsed value is the original.


@pytest.fixture
def at_doors(armed_plane, monkeypatch):
    """The doors read the box from the env: the armed plane's, with a token file in the vendor's format."""
    with open(armed_plane.token_path, "w") as f:
        f.write("test@pam!t=00000000-0000-0000-0000-000000000000")
    os.chmod(armed_plane.token_path, 0o600)
    monkeypatch.setenv("PROXIMO_API_BASE_URL", armed_plane.base_url)
    monkeypatch.setenv("PROXIMO_TOKEN_PATH", armed_plane.token_path)
    return armed_plane


def _every_door(tool: str, args: dict[str, Any], argv: list[str]) -> list[tuple[str, str, dict[str, Any]]]:
    """(door, the text it emitted, that text parsed) on the shell, the MCP text block (stdio, HTTP) and REST."""
    return [("shell", *thc._shell_emitted(argv)), *((w, *thc._emitted(w, tool, args)) for w in thc.EXITS)]


@pytest.mark.parametrize("ch", PATH_SAFE.values(), ids=PATH_SAFE.keys())
def test_a_reads_called_path_is_whole_and_emitted_escaped(at_doors, monkeypatch, ch):
    _serve(monkeypatch, {"cpu": 0.1})
    path = f"/nodes/pv{ch}e1/status"
    for door_, text, out in _every_door("proximo_read", {"plane": "pve", "path": path}, ["pve", "GET", path]):
        assert not _raw(text, ch) and out["called_path"] == path, door_


@pytest.mark.parametrize("ch", PATH_SAFE.values(), ids=PATH_SAFE.keys())
def test_a_recalls_called_path_is_whole_and_emitted_escaped(at_doors, monkeypatch, ch):
    monkeypatch.setenv("PROXIMO_STORE", "on")
    path = f"/nodes/pv{ch}e1/qemu"
    row = engine.resolve("pve", "GET", path)
    for body in ([{"vmid": 1, "status": "running"}], [{"vmid": 1, "status": "stopped"}]):
        _serve(monkeypatch, body)
        engine.execute(row, {}, cfg=at_doors, path=path)
    for door_, text, out in _every_door("proximo_read", {"plane": "pve", "path": path, "since": "1h"},
                                        ["pve", "GET", path, "--since", "1h"]):
        assert not _raw(text, ch) and out["called_path"] == path, door_


@pytest.mark.parametrize("ch", PATH_SAFE.values(), ids=PATH_SAFE.keys())
def test_a_diagnosis_called_path_is_whole_and_emitted_escaped(at_doors, monkeypatch, ch):
    _serve(monkeypatch, [])
    path = f"/nodes/pv{ch}e1"
    for door_, text, out in _every_door("proximo_read", {"plane": "pve", "path": path, "diagnose": True},
                                        ["pve", "GET", path, "--diagnose"]):
        assert not _raw(text, ch) and out["called_path"] == path, door_


@pytest.mark.parametrize("ch", PATH_SAFE.values(), ids=PATH_SAFE.keys())
def test_a_downloads_called_path_is_whole_and_emitted_escaped(at_doors, lane, monkeypatch, ch):
    tdl._wire(monkeypatch, tdl._Fake(tdl._streaming(b"bytes")))
    path = f"/nodes/pv{ch}e1/storage/pbs/file-restore/download"
    args = dict(tdl.PVE_ARGS)
    for door_, text, out in _every_door("proximo_read", {"plane": "pve", "path": path, "args": args},
                                        ["pve", "GET", path, *(f"{k}={v}" for k, v in args.items())]):
        assert not _raw(text, ch) and out["called_path"] == path, door_


@pytest.mark.parametrize("ch", PATH_SAFE.values(), ids=PATH_SAFE.keys())
def test_an_undo_rollbacks_called_path_is_whole_and_emitted_escaped(at_doors, monkeypatch, ch):
    """The rollback's path is rebuilt from the capture a container command wrote; the node carries the
    character through the vendor's own snapshot and the ledger (the shell lane then refuses that node, after the
    snapshot landed), and the rollback plan's `called_path` is that path, whole."""
    import test_core_shell_snapshot as tss
    monkeypatch.setenv(tss.shell.TARGET_ENV, "pve")
    monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1")
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", tss.CT)
    monkeypatch.setattr(tss.spine, "_SLEEP", lambda s: None)
    tss._wire(monkeypatch)
    path = f"/nodes/pv{ch}e1/lxc/{tss.CT}/exec"
    with pytest.raises(ProximoError, match="not a shell address"):     # the snapshot lands, the command does not
        engine.execute(engine.resolve("pve", "POST", path), {"command": ["id"], "snapshot": True},
                       cfg=at_doors, path=path)
    ref = [r for r in tss._rows() if r["action"] == "core.undo_point"][-1]["entry_hash"][:12]
    for door_, text, out in _every_door("proximo_call", {"plane": "pve", "method": "undo", "path": ref},
                                        ["pve", "undo", ref, "--plan"]):
        assert out["status"] == "plan", door_
        assert not _raw(text, ch) and out["called_path"].startswith(f"/nodes/pv{ch}e1/lxc/"), door_
        assert out["called_path"].endswith("/rollback"), door_


@pytest.mark.parametrize("ch", HIDDEN.values(), ids=HIDDEN.keys())
def test_a_plans_change_values_are_whole_and_emitted_escaped(at_doors, monkeypatch, ch):
    _serve(monkeypatch, {"memory": "4096", "description": "old"})
    path = "/nodes/pve1/qemu/101/config"
    value = f"new{ch}one"
    for door_, text, out in _every_door("proximo_plan", {"plane": "pve", "method": "PUT", "path": path,
                                                         "args": {"description": value}},
                                        ["pve", "PUT", path, f"description={value}", "--plan"]):
        assert not _raw(text, ch) and out["change"]["description"]["to"] == value, door_


def _consult_names(monkeypatch, name: str) -> None:
    guests = [{"id": "qemu/101", "type": "qemu", "vmid": 101, "node": "pve1"}]
    tcon._serve(monkeypatch, tcon._estate_answers(guests=guests, configs={
        "/nodes/pve1/qemu/101/config": {"scsi0": "local-lvm:vm-101-disk-0", "name": name}}))


def _a2a_plan_text(args: dict[str, Any]) -> str:
    """A2A's application/json text part for a plan, as the door sent it."""
    import uuid

    import test_the_library_exits_escape_hidden_characters as lib
    from proximo.core.doors.a2a import door as a2a
    body = {"jsonrpc": "2.0", "id": "c", "method": "SendMessage", "params": {"message": {
        "messageId": str(uuid.uuid4()), "role": "ROLE_USER", "parts": [{"data": {"tool": "proximo_plan",
                                                                                  "params": args}}]}}}
    r = asyncio.run(lib._a2a_post(a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER), body))
    (result,) = [a for a in r.json()["result"]["task"]["artifacts"] if a.get("name") == "result"]
    return result["parts"][-1]["text"]


def _consult_on_every_door() -> list[tuple[str, str, dict[str, Any]]]:
    args = {"plane": "pve", "method": "DELETE", "path": tcon.VOL}
    text = _a2a_plan_text(args)
    return [*_every_door("proximo_plan", args, ["pve", "DELETE", tcon.VOL, "--plan"]), ("a2a", text, json.loads(text))]


@pytest.mark.parametrize("ch", HIDDEN.values(), ids=HIDDEN.keys())
def test_a_plans_consult_names_a_guest_as_the_vendor_did_and_emits_it_escaped(at_doors, monkeypatch, ch):
    """Consult carries the vendor's value; the doors write it escaped, as every other value: the name a client
    parses is the guest's own, and no door's text holds the character raw."""
    _consult_names(monkeypatch, f"web{ch}x")
    for door_, text, out in _consult_on_every_door():
        assert out["consult"]["affects"][0]["name"] == f"web{ch}x" and not _raw(text, ch), door_


def test_a_real_override_and_its_six_literal_characters_name_two_guests_on_every_door(at_doors, monkeypatch):
    """A guest named with a real U+202E and one named with the six characters backslash, u, 2, 0, 2, e parse as
    two different names on every door (they read the same when consult wrote escape text)."""
    real, literal = "web\u202ex", "web\\u202ex"
    assert len(real) == 5 and len(literal) == 10
    seen: dict[str, list[str]] = {}
    for name in (real, literal):
        _consult_names(monkeypatch, name)
        for door_, _, out in _consult_on_every_door():
            seen.setdefault(door_, []).append(out["consult"]["affects"][0]["name"])
    assert len(seen) == 5 and all(names == [real, literal] for names in seen.values()), seen


def test_the_plain_helper_is_what_every_site_calls():
    """The control: `plain` escapes each of the three, so a site that calls it cannot pass one through."""
    assert all(not _raw(rawdoor.plain(f"a{ch}b"), ch) for ch in HIDDEN.values())
