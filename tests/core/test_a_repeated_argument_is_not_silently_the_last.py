"""An argument given twice is a list or a refusal, never only the last value.

If `command=/usr/bin/id command=-u` kept only the last value, `-u` would run with no word of the first. If a
JSON array went to a guest's agent exec as one string, the shell could give a VM a program name only. So a
parameter whose PUBLISHED type is an array takes repeats (a list, in order) and a JSON array. Any other
parameter given twice is the caller's mistake, refused before the wire, exit 3.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
from dataclasses import dataclass
from typing import Any

import httpx
import pytest

import test_safety_holds_at_every_door as s5
from proximo.core import engine
from proximo.doors import shell as shell
from proximo.vendor import arm, wire

env = s5.env
NODE, VM = "pve1", "101"
EXEC = f"/nodes/{NODE}/qemu/{VM}/agent/exec"
CONTENT = f"/nodes/{NODE}/storage/nas/content"
#: the remote of each shell call here: `lab/pve` of the default estate
ON = ["--remote", "pve"]
_READ = {"remote": "pve", "path": CONTENT, "args": {"content": "backup", "vmid": "999999"}, "fields": "volid"}


class _Vendor:
    """The stand-in vendor: answers by path and keeps every call it was sent."""

    def __init__(self, answers: dict[str, Any]) -> None:
        self.answers, self.calls = answers, []

    def call(self, method, path, params=None):
        self.calls.append((method, path, dict(params or {})))
        if method == "POST" and path == EXEC:
            return {"pid": 7}
        return json.loads(json.dumps(self.answers.get(path, [])))


@pytest.fixture
def vendor(env, monkeypatch):
    v = _Vendor({"/access/permissions": {"/storage/nas": {"Datastore.Allocate": 1}}})
    monkeypatch.setattr(engine, "_client", lambda product, c: v)
    monkeypatch.setattr(arm, "arm_state", lambda config: arm.ArmGateState(True, True, "armed"))
    monkeypatch.setenv("PROXIMO_ENABLE_AGENT", "1")
    monkeypatch.setenv("PROXIMO_AGENT_ALLOWLIST", VM)
    monkeypatch.delenv("PROXIMO_TAINT_FENCE")          # the rows read bare, not inside the fence
    return v


def _shell(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = shell.main(argv)
    return code, out.getvalue(), err.getvalue()


def _exec_calls(v: _Vendor) -> list[dict[str, Any]]:
    return [p for m, path, p in v.calls if m == "POST" and path == EXEC]


# ---- a repeat, on each door --------------------------------------------------------------------------

def test_parse_args_keeps_every_repeat_in_order_and_a_single_value_a_string():
    assert shell.parse_args(["a=1", "command=x", "command=-u", "command=y"]) == {
        "a": "1", "command": ["x", "-u", "y"]}


@pytest.mark.parametrize("argv", [
    ["POST", EXEC, "command=/usr/bin/id", "command=-u", "--confirm", "--wait", "0", *ON],
    ["POST", EXEC, 'command=["/usr/bin/id","-u"]', "--confirm", "--wait", "0", *ON],
])
def test_the_shell_gives_a_vm_its_program_and_its_arguments(vendor, argv):
    code, _, err = _shell(argv)
    assert code == 0, err
    assert [p["command"] for p in _exec_calls(vendor)] == [["/usr/bin/id", "-u"]]


@pytest.mark.parametrize("which", [d for d in s5.DOORS if d != "shell"])
def test_a_json_door_gives_a_vm_its_program_and_its_arguments(vendor, which):
    out = s5.drive(which, "proximo_call", {"remote": "pve", "method": "POST", "path": EXEC,
                                           "args": {"command": ["/usr/bin/id", "-u"]},
                                           "confirm": True, "wait": 0})
    assert out.answer is not None, out.text
    assert [p["command"] for p in _exec_calls(vendor)] == [["/usr/bin/id", "-u"]]


def test_a_single_command_word_still_goes_as_it_was_given(vendor):
    code, _, err = _shell(["POST", EXEC, "command=/usr/bin/id", "--confirm", "--wait", "0", *ON])
    assert code == 0, err
    assert [p["command"] for p in _exec_calls(vendor)] == ["/usr/bin/id"]


@pytest.mark.parametrize("argv, name", [
    (["POST", EXEC, "command=/usr/bin/id", "input-data=a", "input-data=b", "--confirm", "--wait", "0", *ON],
     "input-data"),
    (["POST", "/nodes/pve1/qemu/101/config", "memory=1024", "memory=2048", "--confirm", *ON], "memory"),
    (["GET", "/nodes/pve1/qemu/101/config", "current=1", "current=0", *ON], "current"),
])
def test_a_repeat_of_a_parameter_that_is_not_an_array_is_the_callers_mistake(vendor, argv, name):
    code, out, err = _shell(argv)
    assert code == 3, (out, err)
    assert name in err and "more than once" in err
    assert vendor.calls == []                      # refused before the wire


def test_a_repeat_with_plan_is_refused_the_same(vendor):
    code, _, err = _shell(["POST", "/nodes/pve1/qemu/101/config", "memory=1", "memory=2", "--plan", *ON])
    assert code == 3 and "memory" in err and "more than once" in err and vendor.calls == []


@dataclass(frozen=True)
class _Config(wire.Remote):
    ledger_log_path: str = ""
    ledger_key_path: str | None = None


def test_a_list_reaches_pve_as_repeated_form_keys_in_order(monkeypatch, tmp_path):
    """The REAL wire.Client, only the transport mocked: PVE reads an array as the key repeated."""
    token = tmp_path / "pve.token"
    token.write_text("user@pam!t=00000000-0000-0000-0000-000000000000")
    os.chmod(token, 0o600)
    config = _Config("pve", "https://pve.invalid:8006/api2/json", str(token),
                     ledger_log_path=str(tmp_path / "audit.log"))
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"data": {"pid": 9}})

    def build(product, c):
        client = wire.Client(config)
        client._client = httpx.Client(transport=httpx.MockTransport(handler),
                                      base_url="https://pve.invalid:8006/api2/json")
        return client

    monkeypatch.setattr(engine, "_client", build)
    monkeypatch.setattr(arm, "arm_state", lambda c: arm.ArmGateState(True, True, None))
    monkeypatch.setenv("PROXIMO_ENABLE_AGENT", "1")
    monkeypatch.setenv("PROXIMO_AGENT_ALLOWLIST", VM)
    row = engine.resolve("pve", "POST", "/nodes/{node}/qemu/{vmid}/agent/exec")
    engine.execute(row, {"command": '["/usr/bin/id","-u"]'}, config=config, ledger_config=config, path=EXEC, wait=0)
    posts = [r for r in seen if r.method == "POST"]
    assert len(posts) == 1
    assert posts[0].content.decode().split("&") == ["command=%2Fusr%2Fbin%2Fid", "command=-u"]
