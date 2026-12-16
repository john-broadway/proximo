"""#142 item 26, found by kevwillow's no-skill round on 0.56.0, held on every door.

`--fields volid` on a read with no rows was refused ("the rows are not records"). No rows is an answer. A
non-empty list of non-records is still refused.
"""
from __future__ import annotations

import contextlib
import io
import json
from typing import Any

import pytest

import test_safety_holds_at_every_door as s5
from proximo.core.doors import cli
from proximo.core.engine import engine

env = s5.env
NODE, VM = "pve1", "101"
EXEC = f"/nodes/{NODE}/qemu/{VM}/agent/exec"
CONTENT = f"/nodes/{NODE}/storage/nas/content"
_READ = {"plane": "pve", "path": CONTENT, "args": {"content": "backup", "vmid": "999999"}, "fields": "volid"}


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
    monkeypatch.setattr(engine, "_client", lambda product, c=None: v)
    monkeypatch.setattr(engine.arm, "arm_state", lambda cfg=None: engine.arm.ArmGateState(True, True, "armed"))
    monkeypatch.setenv("PROXIMO_ENABLE_AGENT", "1")
    monkeypatch.setenv("PROXIMO_AGENT_ALLOWLIST", VM)
    monkeypatch.delenv("PROXIMO_TAINT_FENCE")          # the rows read bare, not inside the fence
    return v


def _shell(argv: list[str]) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(argv)
    return code, out.getvalue(), err.getvalue()


def _exec_calls(v: _Vendor) -> list[dict[str, Any]]:
    return [p for m, path, p in v.calls if m == "POST" and path == EXEC]


# ---- item 26 ---------------------------------------------------------------------------------------

def test_the_shell_answers_an_empty_list_with_fields(vendor):
    vendor.answers[CONTENT] = []
    code, out, err = _shell(["pve", "GET", CONTENT, "content=backup", "vmid=999999", "--fields", "volid"])
    assert code == 0, err
    assert json.loads(out)["data"] == []


@pytest.mark.parametrize("which", [d for d in s5.DOORS if d != "shell"])
def test_a_json_door_answers_an_empty_list_with_fields(vendor, which):
    vendor.answers[CONTENT] = []
    out = s5.drive(which, "proximo_read", _READ)
    assert out.answer is not None, out.text
    assert out.answer["data"] == []


def test_the_shell_still_refuses_fields_on_rows_that_are_not_records(vendor):
    vendor.answers[CONTENT] = ["a", "b"]
    code, _, err = _shell(["pve", "GET", CONTENT, "content=backup", "vmid=999999", "--fields", "volid"])
    assert code == 2 and "not records" in err


@pytest.mark.parametrize("which", [d for d in s5.DOORS if d != "shell"])
def test_a_json_door_still_refuses_fields_on_rows_that_are_not_records(vendor, which):
    vendor.answers[CONTENT] = ["a", "b"]
    out = s5.drive(which, "proximo_read", _READ)
    assert out.answer is None and "not records" in out.text


def test_an_empty_list_with_no_names_in_fields_is_still_a_malformed_ask(vendor):
    vendor.answers[CONTENT] = []
    code, _, err = _shell(["pve", "GET", CONTENT, "content=backup", "--fields", ","])
    assert code == 2 and "give names" in err
