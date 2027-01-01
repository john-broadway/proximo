"""A call that is not armed refuses a bad argument as its plan does: the same sentence, the same exit code.

The plan of a mutation on a door that is not armed answers `needs: "arguments"`, exit 3. The call with
`--confirm` answers the same, and its row says `needs: "arguments"`. An argument is what a caller can
fix without an operator, so the call says it before the arm. A call whose arguments are sound is refused for
the arm, exit 2, and its row says `needs: "arm"`.
"""
from __future__ import annotations

import json
import os

import pytest

from proximo.core import engine, planner
from proximo.doors import shell
from proximo.errors import ProximoError
from proximo.vendor import arm

CASES = {
    "a name that the vendor does not publish": ["POST", "/pools", "poolid=x", "nosuchname=1"],
}


@pytest.fixture
def not_armed(monkeypatch, tmp_path, estate):
    """The real arm gate, one remote with a token and no arm source: each mutation lacks the arm."""
    keep = ("PROXIMO_LEDGER_LOG", "PROXIMO_ENV_FILE", "PROXIMO_SITES")
    for var in [v for v in os.environ if v.startswith("PROXIMO_") and v not in keep]:
        monkeypatch.delenv(var)
    token = tmp_path / "token"
    token.write_text("secret-token")
    os.chmod(token, 0o600)
    estate.write({"lab": {"pve": {"product": "pve", "base_url": "https://pve.invalid:8006/api2/json",
                                  "token_path": str(token)}}})

    def no_wire(product, config):
        raise AssertionError("a refused call built a client")
    monkeypatch.setattr(engine, "_client", no_wire)


def _rows() -> list[dict]:
    with open(os.environ["PROXIMO_LEDGER_LOG"], encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


@pytest.mark.parametrize("call", CASES.values(), ids=CASES)
def test_the_call_says_what_its_plan_says(not_armed, capsys, call):
    planned = shell.main([*call, "--plan"])
    plan = json.loads(capsys.readouterr().out)
    assert plan["allowed"] is False and plan["needs"] == "arguments"

    called = shell.main([*call, "--confirm"])
    said = capsys.readouterr().err
    assert called == planned == 3
    assert plan["reason"] in said and "not armed" not in said
    last = _rows()[-1]
    assert last["action"] == "refuse" and last["detail"]["needs"] == "arguments"
    assert last["detail"]["reason"] == plan["reason"]
    assert set(last["detail"]) == {"reason", "needs"}    # the row of an argument refusal, armed or not


# One command, several faults: the first fault that is said is the same from the plan and from the call,
# with the arm and without it. A command with a placeholder given twice and a bad name gets one sentence
# from both. A name over the length of the door gets one kind of error from the call, armed or not. Its
# plan gives the same sentence.
SEVERAL = {
    "a placeholder given twice, and a name": ("PUT", "/nodes/pve1/qemu/101/config", {"vmid": "102", "nosuch": "1"}),
    "a placeholder given twice, and a value": ("PUT", "/nodes/pve1/qemu/101/config", {"vmid": "102", "ostype": "zz"}),
    "a name over the length that the door takes": ("POST", "/pools", {"poolid": "x", "n" * 200: "1"}),
    "a name": ("POST", "/pools", {"poolid": "x", "nosuch": "1"}),
}


def _the_call_says(method: str, path: str, args: dict, config) -> tuple[type, str]:
    with pytest.raises(ProximoError) as said:
        engine.execute(engine.resolve("pve", method, path), dict(args), path=path, config=config)
    return type(said.value), str(said.value)


def _the_plan_says(method: str, path: str, args: dict, config) -> str:
    try:
        planned = planner.plan(engine.resolve("pve", method, path), dict(args), path=path, config=config)
    except ProximoError as exc:                          # a name that no door takes is refused, not planned
        return str(exc)
    assert planned["allowed"] is False and planned["needs"] == "arguments", planned
    return planned["reason"]


@pytest.mark.parametrize("case", SEVERAL.values(), ids=SEVERAL)
def test_the_first_fault_is_the_same_with_the_arm_and_without_it(not_armed, estate, monkeypatch, case):
    config = estate.remote("pve")
    plan_before, call_before = _the_plan_says(*case, config), _the_call_says(*case, config)
    monkeypatch.setattr(arm, "arm_state", lambda config: arm.ArmGateState(True, True, "armed"))
    plan_armed, call_armed = _the_plan_says(*case, config), _the_call_says(*case, config)
    assert call_before == call_armed                     # the kind of the error (the exit code) and the sentence
    assert plan_before == plan_armed == call_armed[1]
    rows = [r for r in _rows() if r["action"] == "refuse"]
    if rows:                                             # a name that no door takes is refused before a row
        assert rows[-1]["detail"] == rows[-2]["detail"] == {"reason": call_armed[1], "needs": "arguments"}


def test_a_call_with_sound_arguments_is_refused_for_the_arm(not_armed, capsys):
    assert shell.main(["POST", "/pools", "poolid=x", "--confirm"]) == 2
    assert "not armed" in capsys.readouterr().err
    assert _rows()[-1]["detail"]["needs"] == "arm"
