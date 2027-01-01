"""The plan and the call judge the arguments in one place. So a grant is never offered for a call that Proximo
then refuses for its arguments. Proximo judges what Proxmox cannot: a name that a consent id would bind, and a
command of the ssh lane. The values are for Proxmox: its answer to the call says what is wrong with one.
"""
from __future__ import annotations

import json
import os

import pytest

from proximo.core import arguments, engine, governance, planner
from proximo.core.row import READ
from proximo.doors import shell
from proximo.errors import ProximoError
from proximo.vendor import pct

CONFIG = "/nodes/pve1/qemu/101/config"
#: a value that Proxmox refuses, and what is sent: the text as it was given
FOR_PROXMOX = {
    "text for a whole number": ("PUT", CONFIG, {"cores": "zz"}),
    "a fraction for a whole number": ("PUT", CONFIG, {"cores": "1.5"}),
    "a word that is no boolean": ("PUT", CONFIG, {"onboot": "maybe"}),
    "text for the id of a new guest": ("POST", "/nodes/pve1/qemu", {"vmid": "abc"}),
    "a number that is not a number": ("PUT", CONFIG, {"cpulimit": "nan"}),
    "a number with no end": ("PUT", CONFIG, {"cpulimit": "inf"}),
    "a value outside the published list": ("PUT", CONFIG, {"ostype": "nosuchos"}),
    "a required argument that is absent": ("POST", "/pools", {}),
}


class Sent(Exception):
    """The call reached the wire."""


class Wire:
    def call(self, method, path, params=None):
        raise Sent(method, path, params or {})


@pytest.fixture
def grants(armed_remote, tmp_path, monkeypatch):
    monkeypatch.setattr(engine, "_client", lambda product, config: Wire())
    path = tmp_path / "grants"
    path.mkdir()
    os.chmod(path, 0o700)
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(path))
    return armed_remote


def _rows() -> list[dict]:
    with open(os.environ["PROXIMO_LEDGER_LOG"], encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


@pytest.mark.parametrize("call", FOR_PROXMOX.values(), ids=FOR_PROXMOX)
def test_a_value_is_sent_to_proxmox_as_it_was_given(armed_remote, monkeypatch, call):
    method, path, args = call
    sent = []

    class Asks:
        def call(self, verb, where, params=None):
            sent.append((verb, where, params or {}))
            return {}
    monkeypatch.setattr(engine, "_client", lambda product, config: Asks())
    row = engine.resolve("pve", method, path)
    assert planner.plan(row, dict(args), path, config=armed_remote)["allowed"] is True
    monkeypatch.setenv("PROXIMO_UNDO", "0")
    engine.execute(row, dict(args), path=path, config=armed_remote, wait=0)
    assert [s for s in sent if s[0] != "GET"] == [(method, path, args)]


def test_a_name_that_is_wrong_is_refused_by_the_plan_and_the_call_with_one_exit_code(grants, capsys):
    planned = planner.plan(engine.resolve("pve", "PUT", CONFIG), {"cores": "zz", "nosuch": "1"}, CONFIG, config=grants)
    assert planned["refusal"] == arguments.ARGUMENT_NAME
    assert not {"consent_id", "grant_path"} & set(planned)
    words = ["PUT", CONFIG, "nosuch=1", "--remote", "pve"]
    assert shell.main([*words, "--plan"]) == shell.main([*words, "--confirm"]) == 3
    said = [line for line in capsys.readouterr().err.splitlines() if "nosuch" in line]
    assert len(said) == 2 and said[0] == said[1], said


def test_a_mutation_of_any_product_with_no_argument_gets_a_plan_and_a_call_in_words(grants, estate):
    """With no check of a required argument, each part of the engine meets a call that lacks one. None may
    end in a KeyError: the plan is a plan, and the call reaches the wire or is refused in a sentence."""
    seen = 0
    for row in governance.table().values():
        if row.access == READ or row.excluded or row.gate or row.held:
            continue
        path = arguments.fill(row.path, dict.fromkeys(arguments.placeholders(row.path), "7"))
        assert "allowed" in planner.plan(row, {}, path, config=grants), row.method_and_path
        with pytest.raises((Sent, ProximoError)):
            engine.execute(row, {}, path=path, config=grants)
        seen += 1
    assert seen > 500, seen


# --- the ssh lane, whose rules no published type holds -----------------------------------------------------------

LXC = "/nodes/pve1/lxc/101/"
LANE = {
    "a command as one text": ("POST", LXC + "exec", {"command": "id"}),
    "a command as one text, with a snapshot": ("POST", LXC + "exec", {"command": "id", "snapshot": "1"}),
    "an empty command": ("POST", LXC + "exec", {"command": []}),
    "empty SQL": ("POST", LXC + "psql", {"sql": "  "}),
    "a unit that is a flag": ("GET", LXC + "logs", {"unit": "-x"}),
    "no lines": ("GET", LXC + "logs", {"unit": "ssh", "lines": "0"}),
    "a probe with no such name": ("GET", LXC + "probe", {"probe": "zz"}),
}


@pytest.fixture
def lane(grants, estate, monkeypatch):
    def started(argv, timeout):
        raise Sent("ssh")
    monkeypatch.setattr(pct, "_run", started)
    monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1")
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "101")
    estate.change("pve", nodes={"pve1": "pve"})
    return estate.remote("pve")


@pytest.mark.parametrize("call", LANE.values(), ids=LANE)
def test_a_value_that_the_lane_cannot_run_is_refused_by_the_plan_as_by_the_call(lane, call):
    """The refusal comes before the grant and the snapshot: a call that the lane then refuses would use up both."""
    method, path, args = call
    row = engine.resolve("pve", method, path)
    planned = planner.plan(row, dict(args), path, config=lane)
    assert (planned["allowed"], planned["needs"]) == (False, "arguments"), planned
    assert not {"consent_id", "grant_path"} & set(planned)
    with pytest.raises(arguments.ArgumentRefused) as said:
        engine.execute(row, dict(args), path=path, config=lane)            # the wire and ssh raise `Sent`
    assert str(said.value) == planned["reason"]


def test_a_sound_command_goes_to_the_consent_and_a_sound_read_to_ssh(lane):
    for command in (["id"], '["id"]'):
        planned = planner.plan(engine.resolve("pve", "POST", LXC + "exec"), {"command": command}, LXC + "exec",
                               config=lane)
        assert planned["needs"] == "consent" and planned["consent_id"], planned
    args = {"unit": "ssh", "lines": "5"}
    assert planner.plan(engine.resolve("pve", "GET", LXC + "logs"), args, LXC + "logs", config=lane)["allowed"] is True


def test_a_read_with_a_placeholder_given_twice_is_refused_by_its_plan(grants):
    row = engine.resolve("pve", "GET", CONFIG)
    planned = planner.plan(row, {"vmid": "102"}, CONFIG, config=grants)
    assert (planned["allowed"], planned["needs"]) == (False, "arguments"), planned
    with pytest.raises(ProximoError) as said:
        engine.execute(row, {"vmid": "102"}, path=CONFIG, config=grants)
    assert str(said.value) == planned["reason"]
    assert planner.plan(row, {"vmid": "101"}, CONFIG, config=grants)["allowed"] is True
