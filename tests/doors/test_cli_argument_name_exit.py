"""An argument refusal is exit 3, whichever part is wrong. A NAME the vendor does not publish is the
caller's own mistake; 2 is the spine's verdict. The exit code does not change the sentence or the
`refusal:` kind."""
from __future__ import annotations

import pytest

import test_the_frictions_of_a_local_model_are_held_on_every_door as friction

CONFIG, RESOURCES = friction.CONFIG, friction.RESOURCES
vendor, sent = friction.vendor, friction.sent       # the fixtures, by the names the friction tests use


@pytest.mark.parametrize("argv", [
    ["GET", RESOURCES, "nonesuch=1", *friction.thc.ON],                             # a read
    ["PUT", CONFIG, "nonesuch=1", "--confirm", "--wait", "0", *friction.thc.ON],   # a confirmed call
])
def test_an_unpublished_argument_name_exits_3(sent, argv):
    rc, out, err = friction._shell(argv)
    assert rc == 3, (rc, out[:200], err[:300])
    assert "does not publish nonesuch" in (err + out), (err, out[:200])
    assert [c for c in sent if c[0] != "GET"] == []


# ---- a plan refuses the same name the call does ------------------------------------------------------------

@pytest.mark.parametrize("which", friction.DOORS)
def test_a_plan_refuses_an_unpublished_name_like_the_confirmed_call(sent, which):
    ok, out = friction._drive(which, "proximo_plan", "pve", "PUT", CONFIG, {"nonesuch": "1"})
    assert ok, out                      # a plan is an answer: allowed false, the kind, the sentence
    assert out["allowed"] is False and out["needs"] == "arguments", str(out)[:400]
    assert out["refusal"] == "argument-name", str(out)[:400]
    assert "does not publish nonesuch. Published parameters:" in out["reason"], out["reason"]
    assert [c for c in sent if c[0] != "GET"] == []


@pytest.mark.parametrize("extra", [[], ["--plan"]])
def test_the_shell_plan_of_an_unpublished_name_exits_3_and_prints_the_plan(sent, extra):
    rc, out, err = friction._shell(["PUT", CONFIG, "nonesuch=1", *extra, *friction.thc.ON])
    assert rc == 3 and err.startswith("usage:") and "does not publish nonesuch" in err, (rc, err[:300])
    assert '"allowed": false' in out or '"allowed":false' in out, out[:200]


def test_a_plan_of_a_published_name_is_still_a_plan(sent):
    rc, out, _ = friction._shell(["PUT", CONFIG, "description=x", "--plan", *friction.thc.ON])
    assert rc == 0 and '"allowed":true' in out.replace(" ", "")
