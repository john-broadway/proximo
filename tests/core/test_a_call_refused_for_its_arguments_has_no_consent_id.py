"""A plan that is refused for an argument gives no consent id and no grant path.

A consent id is the id of one call with its arguments, and the operator grants it by a file with that name.
A call with a bad argument never runs, and the corrected call has a different id, so a grant for the first
one approves nothing. A plan that lacks only the consent gives both the id and the path.
"""
from __future__ import annotations

import os

import pytest

from proximo.core import engine, planner

FAULTS = {
    "a name that the vendor does not publish": ("POST", "/pools", {"poolid": "x", "nosuchname": "1"}),
    "a placeholder given twice": ("PUT", "/nodes/pve1/qemu/101/config", {"vmid": "102", "ostype": "l26"}),
}


@pytest.fixture
def grants(armed_remote, tmp_path, monkeypatch):
    def no_wire(product, config):
        raise RuntimeError("no vendor in this test")
    monkeypatch.setattr(engine, "_client", no_wire)
    path = tmp_path / "grants"
    path.mkdir()
    os.chmod(path, 0o700)
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(path))
    return armed_remote


def _plan(call, config):
    method, path, args = call
    return planner.plan(engine.resolve("pve", method, path), dict(args), path, config=config)


@pytest.mark.parametrize("call", FAULTS.values(), ids=FAULTS)
def test_a_plan_refused_for_an_argument_names_nothing_to_grant(grants, call):
    out = _plan(call, grants)
    assert out["allowed"] is False and out["needs"] == "arguments", out
    assert not {"consent_id", "consent", "grant_path"} & set(out), out


def test_a_plan_that_lacks_only_the_consent_names_the_grant(grants):
    out = _plan(("POST", "/pools", {"poolid": "x"}), grants)
    assert out["allowed"] is False and out["needs"] == "consent", out
    assert out["grant_path"].endswith(out["consent_id"])
