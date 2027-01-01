"""Proxmox answers 403. When its sentence names the grant, Proximo adds nothing. When its sentence is only
"permission check failed", the answer also has the rule that Proxmox publishes for the call.

What each product sends:
- PVE and PMG: `Permission check failed`, alone or with what the check wanted in brackets
  (`PVE::Exception::raise_perm_exc`). Captured alone: `tests/data/vendor_errors/pve-post-outside-scope`.
- PBS: `permission check failed` as plain text. Captured: `pbs-put-outside-scope`.
- PDM: the same text, from the server that PBS and PDM share (`proxmox-rest-server`). Not captured.

The rule is Proxmox's, as published. It is not said to be the cause, and no read is sent to find one.
"""
from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from proximo.core import engine, governance, published_rule, tools
from proximo.errors import ProximoError
from proximo.vendor import wire

DATA = Path(__file__).parent.parent / "data" / "vendor_errors"
SAYS = "Proxmox publishes this rule for the call: "
PVE_BARE = json.loads((DATA / "pve-post-outside-scope.1.body").read_text())["message"]
PBS_BARE = (DATA / "pbs-put-outside-scope.1.body").read_text()


class _Refuses:
    """A vendor that answers each call with one status and one message, as `wire.Client.call` raises it."""

    def __init__(self, message, status=403):
        self.message, self.status, self.calls = message, status, []

    def call(self, method, path, params=None):
        self.calls.append((method, path))
        request = httpx.Request(method, "https://vendor.invalid/api2/json" + path)
        exc = httpx.HTTPStatusError("no", request=request, response=httpx.Response(self.status, request=request))
        vars(exc)[wire.VENDOR_SAID] = {"ran": False, "status": self.status, "message": self.message, "errors": {}}
        raise exc


def _refused(estate, monkeypatch, product, path, message, status=403):
    w = _Refuses(message, status)
    monkeypatch.setattr(engine, "_client", lambda p, c=None: w)
    with pytest.raises(ProximoError) as caught:
        tools.read(estate.remote(product, site="lab"), path)
    assert w.calls == [("GET", path)]                   # no read was added to explain the refusal
    return str(caught.value), caught.value.shape


@pytest.mark.parametrize("product, path, message, rule", [
    ("pve", "/pools/lab", PVE_BARE, "Pool.Audit on /pool/lab"),
    ("pve", "/access/roles/none", PVE_BARE, None),              # `user: all`: the rule names no grant
    ("pbs", "/config/datastore/tank", PBS_BARE, "Datastore.Audit on /datastore/tank"),
    ("pdm", "/config/access/ad", PBS_BARE, "Realm.Allocate on /access/domains"),
    ("pmg", "/config/domains", PVE_BARE, "the role admin or audit"),
])
def test_a_bare_refusal_carries_the_rule(estate, monkeypatch, product, path, message, rule):
    said, shape = _refused(estate, monkeypatch, product, path, message)
    assert message.strip() in said and shape["message"] == message
    if rule is None:
        assert SAYS not in said and "permissions" not in shape
    else:
        assert shape["permissions"] == rule and SAYS + rule in said, said


@pytest.mark.parametrize("product, path, message", [
    ("pve", "/pools/lab", "Permission check failed (/pool/lab, Pool.Audit)\n"),
    ("pve", "/pools/lab", "Permission check failed (/vms/9001, VM.Config.Options)\n"),
    ("pmg", "/config/domains", "Permission check failed (user != root@pam)\n"),
    ("pbs", "/config/datastore/tank", "no permissions on /datastore/tank"),
    ("pbs", "/config/datastore/tank", None),
])
def test_a_refusal_that_says_more_is_passed_whole_and_nothing_is_added(estate, monkeypatch, product, path, message):
    said, shape = _refused(estate, monkeypatch, product, path, message or "")
    assert SAYS not in said and "permissions" not in shape
    assert said == ("the vendor did not complete the call: the vendor answered HTTP 403: "
                    + (message or "").replace("\n", "\\n"))


@pytest.mark.parametrize("status", [400, 401, 500])
def test_only_a_403_carries_the_rule(estate, monkeypatch, status):
    said, shape = _refused(estate, monkeypatch, "pve", "/pools/lab", PVE_BARE, status)
    assert SAYS not in said and "permissions" not in shape


def test_a_change_that_the_vendor_refuses_carries_the_rule(armed_remote, monkeypatch):
    w = _Refuses(PVE_BARE)
    monkeypatch.setattr(engine, "_client", lambda p, c=None: w)
    monkeypatch.setenv("PROXIMO_UNDO", "off")
    with pytest.raises(ProximoError) as caught:
        tools.call(armed_remote, "POST", "/nodes/pve1/qemu/101/status/stop", confirm=True)
    assert caught.value.shape["permissions"] == "VM.PowerMgmt on /vms/101"
    assert SAYS + "VM.PowerMgmt on /vms/101" in str(caught.value)


# ---- the words of a rule -------------------------------------------------------------------------

def _words(rule, product="pve", fill=None, slots=frozenset()):
    return published_rule.said(rule, product, fill or {}, slots)


@pytest.mark.parametrize("rule, words", [
    ({"check": ["perm", "/vms/{vmid}", ["VM.Audit"]]}, "VM.Audit on /vms/100"),
    ({"check": ["perm", "/vms/{vmid}", ["A.One", "A.Two"]]}, "A.One, A.Two on /vms/100"),
    ({"check": ["perm", "/vms/{vmid}", ["A.One", "A.Two"], "any", 1]}, "one of A.One, A.Two on /vms/100"),
    ({"check": ["perm", "/pool/{pool}", ["A.One"]]}, "A.One on /pool/{pool}"),       # no value: as published
    ({"check": ["and", ["perm", "/a", ["A.One"]], ["or", ["perm", "/b", ["B.One"]], ["perm", "/c", ["C.One"]]]]},
     "A.One on /a and (B.One on /b or C.One on /c)"),
    ({"check": ["or", ["userid-param", "self"], ["userid-group", ["User.Modify"]]]},
     '["userid-param", "self"] or ["userid-group", ["User.Modify"]]'),
    ({"check": ["perm", "/pool/{pool}", ["A.One"], "require_param", "pool"]},
     "A.One on /pool/{pool} (require_param pool)"),
    ({"user": "all", "description": "You need 'VM.Allocate' on /vms/{vmid}."},
     "You need 'VM.Allocate' on /vms/{vmid}."),
    ({"check": ["perm", "/", ["A.One"]], "description": "And more."}, "A.One on /. And more."),
    ({"user": "all"}, None),
    ({"user": "world"}, None),
    ({"check": ["perm"]}, None),                        # not in the grammar: nothing is said
])
def test_the_rule_is_said_as_published(rule, words):
    assert _words(rule, fill={"vmid": 100}) == words


def test_a_rule_of_pbs_and_pdm_is_said_as_published():
    both = {"or": [{"check": {"path": ["access", "users"], "privs": ["Sys.Audit"], "partial": False}},
                   {"userParam": "userid"}]}
    assert _words(both, "pbs") == "Sys.Audit on /access/users or user matches parameter 'userid'"
    some = {"check": {"path": ["system", "network", "interfaces", "{iface}"], "privs": ["A", "B"], "partial": True}}
    # PBS fills a slot from the path of the request only: a value from the arguments is not put in
    assert _words(some, "pbs", {"iface": "eth0"}, frozenset({"node"})) == \
        "one of A, B on /system/network/interfaces/{iface}"
    assert _words(some, "pbs", {"iface": "eth0"}, frozenset({"iface"})) == \
        "one of A, B on /system/network/interfaces/eth0"


def test_no_published_rule_is_said_in_the_words_of_the_api_viewer():
    assert _words(None, "pbs") == "Root only."


def test_every_shipped_rule_is_said_or_has_nothing_to_say():
    for r in governance.table().values():
        if r.wire != "http":
            continue
        words = published_rule.said(r.permissions, r.product, {}, frozenset())
        rule = r.permissions or {}
        names_none = rule.get("user") == "world" or (rule.get("user") == "all" and "description" not in rule)
        assert (words is None) == names_none, (r.method_and_path, r.permissions, words)


def test_the_read_before_a_change_carries_the_rule_of_that_read(armed_remote, estate, monkeypatch):
    """A write token with no grant to read: the read-back of the undo record is refused, and the change is not sent."""
    w = _Refuses(PVE_BARE)
    monkeypatch.setattr(engine, "_client", lambda p, c=None: w)
    path = "/nodes/pve1/qemu/101/config"
    with pytest.raises(ProximoError) as caught:
        engine.execute(engine.resolve("pve", "PUT", path), {"onboot": 1}, path=path, config=armed_remote)
    assert SAYS + "VM.Audit on /vms/101" in str(caught.value), str(caught.value)
    assert {m for m, _ in w.calls} == {"GET"}


def test_a_section_of_a_diagnosis_carries_the_words_and_the_rule(estate, monkeypatch):
    w = _Refuses(PVE_BARE)
    monkeypatch.setattr(engine, "_client", lambda p, c=None: w)
    out = tools.read(estate.remote("pve", site="lab"), "/nodes/pve1", diagnose=True)
    said = json.dumps(out)
    assert "Permission check failed" in said and SAYS + "Sys.Audit on /nodes/pve1" in said, said[:1500]


def test_a_check_that_requires_a_parameter_is_said_as_a_grant():
    row = engine.resolve("pve", "POST", "/nodes/{node}/qemu/{vmid}/clone")
    said = published_rule.said(row.permissions, "pve", {"vmid": "101", "newid": "9", "pool": "lab"}, frozenset())
    assert said is not None and "VM.Allocate on /pool/lab (require_param pool)" in said and "[" not in said, said


def test_an_or_with_a_description_beside_it_says_the_rule_and_then_the_description():
    """PBS and PDM publish an `or` with a `description` beside it. The words are the rule, then the
    sentence of Proxmox."""
    rule = {"description": "An API token does not count as its owning user.",
            "or": [{"check": {"path": ["access", "users"], "privs": ["Sys.Audit"], "partial": False}},
                   {"userParam": "userid"}]}
    assert _words(rule, "pbs") == ("Sys.Audit on /access/users or user matches parameter 'userid'. "
                                   "An API token does not count as its owning user.")
