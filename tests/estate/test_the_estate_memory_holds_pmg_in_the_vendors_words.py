"""PMG's shape for the estate memory (vendor/pmg/memory.py).

The memory keeps these in the vendor's own words and answers them by the vendor's own ids:
- the relay domains, the transports and the trusted networks;
- the TLS policies and the DKIM domains;
- the rules and their who/what/when/action objects;
- the PBS remotes, the nodes and the users.

Field names are the ones that PMG 9.1 answers: `domain`, `cidr`, `destination`, `policy`, `id`, `name`,
`priority`, `active`, `direction`, `otype_text`, `remote`, `server`, `datastore`, `node`, `userid`, `username`,
`role`, `realm`, `enable`. Every value here is invented and the remote is unreachable by construction.

What PMG 9.1 answers, which these tests hold:
- Every config list answers whole to a role it lets in, and refuses the rest with a 403. So a whole read
  owns its list.
- The users list FILTERS: a quarantine manager sees only itself. So it owns only after a learn that read
  the credential's own role.
"""
from __future__ import annotations

import json
import os
import sqlite3
from dataclasses import dataclass

import pytest

from estate_memory_remote import _gone_things, _owner, _sight, _whole_read
from proximo.core import engine
from proximo.doors import shell as shell
from proximo.estate import memory
from proximo.operator import settings
from proximo.vendor import arm, wire
from proximo.vendor.pmg import memory as memory_pmg

URL = "https://unreachable.invalid:8006/api2/json"
ME = "invented@pmg"
PASSWORD = "PLANTED-PASSWORD-PMG-0000"

PMG = {
    # the vendor publishes `comment` on every row of this list (the one JSON's `row`); a domain with no comment
    # answers it empty: PMG's own reader builds each row as `{ domain, comment }` from `my $comment = ''`
    # (PMG/Config.pm of PMG 9.1)
    "/config/domains": [{"domain": "example.com", "comment": "PLANTED-COMMENT"},
                        {"domain": "example.org", "comment": ""}],
    "/config/transport": [{"domain": "example.com", "host": "192.0.2.10", "port": "25", "protocol": "smtp",
                           "use_mx": 0, "comment": "PLANTED-COMMENT"}],
    "/config/mynetworks": [{"cidr": "192.0.2.0/24", "comment": "PLANTED-COMMENT"}],
    "/config/tlspolicy": [{"destination": "example.net", "policy": "encrypt"}],
    "/config/dkim/domains": [{"domain": "example.com", "comment": "PLANTED-COMMENT"}],
    "/config/ruledb/rules": [
        {"id": "4", "name": "Blocklist", "priority": 98, "active": 1, "direction": 0,
         "from": [{"id": 2, "info": "Global blocklist", "name": "Blocklist"}], "to": [], "what": [], "when": [],
         "action": [{"id": 18, "info": "Block mail", "name": "Block"}]},
        {"id": "2", "name": "Block Viruses", "priority": 96, "active": 1, "direction": 0, "from": [], "to": [],
         "what": [{"id": 9, "info": "Matches virus infected mail", "name": "Virus"}], "when": [], "action": []},
    ],
    "/config/ruledb/action/objects": [{"id": "17_30", "name": "Accept", "ogroup": "17", "otype": 4000,
                                       "otype_text": "Accept", "descr": "accept message", "editable": 0,
                                       "info": "Accept mail for Delivery"}],
    "/config/ruledb/who": [{"id": "2", "name": "Blocklist", "info": "Global blocklist"},
                           {"id": "219", "name": "senders", "info": "PLANTED-INFO"}],
    "/config/ruledb/what": [{"id": "9", "name": "Virus", "info": "Matches virus infected mail"}],
    "/config/ruledb/when": [{"id": "4", "name": "Office Hours", "info": "Usual office hours"}],
    "/config/pbs": [{"remote": "offsite", "server": "192.0.2.20", "datastore": "store1", "username": "sync@pbs",
                     "disable": 1}],
    "/nodes": [{"node": "mx1"}],
    "/config/cluster/status": [],                 # the vendor's default on a node with no cluster
    "/config/cluster/status?list_single_node=1": [{"cid": "0", "name": "mx1", "type": "-", "ip": "192.0.2.5",
                                                   "insync": 1, "fingerprint": "-", "hostrsapubkey": "-"}],
    "/access/users": [{"userid": ME, "username": "invented", "realm": "pmg", "role": "audit", "enable": "1",
                       "expire": 0},
                      {"userid": "root@pam", "username": "root", "realm": "pam", "role": "root", "enable": 1,
                       "expire": 0, "comment": "Unix Superuser"}],
    f"/access/users/{ME}": {"userid": ME, "username": "invented", "realm": "pmg", "role": "audit", "enable": "1",
                            "expire": 0},
}

#: Every list the shape feeds, each with a word of what it lists and the kind it is kept as.
LISTS = [
    ("/config/domains", "example.org", "domain"),
    ("/config/transport", "transport example.com", "transport"),
    ("/config/mynetworks", "192.0.2.0/24", "mynetwork"),
    ("/config/tlspolicy", "example.net", "tlspolicy"),
    ("/config/dkim/domains", "dkim-domain example.com", "dkim-domain"),
    ("/config/ruledb/rules", "rule 4", "rule"),
    ("/config/ruledb/action/objects", "17_30", "action"),
    ("/config/ruledb/who", "219", "who"),
    ("/config/ruledb/what", "what 9", "what"),
    ("/config/ruledb/when", "when 4", "when"),
    ("/config/pbs", "offsite", "pbs"),
    ("/nodes", "mx1", "node"),
    ("/access/users", "root@pam", "user"),
]


class _Wire:
    """The vendor, by path (and any parameter, spelled `?k=v`). A path it does not hold answers a
    500-shaped failure."""

    def __init__(self, bodies):
        self.bodies, self.calls = dict(bodies), []

    def call(self, method, path, params=None):
        at = path + "".join(f"?{k}={v}" for k, v in sorted((params or {}).items()))
        self.calls.append(at)
        if at not in self.bodies:
            raise RuntimeError(f"vendor down for {at}")
        return self.bodies[at]


@dataclass(frozen=True)
class _Config(wire.Remote):
    ledger_log_path: str = ""
    ledger_key_path: str | None = None


def _serve(config, user, password=PASSWORD):
    """Swap the served credential file (user@realm, then the password), as arm and disarm do."""
    with open(config.token_path, "w") as f:
        f.write(f"{user}\n{password}\n")


@pytest.fixture
def config(tmp_path):
    cred = tmp_path / "pmg.credential"
    cred.write_text(f"{ME}\n{PASSWORD}\n")
    cred.chmod(0o600)
    return _Config("pmg", URL, str(cred), credential=True, ledger_log_path=str(tmp_path / "audit.log"))


@pytest.fixture
def vendor(monkeypatch):
    w = _Wire(PMG)
    monkeypatch.setattr(engine, "_client", lambda product, c: w)
    return w


def _read(config, path, args=None, **kw):
    return engine.execute(engine.resolve("pmg", "GET", path), dict(args or {}), config=config, ledger_config=config,
                          path=path, **kw)


def _where(config, words, **kw):
    return memory.where(config.ledger_log_path, "pmg", URL, words, **kw)


def _db(config):
    return sqlite3.connect(settings.memory_path(config.ledger_log_path))


def _held(config) -> bytes:
    """Every byte the memory file and its sidecars hold."""
    p = settings.memory_path(config.ledger_log_path)
    return b"".join(open(f, "rb").read() for f in (p, p + "-wal", p + "-journal") if os.path.exists(f))


def _gone(config, words):
    [m] = _where(config, words)["matches"]
    return m["status"] == "gone"


def _see_users(config):
    """What a learn by a credential whose role sees every user leaves: the users sight, for the served
    user. The id is the production reader's, never spelled here."""
    _sight(config.ledger_log_path, "pmg", URL, ("users_sight",), arm.served_id(config))


# --- the seam -------------------------------------------------------------------------------------

def test_every_kind_is_a_vendor_word_in_the_order_shown():
    assert sorted(memory_pmg.SHAPE.kinds) == sorted({k for _, _, k in LISTS})


def test_a_miss_points_at_the_relay_domains(config, vendor):
    _read(config, "/config/domains")
    assert _where(config, "nothing-here")["next"] == ["GET /config/domains"]
    assert memory.where(config.ledger_log_path, "pmg", "https://never.invalid:8006/api2/json", "x")["next"] == \
        ["GET /config/domains"]                                  # an empty memory too


def test_changed_begins_at_the_relay_domain_list(config, vendor):
    _read(config, "/config/transport")                              # fed, but not the domain list
    assert _whole_read(config.ledger_log_path, "pmg", URL, "/config/domains") is None
    _read(config, "/config/domains")
    assert _whole_read(config.ledger_log_path, "pmg", URL, "/config/domains") is not None


# --- each kind, fed and found by its vendor id ----------------------------------------------------

PATHS = {
    "example.org": ["GET /config/domains/example.org"],
    "transport example.com": ["GET /config/transport/example.com"],
    "192.0.2.0/24": ["GET /config/mynetworks"],                  # a cidr's `/` is no path piece: its list
    "example.net": ["GET /config/tlspolicy/example.net"],
    "dkim-domain example.com": ["GET /config/dkim/domains/example.com"],
    "rule 4": ["GET /config/ruledb/rules/4/config"],
    "17_30": ["GET /config/ruledb/action/objects"],
    "219": ["GET /config/ruledb/who/219/objects"],
    "what 9": ["GET /config/ruledb/what/9/objects"],
    "when 4": ["GET /config/ruledb/when/4/objects"],
    "offsite": ["GET /config/pbs"],                              # its list, not a read of the one remote
    "mx1": ["GET /nodes/mx1/status"],
    "root@pam": ["GET /access/users"],                           # a userid's `@` is no path piece: its list
}


@pytest.mark.parametrize("template,words,kind", LISTS, ids=[t for t, _, _ in LISTS])
def test_each_kind_is_fed_and_found_by_its_vendor_id(config, vendor, template, words, kind):
    _read(config, template)
    out = _where(config, words)
    assert out["verdict"] == "found", out
    [m] = [m for m in out["matches"] if m["kind"] == kind]
    assert m["id"] == words.split(" ")[-1]
    assert m["paths"] == PATHS[words]


def test_every_path_handed_out_is_published():
    for paths in PATHS.values():
        for p in paths:
            assert memory._published("pmg", p.removeprefix("GET ")), p


def test_an_id_no_path_piece_may_carry_hands_out_its_list(config, vendor):
    vendor.bodies["/config/tlspolicy"] = [{"destination": "[192.0.2.1]:25", "policy": "encrypt"}]
    _read(config, "/config/tlspolicy")
    [m] = _where(config, "[192.0.2.1]:25")["matches"]
    assert m["paths"] == ["GET /config/tlspolicy"]


def test_a_name_finds_rules_and_objects_in_the_vendors_kind_order(config, vendor):
    _read(config, "/config/ruledb/rules")
    _read(config, "/config/ruledb/who")
    out = _where(config, "Blocklist")
    assert [(m["kind"], m["id"]) for m in out["matches"]] == [("rule", "4"), ("who", "2")]


def test_a_bare_id_shared_by_a_rule_and_a_when_group_is_both_in_kind_order(config, vendor):
    _read(config, "/config/ruledb/when")
    _read(config, "/config/ruledb/rules")
    assert [(m["kind"], m["id"]) for m in _where(config, "4")["matches"]] == [("rule", "4"), ("when", "4")]
    assert [m["kind"] for m in _where(config, "when 4")["matches"]] == ["when"]


def test_a_user_answers_to_its_userid_and_its_username(config, vendor):
    _read(config, "/access/users")
    assert [m["id"] for m in _where(config, "root")["matches"]] == ["root@pam"]
    assert [m["id"] for m in _where(config, "user root@pam")["matches"]] == ["root@pam"]


def test_a_name_of_two_words_is_found_by_its_id_only(config, vendor):
    """`where` takes one token, or a type word then one: a name with a space is no shape it answers,
    so the vendor's id finds the rule, and its name rides in the answer."""
    _read(config, "/config/ruledb/rules")
    assert _where(config, "Block Viruses")["verdict"] == "not_in_memory"
    [m] = _where(config, "rule 2")["matches"]
    assert m["name"] == "Block Viruses"


def test_a_word_that_is_not_a_vendor_type_finds_nothing(config, vendor):
    _read(config, "/config/domains")
    assert _where(config, "relay example.org")["verdict"] == "not_in_memory"
    assert _where(config, "Example.org")["verdict"] == "not_in_memory"      # case is the vendor's
    assert _where(config, "example")["verdict"] == "not_in_memory"          # no prefix


# --- a domain and a transport share a spelling ---------------------------------------------------

def test_a_domain_and_its_transport_both_match_in_the_vendors_order_each_with_its_path(config, vendor):
    _read(config, "/config/dkim/domains")
    _read(config, "/config/transport")
    _read(config, "/config/domains")
    out = _where(config, "example.com")
    assert [(m["kind"], m["paths"]) for m in out["matches"]] == [
        ("domain", ["GET /config/domains/example.com"]),
        ("transport", ["GET /config/transport/example.com"]),
        ("dkim-domain", ["GET /config/dkim/domains/example.com"])]
    assert [m["kind"] for m in _where(config, "transport example.com")["matches"]] == ["transport"]


# --- a rule shows its name and priority, no edge invented -----------------------------------------

def test_a_rule_shows_its_name_and_priority_as_the_vendor_gives_them(config, vendor):
    _read(config, "/config/ruledb/rules")
    [m] = _where(config, "rule 4")["matches"]
    assert (m["id"], m["name"], m["priority"], m["active"], m["direction"]) == ("4", "Blocklist", 98, 1, 0)


def test_a_rule_relates_nothing(config, vendor):
    _read(config, "/config/ruledb/rules")
    _read(config, "/config/ruledb/who")
    with pytest.raises(memory.Unusable, match="relates nothing on pmg"):
        memory.uses(config.ledger_log_path, "pmg", URL, "Blocklist")


def test_changed_names_a_rule_by_its_vendor_id_and_priority(config, vendor):
    _read(config, "/config/ruledb/rules")
    vendor.bodies["/config/ruledb/rules"] = PMG["/config/ruledb/rules"][1:]
    _read(config, "/config/ruledb/rules")
    [g] = _gone_things(config.ledger_log_path, "pmg", URL)
    assert (g["kind"], g["id"], g["name"], g["priority"]) == ("rule", "4", "Blocklist", 98)


# --- the single node ------------------------------------------------------------------------------

def test_the_single_node_is_kept_from_the_node_list(config, vendor):
    _read(config, "/nodes")
    [m] = _where(config, "node mx1")["matches"]
    assert m["paths"] == ["GET /nodes/mx1/status"]


def test_the_cluster_status_lists_the_single_node_only_when_asked(config, vendor):
    _read(config, "/config/cluster/status")
    assert _where(config, "mx1")["verdict"] == "not_in_memory"           # the vendor's default lists nothing
    _read(config, "/config/cluster/status", {"list_single_node": 1})
    assert _where(config, "mx1")["verdict"] == "found"


def test_an_empty_cluster_status_never_retires_the_node(config, vendor):
    _read(config, "/nodes")
    _read(config, "/config/cluster/status", {"list_single_node": 1})
    _read(config, "/config/cluster/status")                               # [] on a node with no cluster
    assert not _gone(config, "mx1")


def test_an_empty_node_list_never_retires_the_node(config, vendor):
    _read(config, "/nodes")
    vendor.bodies["/nodes"] = []
    _read(config, "/nodes")
    assert not _gone(config, "mx1")


def test_a_node_list_without_the_node_retires_it(config, vendor):                                        # control
    _read(config, "/nodes")
    vendor.bodies["/nodes"] = [{"node": "mx2"}]
    _read(config, "/nodes")
    assert _gone(config, "mx1")


# --- owning: a config list a role reads at all, it reads whole ------------------------------------

@pytest.mark.parametrize("template,words,kind", [c for c in LISTS if c[0] not in ("/nodes", "/access/users")],
                         ids=[t for t, _, _ in LISTS if t not in ("/nodes", "/access/users")])
def test_a_whole_config_read_without_a_thing_retires_it(config, vendor, template, words, kind):
    _read(config, template)
    vendor.bodies[template] = []
    _read(config, template)
    assert _gone(config, words)


# --- absent is not proof; a list with a row memory cannot key retires nothing ---------------------

UNKEYABLE = [[{"bogus": 1}], ["x"], [None], [{"domain": None}], [{"domain": ""}], [{"domain": 5.5}],
             [{"domain": True}], [{"domain": ["example.org"]}]]


@pytest.mark.parametrize("body", UNKEYABLE, ids=[json.dumps(b) for b in UNKEYABLE])
def test_a_config_list_with_a_row_it_cannot_key_retires_nothing(config, vendor, body):
    _read(config, "/config/domains")
    vendor.bodies["/config/domains"] = body
    _read(config, "/config/domains")
    assert not _gone(config, "example.org") and not _gone(config, "domain example.com")


@pytest.mark.parametrize("template,fresh,words", [                    # `fresh`: a row as the vendor publishes it
    ("/config/domains", {"domain": "fresh-1", "comment": ""}, "example.org"),
    ("/config/ruledb/rules", {"id": "fresh-1"}, "rule 4"),
    ("/config/pbs", {"remote": "fresh-1", "server": "192.0.2.21", "datastore": "store2"}, "offsite"),
    ("/nodes", {"node": "fresh-1"}, "mx1")])
def test_one_unkeyable_row_beside_a_good_one_retires_nothing_and_the_good_one_is_kept(config, vendor, template,
                                                                                      fresh, words):
    _read(config, template)
    vendor.bodies[template] = [fresh, {"bogus": 1}]
    _read(config, template)
    assert not _gone(config, words)
    assert _where(config, "fresh-1")["verdict"] == "found"                 # the keyable row still adds
    vendor.bodies[template] = [fresh]                                   # the control: every row keyed
    _read(config, template)
    assert _gone(config, words)


@pytest.mark.parametrize("body", [[{"bogus": 1}], ["mx1"], [{"node": None}], [{"node": True}]])
def test_a_node_list_with_a_row_it_cannot_key_retires_nothing(config, vendor, body):
    _read(config, "/nodes")
    vendor.bodies["/nodes"] = body
    _read(config, "/nodes")
    assert not _gone(config, "mx1")


def test_a_users_list_with_a_row_it_cannot_key_retires_nothing(config, vendor):
    _see_users(config)
    _read(config, "/access/users")
    vendor.bodies["/access/users"] = [PMG["/access/users"][0], {"bogus": 1}]
    _read(config, "/access/users")
    assert not _gone(config, "root@pam")
    vendor.bodies["/access/users"] = [PMG["/access/users"][0]]           # the control
    _read(config, "/access/users")
    assert _gone(config, "root@pam")


@pytest.mark.parametrize("template,args,fields,url,evaluating,data,owner", [
    ("/config/domains", {}, None, URL, False, [], "/config/domains"),
    ("/config/ruledb/rules", {}, None, URL, False, [], "/config/ruledb/rules"),
    ("/config/pbs", {}, None, URL, False, [], "/config/pbs"),
    ("/nodes", {}, None, URL, False, [{"node": "mx1"}], "/nodes"),
    ("/nodes", {}, None, URL, False, [], None),                         # never empty on a real PMG
    ("/config/cluster/status", {}, None, URL, False, [{"name": "mx1"}], None),   # adds only
    ("/config/cluster/status", {"list_single_node": 1}, None, URL, False, [{"name": "mx1"}], None),
    ("/config/domains", {"x": 1}, None, URL, False, [], None),           # an argument narrows it
    ("/config/domains", {}, "domain", URL, False, [], None),             # a field subset
    ("/config/domains", {}, None, URL, True, [], None),                  # the door's own look
    ("/config/domains", {}, None, "", False, [], None),                  # a remote with no URL
    ("/config/domains", {}, None, URL, False, {"x": 1}, None),           # not a list
])
def test_only_a_whole_read_owns_its_list(config, template, args, fields, url, evaluating, data, owner):
    assert _owner(config.ledger_log_path, "pmg", template, data, args=args, url=url, fields=fields,
                  evaluating=evaluating, who=arm.served_id(config)) == owner


def test_the_engines_own_evaluating_read_retires_nothing(config, vendor):
    _read(config, "/config/domains")
    vendor.bodies["/config/domains"] = []
    _read(config, "/config/domains", evaluating=True)
    assert not _gone(config, "example.org")
    _read(config, "/config/domains")                                        # the control
    assert _gone(config, "example.org")


# --- the users list filters: it owns only with the credential's sight -----------------------------

def test_without_a_learn_the_users_list_retires_nothing(config, vendor):
    _read(config, "/access/users")
    vendor.bodies["/access/users"] = [PMG["/access/users"][0]]           # what a quarantine manager sees
    _read(config, "/access/users")
    assert not _gone(config, "root@pam")


def test_with_the_users_sight_a_whole_users_read_retires(config, vendor):
    _see_users(config)
    _read(config, "/access/users")
    vendor.bodies["/access/users"] = [PMG["/access/users"][0]]
    _read(config, "/access/users")
    assert _gone(config, "root@pam")


@pytest.mark.parametrize("role", ["audit", "admin", "root", "helpdesk"])
def test_a_learn_by_a_role_that_sees_every_user_owns_the_users_list(config, vendor, role):
    vendor.bodies[f"/access/users/{ME}"] = {**PMG[f"/access/users/{ME}"], "role": role}
    out = engine.learn("pmg", config=config, ledger_config=config)
    assert out["complete"] is True, out.get("why")
    vendor.bodies["/access/users"] = [PMG["/access/users"][0]]
    _read(config, "/access/users")
    assert _gone(config, "root@pam")


@pytest.mark.parametrize("role", ["qmanager", "Audit", "", None, 1, "operator", ["admin"], {"admin": 1}])
def test_a_learn_by_any_other_role_owns_no_users_and_says_so(config, vendor, role):
    vendor.bodies[f"/access/users/{ME}"] = {**PMG[f"/access/users/{ME}"], "role": role}
    out = engine.learn("pmg", config=config, ledger_config=config)
    assert out["complete"] is False and "every user" in out["why"]
    vendor.bodies["/access/users"] = [PMG["/access/users"][0]]
    _read(config, "/access/users")
    assert not _gone(config, "root@pam")
    assert _learn_sight(config) == "partial"


def test_a_role_from_another_users_record_is_no_sight(config, vendor):
    vendor.bodies[f"/access/users/{ME}"] = {**PMG[f"/access/users/{ME}"], "userid": "root@pam"}
    out = engine.learn("pmg", config=config, ledger_config=config)
    assert out["complete"] is False
    with _db(config) as db:
        assert db.execute("SELECT v FROM meta WHERE k='users_sight'").fetchall() == [("partial",)]


def test_an_unreadable_own_record_is_no_sight(config, vendor):
    del vendor.bodies[f"/access/users/{ME}"]
    out = engine.learn("pmg", config=config, ledger_config=config)
    assert out["complete"] is False and f"/access/users/{ME}" in out["why"]
    with _db(config) as db:
        assert db.execute("SELECT v FROM meta WHERE k='users_sight'").fetchall() == [("partial",)]


def test_a_later_learn_that_cannot_read_the_own_record_stops_the_retiring(config, vendor):
    engine.learn("pmg", config=config, ledger_config=config)
    del vendor.bodies[f"/access/users/{ME}"]
    assert engine.learn("pmg", config=config, ledger_config=config)["complete"] is False
    vendor.bodies["/access/users"] = [PMG["/access/users"][0]]
    _read(config, "/access/users")
    assert not _gone(config, "root@pam")


def test_learn_reads_the_callers_own_record_before_any_list(config, vendor):
    engine.learn("pmg", config=config, ledger_config=config)
    assert vendor.calls[0] == f"/access/users/{ME}"
    assert vendor.calls.index("/access/users") > 0


def test_a_sighted_learn_alone_begins_changed_and_says_no_partial_sight(config, vendor):
    engine.learn("pmg", config=config, ledger_config=config)
    assert _whole_read(config.ledger_log_path, "pmg", URL, "/config/domains") is not None
    assert _learn_sight(config) == "whole"


def test_a_sight_learned_by_one_user_never_owns_for_another(config, vendor):
    engine.learn("pmg", config=config, ledger_config=config)
    _serve(config, "other@pmg")
    vendor.bodies["/access/users"] = [PMG["/access/users"][0]]
    _read(config, "/access/users")
    assert not _gone(config, "root@pam")


def test_a_credential_swapped_while_learn_reads_the_own_record_raises_no_sight(config, vendor, monkeypatch):
    real = vendor.call

    def swapping(method, path, params=None):
        out = real(method, path, params)
        if path == f"/access/users/{ME}":
            _serve(config, "other@pmg")
        return out
    monkeypatch.setattr(vendor, "call", swapping)
    out = engine.learn("pmg", config=config, ledger_config=config)
    assert out["complete"] is False and "hold steady" in out["why"]
    with _db(config) as db:
        assert db.execute("SELECT v FROM meta WHERE k='users_sight'").fetchall() == [("partial",)]


@pytest.mark.parametrize("who", [None, "", "garbage", "a b@pmg", "x" * 200 + "@pmg"])
def test_an_unknown_or_unparseable_user_owns_no_users(config, who):
    """The flag names this very user and the answer shows its own row with a role that sees every user:
    only the user's own shape can refuse it."""
    _sight(config.ledger_log_path, "pmg", URL, ("users_sight",), who)
    data = [{"userid": who, "role": "audit", "enable": 1, "realm": "pmg"}]
    assert _owner(config.ledger_log_path, "pmg", "/access/users", data, who=who, url=URL) is None


# --- an admin of the PMG can change a role after a learn; the answer shows the role it was read under

def test_a_user_demoted_since_the_learn_retires_no_one(config, vendor):
    assert engine.learn("pmg", config=config, ledger_config=config)["complete"] is True
    vendor.bodies["/access/users"] = [{**PMG["/access/users"][0], "role": "qmanager"}]   # what it sees now
    _read(config, "/access/users")
    assert not _gone(config, "root@pam")


@pytest.mark.parametrize("data", [
    [],                                                                       # no own row
    [{"userid": "root@pam", "role": "root"}],                                 # another user's row only
    [{"userid": ME, "role": "qmanager"}],
    [{"userid": ME}],                                                         # no role
    [{"userid": ME, "role": None}],
    [{"userid": ME, "role": "Audit"}],
    [{"userid": ME, "role": ["admin"]}],                                      # not a word: never raises
    [{"userid": ME, "role": {"admin": 1}}],
    [{"userid": ME, "role": "audit"}, {"userid": ME, "role": "audit"}],       # two own rows: no one row
])
def test_a_users_answer_owns_only_when_its_own_row_shows_a_role_that_sees_every_user(config, data):
    _see_users(config)
    def owner(rows):
        rows = [{"enable": 1, "realm": "pmg", **r} for r in rows]        # what PMG publishes for each row
        return _owner(config.ledger_log_path, "pmg", "/access/users", rows, who=ME, url=URL)
    assert owner(data) is None
    assert owner([{"userid": ME, "role": "audit"}]) == "/access/users"                  # the control


def test_a_learn_by_the_demoted_user_retires_no_one_and_a_whole_learn_lists_the_gone_again(config, vendor):
    """What memory holds after a demotion:
    - A user retired by a true whole read stays gone.
    - A learn by the demoted user is incomplete and retires no one more.
    - A read that lists the gone user (a whole learn's, or any read at all) brings it back."""
    keep = {"userid": "keep@pmg", "username": "keep", "realm": "pmg", "role": "helpdesk", "enable": 1}
    vendor.bodies["/access/users"] = [*PMG["/access/users"], keep]
    assert engine.learn("pmg", config=config, ledger_config=config)["complete"] is True
    vendor.bodies["/access/users"] = [PMG["/access/users"][0], keep]             # root@pam truly removed
    _read(config, "/access/users")
    assert _gone(config, "root@pam") and not _gone(config, "keep@pmg")
    demoted = {**PMG[f"/access/users/{ME}"], "role": "qmanager"}
    vendor.bodies[f"/access/users/{ME}"], vendor.bodies["/access/users"] = demoted, [demoted]
    out = engine.learn("pmg", config=config, ledger_config=config)
    assert out["complete"] is False and "(qmanager)" in out["why"]
    assert _gone(config, "root@pam") and not _gone(config, "keep@pmg")                # no one more retired
    vendor.bodies[f"/access/users/{ME}"] = PMG[f"/access/users/{ME}"]          # an auditor again
    vendor.bodies["/access/users"] = [*PMG["/access/users"], keep]
    assert engine.learn("pmg", config=config, ledger_config=config)["complete"] is True
    assert not _gone(config, "root@pam") and not _gone(config, "keep@pmg")


def test_any_read_that_lists_a_gone_user_brings_it_back(config, vendor):
    _see_users(config)
    _read(config, "/access/users")
    vendor.bodies["/access/users"] = [PMG["/access/users"][0]]
    _read(config, "/access/users")
    assert _gone(config, "root@pam")
    _serve(config, "other@pmg")                                                     # no sight: it only adds
    vendor.bodies["/access/users"] = PMG["/access/users"]
    _read(config, "/access/users")
    assert not _gone(config, "root@pam")


# --- the sight id: the credential file's user, never a secret byte --------------------------------

def test_a_credential_file_is_its_users_id(config):
    assert arm.served_id(config) == ME


@pytest.mark.parametrize("text", [
    f"{PASSWORD}\n",                               # one line: no user, the password alone
    f"{ME}\n",                                     # no password: not a credential the wire would send
    f"not-a-user\n{PASSWORD}\n",                   # no realm
    f"{ME}!tok\n{PASSWORD}\n",                     # a token id is no PMG user
    f"a b@pmg\n{PASSWORD}\n",
])
def test_a_credential_file_that_names_no_user_is_blind(config, text):
    with open(config.token_path, "w") as f:
        f.write(text)
    assert arm.served_id(config) is None


def test_a_password_file_names_no_one_even_when_it_looks_like_an_id(tmp_path):
    """Password mode: the file IS the password. Whatever it spells, it is never handed out as an id."""
    pw = tmp_path / "pmg.password"
    pw.write_text("looks@like!an-id:or-a-user@pmg\n")
    assert arm.served_id(_Config("pmg", URL, str(pw), credential=False)) is None
    pw.write_text("looks@pmg\n")
    assert arm.served_id(_Config("pmg", URL, str(pw), credential=False)) is None
    pw.write_text("looks@pmg\nand-a-second-line\n")                   # the credential file's shape, not its mode
    assert arm.served_id(_Config("pmg", URL, str(pw), credential=False)) is None
    assert arm.served_id(_Config("pmg", URL, str(pw), credential=True)) == "looks@pmg"     # the control


# --- secrets and free text never reach the file ---------------------------------------------------

def test_no_planted_secret_or_comment_reaches_the_memory_file(config, vendor):
    vendor.bodies["/config/pbs"] = [{**PMG["/config/pbs"][0], "password": "PLANTED-PBS-SECRET",
                                     "encryption-key": "PLANTED-PBS-KEY", "fingerprint": "PLANTED-FP"}]
    vendor.bodies["/access/users"] = [{**u, "crypt_pass": "PLANTED-CRYPT", "keys": "PLANTED-KEYS",
                                       "email": "planted@example.com", "firstname": "PLANTED-FIRST"}
                                      for u in PMG["/access/users"]]
    vendor.bodies[f"/access/users/{ME}"] = {**PMG[f"/access/users/{ME}"], "password": "PLANTED-USER-PW",
                                            "crypt_pass": "PLANTED-CRYPT", "keys": "PLANTED-KEYS"}
    out = engine.learn("pmg", config=config, ledger_config=config)
    assert out["complete"] is True, out.get("why")
    assert _where(config, "offsite")["verdict"] == "found"                  # the remote itself was kept
    held = _held(config)
    assert ME.encode() in held                                           # the public id IS kept: the grep can see
    for planted in (PASSWORD, "PLANTED"):
        assert planted.encode() not in held, planted


def test_a_user_keeps_only_its_two_names_and_a_remote_keeps_no_user(config, vendor):
    """The memory keeps the userid and the username (`where` finds both) and nothing more of a user. It keeps no
    user of a PBS remote."""
    _read(config, "/access/users")
    _read(config, "/config/pbs")
    with _db(config) as db:
        rows = db.execute("SELECT key, name, detail FROM entity WHERE product='pmg' AND kind='user' AND key=?",
                          (ME,)).fetchall()
    assert rows == [(ME, "invented", "{}")]
    assert [m["id"] for m in _where(config, "invented")["matches"]] == [ME]
    assert b"sync@pbs" not in _held(config)


def test_fetchmail_and_ldap_are_never_fed():
    assert not {"/config/fetchmail", "/config/ldap"} & memory.feeds("pmg")


# --- learn ----------------------------------------------------------------------------------------

def test_learn_reads_every_list_and_counts_the_relay_domains(config, vendor):
    out = engine.learn("pmg", config=config, ledger_config=config)
    assert out["complete"] is True and out["domains"] == 2, out.get("why")
    for template, words, _ in LISTS:
        assert template in vendor.calls
        assert _where(config, words)["verdict"] == "found", words


def _learn_sight(config):
    with _db(config) as db:
        return db.execute("SELECT v FROM meta WHERE product='pmg' AND k='learn_sight'").fetchone()[0]


@pytest.mark.parametrize("template,body,words,clean", [
    ("/config/domains", [{"domain": "fresh", "comment": ""}, {"bogus": 1}], "example.org",
     [{"domain": "fresh", "comment": ""}]),
    ("/nodes", [{"node": "mx2"}, {"bogus": 1}], "mx1", [{"node": "mx2"}]),
    ("/access/users", [*PMG["/access/users"][:1], {"bogus": 1}], "root@pam", PMG["/access/users"][:1]),
])
def test_a_learn_is_incomplete_when_a_list_it_read_could_not_own(config, vendor, template, body, words, clean):
    """Absent is not proof, so such a list retires nothing. Learn must not then say complete, or a thing
    truly removed stays found and nothing says so."""
    assert engine.learn("pmg", config=config, ledger_config=config)["complete"] is True
    vendor.bodies[template] = body
    out = engine.learn("pmg", config=config, ledger_config=config)
    assert out["complete"] is False and f"GET {template} was read but could not own its list" in out["why"]
    assert not _gone(config, words)
    vendor.bodies[template] = clean                                      # the control: every row keyed
    out = engine.learn("pmg", config=config, ledger_config=config)
    assert out["complete"] is True, out.get("why")
    assert _gone(config, words) and _learn_sight(config) == "whole"


def test_a_role_changed_between_the_own_record_and_the_users_list_leaves_no_whole_sight(config, vendor):
    vendor.bodies["/access/users"] = [{**PMG["/access/users"][0], "role": "qmanager"}]   # the record says audit
    out = engine.learn("pmg", config=config, ledger_config=config)
    assert out["complete"] is False and "GET /access/users was read but could not own its list" in out["why"]
    assert _learn_sight(config) == "partial"
    assert _learn_sight(config) == "partial"


def test_learn_names_a_list_it_could_not_read(config, vendor):
    del vendor.bodies["/config/ruledb/what"]
    out = engine.learn("pmg", config=config, ledger_config=config)
    assert out["complete"] is False and "/config/ruledb/what" in out["why"]


def test_learn_with_a_credential_that_names_no_user_is_not_complete(config, vendor):
    _serve(config, "no-realm")
    out = engine.learn("pmg", config=config, ledger_config=config)
    assert out["complete"] is False and "names no user" in out["why"]
    assert f"/access/users/{ME}" not in vendor.calls                     # nothing read under a bad name


def test_learn_is_not_complete_when_an_id_was_too_long_to_keep(config, vendor):
    vendor.bodies["/config/domains"] = [*PMG["/config/domains"], {"domain": "a" * 130 + ".example"}]
    out = engine.learn("pmg", config=config, ledger_config=config)
    assert out["complete"] is False and "longer than memory keeps" in out["why"]


def test_learn_stops_at_its_budget_and_still_tallies(config, vendor, monkeypatch):
    monkeypatch.setattr(memory, "LEARN_MAX_READS", 2)     # the own record, the domains
    out = engine.learn("pmg", config=config, ledger_config=config)
    assert out["complete"] is False and "read budget" in out["why"] and out["reads"] == 2
    assert out["domains"] == 2


# --- one file, three products ---------------------------------------------------------------------

def test_pmg_rows_never_answer_another_product(config, vendor):
    _read(config, "/config/domains")
    assert memory.where(config.ledger_log_path, "pbs", URL, "example.org")["verdict"] == "not_in_memory"
    assert memory.where(config.ledger_log_path, "pve", URL, "example.org")["verdict"] == "not_in_memory"


# --- the shell door -------------------------------------------------------------------------------

@pytest.fixture
def pmg_env(config, monkeypatch, estate):
    """The remote `lab/pmg` of the default estate has the URL and the credential file of `config`."""
    estate.change("pmg", base_url=URL, credential_path=config.token_path)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", config.ledger_log_path)
    return config


def test_the_shell_learns_and_finds_on_pmg(capsys, pmg_env, vendor):
    assert shell.main(["learn", "--remote", "pmg"]) == shell.EXIT_OK
    learned = json.loads(capsys.readouterr().out)
    assert learned["complete"] is True and learned["domains"] == 2, learned.get("why")
    assert shell.main(["where", "--remote", "pmg", "example.com"]) == shell.EXIT_OK
    assert [m["kind"] for m in json.loads(capsys.readouterr().out)["matches"]] == ["domain", "transport",
                                                                                 "dkim-domain"]
    assert shell.main(["where", "--remote", "pmg", "nowhere-on-the-box"]) == shell.EXIT_OK
    assert json.loads(capsys.readouterr().out)["verdict"] == "not_in_memory"


def test_uses_on_pmg_exits_3_and_says_why(capsys, pmg_env):
    assert shell.main(["uses", "--remote", "pmg", "example.com"]) == shell.EXIT_USAGE
    assert "relates nothing on pmg" in capsys.readouterr().err


@pytest.mark.parametrize("verb", shell.MEMORY_VERBS)
def test_the_help_of_each_memory_verb_names_the_remote_and_no_product(capsys, verb):
    """A memory verb runs on a remote, and the remote has one product: the help gives `--site`
    and `--remote`, and no flag for a product."""
    assert shell.main([verb, "--help"]) == shell.EXIT_OK
    out = " ".join(capsys.readouterr().out.split())
    assert "--site SITE" in out and "--remote REMOTE" in out, out
    assert "--plane" not in out and "--product" not in out, out


def test_a_memory_verb_with_the_product_flag_is_refused(capsys, pmg_env):
    assert shell.main(["where", "--plane", "pmg", "example.com"]) == shell.EXIT_USAGE
    assert "--plane" in capsys.readouterr().err


def test_the_shell_finds_a_typed_word_and_hands_out_a_published_read(capsys, pmg_env, vendor):
    assert shell.main(["learn", "--remote", "pmg"]) == shell.EXIT_OK
    capsys.readouterr()
    assert shell.main(["where", "--remote", "pmg", "dkim-domain", "example.com"]) == shell.EXIT_OK
    [m] = json.loads(capsys.readouterr().out)["matches"]
    assert (m["kind"], m["id"], m["paths"]) == ("dkim-domain", "example.com", ["GET /config/dkim/domains/example.com"])
