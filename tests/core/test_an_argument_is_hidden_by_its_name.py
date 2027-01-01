"""WHICH ARGUMENT NAMES THE DOOR FINGERPRINTS, as a decision.

`ledger_row._SECRET_NAME` hides a mutation's argument by its NAME. A name only sounds secret in places: `tokens` on
an ACL entry are token IDs (which token got the role), `sshkeys` are public keys, `limit-passive-requests` has
`pass` inside `passive`. `records/secrets.toml` carries the authored judgement, per path
(`public = [...]`). Everything else the rule matches stays a fingerprint. That holds in the model's plan, the
operator's view and the receipt alike. The list the rule still hides is PINNED here, so a new hide is a visible
decision.
"""
from __future__ import annotations

import json
import pathlib
import sys

import pytest

from proximo.core import engine, governance, ledger_row, planner
from proximo.core.row import Row
from proximo.errors import ProximoError

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent.parent / "scripts"))
import build_proximo_json as bj  # noqa: E402

#: every mutation parameter name the door fingerprints, with the products that publish it
HIDDEN = {
    "bindpw": ["pmg"], "cipassword": ["pdm", "pve"], "client-key": ["pbs", "pdm", "pmg", "pve"], "command": ["pve"],
    "confirmation-password": ["pbs", "pdm", "pve"], "content": ["pve"], "crypt_pass": ["pmg"],
    "data": ["pbs", "pdm", "pmg", "pve"], "decryption-keys": ["pbs"], "eab-hmac-key": ["pmg", "pve"],
    "eab-kid": ["pmg"], "eab_hmac_key": ["pbs", "pdm"], "encryption-key": ["pbs", "pmg", "pve"],
    "generate-password": ["pve"], "input-data": ["pve"], "key": ["pbs", "pdm", "pmg", "pve"],
    "keyring": ["pve"], "keys": ["pdm", "pmg", "pve"], "lock-token": ["pve"], "new-password": ["pbs"],
    "otel-headers": ["pve"], "otp": ["pmg", "pve"], "pass": ["pmg"], "password": ["pbs", "pdm", "pmg", "pve"],
    "root-password": ["pdm"], "root-password-hashed": ["pdm"], "secret": ["pbs", "pve"], "secret-key": ["pbs"],
    "sql": ["pve"], "subscription-key": ["pdm"], "token": ["pbs", "pdm", "pve"],
    "totp": ["pbs", "pdm", "pmg", "pve"], "value": ["pbs", "pdm", "pmg", "pve"],
}


def _hidden_names() -> dict[str, list[str]]:
    out: dict[str, set[str]] = {}
    for r in governance.table().values():
        if r.method == "GET":
            continue
        for n in r.params:
            if n not in r.arg_public and (n in r.arg_secrets or n in r.secret[0] or ledger_row.name_looks_secret(n)):
                out.setdefault(n, set()).add(r.product)
    return {k: sorted(v) for k, v in sorted(out.items())}


def test_the_list_of_names_the_door_still_fingerprints_is_pinned():
    assert _hidden_names() == HIDDEN


@pytest.mark.parametrize("name", ["tokens", "authorized-tokens", "create-token", "delete-token", "regenerate-secret",
                                  "sshkeys", "root-ssh-keys", "access-key",
                                  "active-encryption-key", "associated-key", "certkey"])
def test_a_name_that_the_record_judges_public_is_shown(name):
    lines = [r for r in governance.table().values() if name in r.arg_public]
    assert lines, f"no address judges {name} public"
    for r in lines:
        assert name in r.params and r.method != "GET"
        value = "1" if r.params[name]["type"] == "boolean" else "u@pve!t"
        assert ledger_row.ledgered({name: value}, rule=ledger_row.arg_rule(r)) == {name: value}
        # the same name on a path that does NOT judge it public is still fingerprinted when the rule matches
    other = next((r for r in governance.table().values() if name in r.params and r.method != "GET"
                  and name not in r.arg_public and ledger_row.name_looks_secret(name)), None)
    if other is not None:
        assert ledger_row.ledgered({name: "x"}, rule=ledger_row.arg_rule(other))[name].startswith("[redacted sha256:")


def test_which_token_got_the_role_is_in_the_plan_the_receipt_and_the_operators_view(armed_remote, capsys):
    from proximo.doors import shell as shell
    row = Row(**{**engine.resolve("pve", "PUT", "/access/acl").__dict__})
    args = {"path": "/", "roles": "Administrator", "tokens": "svc@pve!ci"}
    plan = planner.plan(row, args, "/access/acl", config=armed_remote)
    assert plan["arguments"]["tokens"] == "svc@pve!ci"
    assert ledger_row.ledgered(args, rule=ledger_row.arg_rule(row))["tokens"] == "svc@pve!ci"
    code = shell.main(["PUT", "/access/acl", "path=/", "roles=Administrator", "tokens=svc@pve!ci", "--plan",
                     "--remote", "pve"])
    assert code in (shell.EXIT_OK, shell.EXIT_REFUSED)
    assert json.loads(capsys.readouterr().out)["arguments"]["tokens"] == "svc@pve!ci"


def test_true_secrets_stay_fingerprinted_in_every_view(armed_remote, capsys):
    from proximo.doors import shell as shell
    row = Row(**{**engine.resolve("pve", "POST", "/access/users").__dict__})
    plan = planner.plan(row, {"userid": "bob@pve", "password": "hunter2hunter2"}, "/access/users",
                        config=armed_remote)
    assert "hunter2" not in json.dumps(plan) and plan["arguments"]["password"].startswith("[redacted sha256:")
    kept = ledger_row.ledgered({"password": "hunter2"}, rule=ledger_row.arg_rule(row))
    assert kept["password"].startswith("[redacted")
    code = shell.main(["POST", "/access/users", "userid=bob@pve", "password=hunter2hunter2", "--plan",
                     "--remote", "pve"])
    assert code in (shell.EXIT_OK, shell.EXIT_REFUSED)         # a plan was printed: not a usage or configuration error
    out = capsys.readouterr().out
    assert "hunter2" not in out and "[redacted sha256:" in out


@pytest.mark.parametrize(("name", "secret"), [
    ("pass", True), ("crypt_pass", True), ("root-pass", True), ("password", True), ("cipassword", True),
    ("passphrase", True), ("passwd", True), ("limit-passive-requests", False), ("bypass", False),
    ("compass", False), ("passive", False), ("pubkey", False), ("ssh-pubkeys", False), ("comment", False)])
def test_pass_is_matched_as_a_word_not_inside_another_word(name, secret):
    assert ledger_row.name_looks_secret(name) is secret


def test_the_name_rule_is_ascii_only():
    assert ledger_row.name_looks_secret("paｓsword") is False        # fullwidth `s`: not the word


def test_a_public_line_that_does_nothing_is_refused_by_the_build():
    rows = dict(governance.table())
    with pytest.raises(ProximoError, match="do nothing"):
        bj.refuse_inert_public(rows, {"pve:PUT /access/acl": ["comment"]})            # the rule never hid it
    with pytest.raises(ProximoError, match="do nothing"):
        bj.refuse_inert_public(rows, {"pve:PUT /access/acl": ["sshkeys"]})            # not a parameter there
    with pytest.raises(ProximoError, match="do nothing"):
        bj.refuse_inert_public(rows, {"pve:GET /version": ["tokens"]})                # not a live mutation
    bj.refuse_inert_public(rows, {"pve:PUT /access/acl": ["tokens"]})


def test_a_public_line_needs_names():
    with pytest.raises(ProximoError, match="without names"):
        bj.arg_public('[secret]\n"pve:PUT /access/acl" = { public = [] }\n')
    assert bj.arg_public('[secret]\n"pve:PUT /access/acl" = { public = ["tokens"] }\n') == {
        "pve:PUT /access/acl": ["tokens"]}


def test_every_public_line_in_the_record_is_live():
    text = bj.read_inputs()[1]["secrets.toml"]
    public = bj.arg_public(text)
    assert public and all(isinstance(v, list) and v for v in public.values())
    bj.refuse_inert_public(dict(governance.table()), public)


def test_limit_passive_requests_is_not_hidden_by_the_rule_at_all():
    r = engine.resolve("pbs", "POST", "/config/s3")
    assert "limit-passive-requests" in r.params and not ledger_row.name_looks_secret("limit-passive-requests")
    assert (ledger_row.ledgered({"limit-passive-requests": 5}, rule=ledger_row.arg_rule(r))
            == {"limit-passive-requests": 5})


@pytest.mark.parametrize("value,shown", [("1", True), (True, True), (0, True), ("false", True),
                                         ("PLANTED", False), (["PLANTED"], False)])
def test_a_flag_with_a_secret_name_is_shown_only_as_a_flag(value, shown):
    """`regenerate-secret` is a flag, so the record says that it is no secret. A caller can put the new secret in
    it; Proxmox refuses the value, and the row must not hold it."""
    row = engine.resolve("pdm", "PUT", "/auto-install/tokens/{id}")
    for rule in (ledger_row.arg_rule(row), ledger_row._plan_rule(row)):
        kept = ledger_row.ledgered({"regenerate-secret": value}, None, rule)["regenerate-secret"]
        assert (kept == value) is shown and "PLANTED" not in str(kept)
