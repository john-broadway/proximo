"""The SECRET record: `records/secrets.toml`, what a door withholds from a read.

The vendor sends credentials in a read (a PBS remote's password, a fetchmail pass, an SDN lock
token, an ACME plugin's DNS keys). The record names those fields on the path, so the engine
withholds them from the answer and from the ledger. These tests hold the record:

- its shape
- its totality over the pinned list of strips and over the vendor's schemas
- its behaviour, with a control that must go red
"""
from __future__ import annotations

import json
import pathlib
import re
import tomllib
from dataclasses import dataclass

import pytest

from proximo.core import engine, envelope, governance, ledger_row
from proximo.core.row import Row
from proximo.errors import ProximoError
from proximo.vendor import wire
from test_a_record_that_does_not_parse_refuses_the_build import bj  # the record is built, with its checks, by the build

SRC = pathlib.Path(__file__).resolve().parent.parent.parent / "src" / "proximo"
RECORD = SRC.parent.parent / "records" / "secrets.toml"

#: pve 26 · pbs 19 · pmg 16 · pdm 26. The count holds the lines on a read and the lines on a
#: mutation's own answer (bearer mints, echo drops).
#: A line that carries `args` counts among the 11 arg lines, not here.
EXACT_LINES = 87

#: A path in the pinned list of strips that has NO line, and why. Each is a judgement, not a gap.
NOT_A_CREDENTIAL = {
    "pdm:GET /access/users": "pdm's substring strip catches the WORD token in `tokens`, which is "
                             "token metadata (tokenid, comment, expiry), never a secret",
}


def _record() -> dict:
    return tomllib.loads(RECORD.read_text())["secret"]


def _read_lines() -> dict:
    # the READ strips; the arg-secret lines (a mutation's own argv/content) carry `args`
    # instead of drop/userinfo/rows/text/bearer and are guarded by their own test below.
    read = ("drop", "userinfo", "rows", "text", "bearer")
    public_only = lambda v: "public" in v and not any(f in v for f in read)  # noqa: E731
    return {k: v for k, v in _record().items() if "args" not in v and not public_only(v)}


def test_the_record_is_exact_and_names_only_paths_the_door_serves():
    """A line lives on a read the door serves or on a mutation it may open (a token mint's
    one-time answer). It never lives on a tunnel or a hard-gated byte stream."""
    live = {r.key: r for r in governance.table().values()}
    keys = list(_read_lines())
    assert not (set(keys) - set(live)), sorted(set(keys) - set(live))[:5]
    assert not [k for k in keys if live[k].excluded or (live[k].gate and live[k].lane is None)
                or (live[k].method != "GET" and live[k].access != "mutate")]
    assert len(keys) == EXACT_LINES, f"the record holds {len(keys)} lines, the pin says {EXACT_LINES}"


def test_every_line_names_a_field_and_a_bearer_line_is_a_sentence():
    bad = [(k, v) for k, v in _read_lines().items()
           if (v.get("bearer") is True and len(v.get("why", "").split()) < 3)
           or not (v.get("drop") or v.get("userinfo") or v.get("rows") or v.get("text") is True
                   or v.get("bearer") is True)]
    assert not bad, bad[:3]


def test_the_arg_secret_lines_name_mutations_and_fingerprint_their_args():
    # A mutation's own arguments (a guest exec's argv and stdin, a file-write's content) are
    # fingerprinted in the ledger. Each line is keyed on a live mutating path, carries a
    # non-empty `args` list of field names.
    live = {r.key: r for r in governance.table().values()}
    arg_lines = {k: v for k, v in _record().items() if "args" in v}
    # 2 of them are otel-headers, 4 are a second factor's value
    assert len(arg_lines) == 11, sorted(arg_lines)
    for k, v in arg_lines.items():
        assert k in live and live[k].access == "mutate" and not live[k].excluded, k
        assert isinstance(v["args"], list) and v["args"] and all(isinstance(a, str) and a for a in v["args"])


def _norm(key: str) -> str:
    return re.sub(r"\{[^}]*\}", "{}", key)


# ---- every strip that release 0.44 carried has its line ---------------------------------------

STRIPS_044 = pathlib.Path(__file__).resolve().parent.parent / "data" / "strips-0.44.json"


def test_every_strip_044_carried_has_its_line():
    """The door serves each path that a backend of release 0.44 stripped a credential from, and
    the tree holds no such backend to scan. So the list is pinned from the v0.44.0 source (see
    the fixture's header) and held to the record, whatever the tree carries."""
    pinned = json.loads(STRIPS_044.read_text())
    assert pinned["source"].startswith("v0.44.0") and len(pinned["reads"]) == 37, pinned["source"]
    lines = {_norm(k) for k in _record()} | {_norm(k) for k in NOT_A_CREDENTIAL}
    missing = sorted(k for k in pinned["reads"] if _norm(k) not in lines)
    assert not missing, missing


# ---- totality over the vendor's schemas --------------------------------------------------------

VENDOR = pathlib.Path(__file__).resolve().parent.parent / "data" / "vendor-secret-returns.json"

#: A credential-SHAPED field name that is not a credential, anywhere it appears.
NOT_A_CREDENTIAL_FIELD = {
    "tokens": "a user's token METADATA (tokenid, comment, expiry), never the secret",
    "tokenid": "a token's id, not its secret",
    "token-name": "a token's name, not its secret",
    "authorized-tokens": "token IDs allowed to fetch an answer file, not secrets",
    "public_key": "a public key", "public-key": "a public key",
    "root-ssh-keys": "public SSH keys", "ssh-public-host-keys": "public host keys",
    "Key": "an apt repository option's NAME (Options[].Key), not a key",
    "full-tokenid": "a token's full id (user@realm!name), not its value",
    "token-policy": "the policy of the datacenter for tokens, not a token",
    "recovery-bytes-sec": "a ceph recovery rate",
    "medium-passes": "a tape pass counter", "beginning-of-medium-passes": "a tape pass counter",
    "middle-of-tape-passes": "a tape pass counter",
    # In PBS's nested allOf return schemas:
    "limit-passive-requests": "an S3 request rate limit (#/s)",
    "active-encryption-key": "a sync job's encryption key ID ('ID to uniquely identify'), not key material",
    "associated-key": "the IDs of keys associated with a sync job, not key material",
}
#: The same, where the reason belongs to one path.
NOT_A_CREDENTIAL_AT = {
    ("pdm:GET /subscriptions/keys", "key"): "the pool key is the resource's own name, in its own path",
    ("pdm:GET /subscriptions/keys/{key}", "key"): "the pool key is the resource's own name, in its own path",
    ("pve:GET /nodes/{node}/lxc/{vmid}/pending", "key"): "a pending row's OPTION NAME; no LXC option holds a secret",
    ("pve:GET /nodes/{node}/lxc/{vmid}/pending", "value"): "a pending row's VALUE; no LXC option holds a secret",
    ("pve:GET /nodes/{node}/storage/{storage}/import-metadata", "key"): "a warning's option name",
    ("pve:GET /nodes/{node}/access-log/stats", "key"): "the key of a count row (a status, a client, a user agent)",
    ("pbs:GET /nodes/{node}/access-log/stats", "key"): "the key of a count row (a status, a client, a user agent)",
    ("pdm:GET /nodes/{node}/access-log/stats", "key"): "the key of a count row (a status, a client, a user agent)",
    ("pdm:POST /auto-install/prepared", "token"): "the minted token's record; `secret` is the credential (bearer)",
    ("pdm:PUT /auto-install/prepared/{id}", "token"): "the minted token's record; `secret` is the credential (bearer)",
    # `value` (a candidate, for the token mints) where it is a row's or a metric's value
    ("pve:GET /cluster/metrics/export", "value"): "a metric sample",
    ("pve:GET /cluster/notifications/matcher-field-values", "value"): "a notification field value",
    ("pbs:GET /config/notifications/matcher-field-values", "value"): "a notification field value",
    ("pve:GET /cluster/ceph/flags", "value"): "a ceph flag's state",
    ("pdm:GET /ceph/clusters/{cluster}/flags", "value"): "a ceph flag's state",
    ("pve:GET /nodes/{node}/ceph/cfg/db", "value"): "a ceph config value (`mask` is a field name there, see above)",
    ("pve:GET /nodes/{node}/storage/{storage}/import-metadata", "value"): "a warning's value",
    ("pbs:GET /nodes/{node}/disks/smart", "value"): "a SMART attribute value",
    ("pbs:GET /tape/drive/{drive}/cartridge-memory", "value"): "a cartridge-memory attribute value",
    # The S3 ACCESS key is the identifier half of the pair; the secret half (`secret-key`) is
    # dropped by this path's own line.
    ("pbs:GET /config/s3", "access-key"): "the S3 key ID; its secret-key is dropped on this line",
    ("pbs:GET /config/s3/{id}", "access-key"): "the S3 key ID; its secret-key is dropped on this line",
}


def _uncovered(vendor: dict[str, list[str]]) -> list[str]:
    """Every vendor candidate the record neither withholds nor names as no credential. A
    mutation's answer is governed by its OWN line merged with its read twin's (the row's `secret`).
    A bearer line serves the answer whole and labelled. A HELD, excluded or hard-gated path never
    answers at all."""
    out = []
    live = {r.key: r for r in governance.table().values()}
    for addr, fields in vendor.items():
        row = live.get(addr)
        if row is not None and (row.held or row.excluded or (row.gate and row.lane is None)):
            continue
        product, rest = addr.split(":", 1)
        twin = f"{product}:GET {rest.split(' ', 1)[1]}"
        lines = [_record().get(addr, {})] + ([_record().get(twin, {})] if twin != addr else [])
        for f in fields:
            leaf = f.split(".")[-1].lstrip("[]")
            covered = lines[0].get("bearer") is True or any(
                leaf in ln.get("drop", ()) or leaf in ln.get("userinfo", ())
                or (leaf in ("key", "value") and ln.get("rows")) for ln in lines)
            if not covered and leaf not in NOT_A_CREDENTIAL_FIELD and (addr, leaf) not in NOT_A_CREDENTIAL_AT:
                out.append(f"{addr} {f}")
    return out


def test_every_credential_the_vendor_schema_declares_is_withheld_or_named():
    """scripts/secret_returns.py writes the candidates from the published api-viewer; the record
    must answer each one."""
    vendor = json.loads(VENDOR.read_text())
    assert len(vendor) >= 50, f"{len(vendor)} candidate addresses: the fixture has gone thin"
    assert not _uncovered(vendor), _uncovered(vendor)


def test_the_vendor_guard_sees_a_credential_it_was_never_shown():
    planted = {"pmg:GET /config/planted": ["[]password"], "pdm:GET /subscriptions/node-status": ["[]current-key"],
               "pve:POST /planted/mint": ["value"], "pve:POST /access/ticket": ["ticket"]}    # the last is HELD
    assert _uncovered(planted) == ["pmg:GET /config/planted []password", "pve:POST /planted/mint value"]


# ---- the loader fails closed -------------------------------------------------------------------

@pytest.mark.parametrize("body,match", [
    (None, "cannot be read"),
    (b"[secret]\n\"pve:GET /x\" = { drop = [\"a\"] }\n\"pve:GET /x\" = { drop = [\"b\"] }\n", "cannot be read"),
    (b"[secret]\n\"pmg:GET /quarantine/link\" = { bearer = true, why = \"\" }\n", "bearer lines without a why"),
    (b"[secret]\n\"pve:GET /nodes/{node}/subscription\" = { why = \"the key\" }\n", "without a field"),
    (b"[secret]\n\"pmg:GET /quarantine/link\" = { bearer = \"yes\", why = \"a link\" }\n", "without a field"),
    (b"[other]\n", "non-empty table"),
])
def test_a_record_that_cannot_be_read_refuses_by_name(body, match):
    with pytest.raises(ProximoError, match=match):
        bj.secrets(None if body is None else body.decode())


def test_a_line_for_a_path_the_door_never_serves_is_refused():
    with pytest.raises(ProximoError, match="match no path the door answers"):
        bj.refuse_inert_secrets(dict(governance.table()),
                                {"pmg:GET /config/ldap/{section}/config": {"drop": ["bindpw"]}})


# ---- the behaviour -----------------------------------------------------------------------------

@dataclass(frozen=True)
class _Config(wire.Remote):
    ledger_log_path: str = ""
    ledger_key_path: str | None = None
    ledger_keyed: bool = True


class _Wire:
    def __init__(self, body):
        self.body, self.calls = body, []

    def call(self, method, path, params=None):
        self.calls.append((method, path))
        return json.loads(json.dumps(self.body))


PBS_REMOTES = [{"remote": "offsite", "server": "pbs.example", "datastore": "main",
                "password": "hunter2", "encryption-key": "ENCKEY", "master-pubkey": "PUB"}]


@pytest.fixture
def config(tmp_path):
    return _Config("pmg", "https://unreachable.invalid:8006/api2/json", "/dev/null",
                ledger_log_path=str(tmp_path / "audit.log"))


def test_the_governed_door_withholds_the_fields_and_says_which(monkeypatch, config):
    monkeypatch.setattr(engine, "_client", lambda product, c=None: _Wire(PBS_REMOTES))
    row = engine.resolve("pmg", "GET", "/nodes/{node}/pbs")
    out = engine.execute(row, {}, config=config, ledger_config=config, path="/nodes/pmg1/pbs")
    assert out["data"] == [{"remote": "offsite", "server": "pbs.example", "datastore": "main",
                            "master-pubkey": "PUB"}]
    assert out["withheld"] == ["encryption-key", "password"]
    assert "hunter2" not in json.dumps(out) and "ENCKEY" not in json.dumps(out)


def test_the_control_an_unrecorded_read_passes_every_byte(monkeypatch, config):
    """The same bytes on a path the record does not name come back whole, no `withheld`:
    the rule is the record, not a name heuristic."""
    monkeypatch.setattr(engine, "_client", lambda product, c=None: _Wire(PBS_REMOTES))
    row = engine.resolve("pmg", "GET", "/nodes/{node}/status")
    out = engine.execute(row, {}, config=config, ledger_config=config, path="/nodes/pmg1/status")
    assert out["data"] == PBS_REMOTES and "withheld" not in out


LINK = "https://pmg.example:8006/quarantine?ticket=PMGQUAR%3Aalice%3ASECRET"


def test_a_bearer_read_is_served_whole_and_says_it_is_a_credential(monkeypatch, config):
    """The quarantine link is a password, and the caller must know it. The record carries the
    sentence and the envelope says it. The link itself is the answer, so it is not withheld."""
    monkeypatch.setattr(engine, "_client", lambda product, c=None: _Wire(LINK))
    row = engine.resolve("pmg", "GET", "/quarantine/link")
    out = engine.execute(row, {"mail": "alice@example"}, config=config, ledger_config=config, path="/quarantine/link")
    assert out["data"] == LINK
    assert "bearer credential" in out["bearer_credential"] and "password" in out["bearer_credential"]
    assert "SECRET" not in pathlib.Path(config.ledger_log_path).read_text()   # the ledger never holds it


def _rule(product, method, path):
    return engine.resolve(product, method, path).secret


def test_a_bearer_value_never_reaches_a_receipt_raw():
    """The ledger's scrub, not only the envelope: an UNDO capture or a mutation's args under a
    bearer line are fingerprinted whole (`ledgered` reads `bearer`, not only drop and userinfo)."""
    rule = engine.resolve("pmg", "GET", "/quarantine/link").secret
    assert rule[4]
    assert ledger_row.ledgered(LINK, rule=rule).startswith("[redacted sha256:")
    assert "SECRET" not in json.dumps(ledger_row.ledgered({"link": LINK, "mail": "a@b"}, rule=rule))
    assert ledger_row.ledgered(LINK) == LINK            # the control: no line, no fingerprint


def test_an_own_line_merges_with_the_read_twins_never_replaces_it(records):
    """An own bearer line does not replace the twin's `password` drop. The rule is
    the union, MERGED IN THE BUILD: the twin's drops still withhold a mutation's echo, bearer
    comes from the own line. Planted through the real build, served through the real table."""
    key = ("pbs", "PUT", "/config/remote/{name}")
    twin = governance.table()[("pbs", "GET", "/config/remote/{name}")].secret
    assert "password" in twin[0] and governance.table()[key].secret == twin        # no own line: the twin's
    real = bj.read_inputs()[1]["secrets.toml"]
    line = '\n"pbs:PUT /config/remote/{name}" = { bearer = true, why = "a credential, planted" }\n'
    row = records(**{"secrets.toml": real + line})[key]
    assert "password" in row.secret[0] and row.secret[4] == "a credential, planted"
    out = envelope._envelope(row, row.path, {"host": "h", "password": "HUNTER2"})
    assert out["withheld"] == ["password"] and "HUNTER2" not in repr(out) and out["bearer_credential"]


def test_the_control_no_other_read_claims_to_be_a_credential(monkeypatch, config):
    monkeypatch.setattr(engine, "_client", lambda product, c=None: _Wire(LINK))
    row = engine.resolve("pmg", "GET", "/nodes/{node}/status")
    out = engine.execute(row, {}, config=config, ledger_config=config, path="/nodes/pmg1/status")
    assert "bearer_credential" not in out
    # the one bearer READ; a token mint's own line (a mutation) is the other bearer shape, pinned
    # in tests/vendor/test_every_published_mutation_has_a_verdict.py
    assert [k for k, v in _record().items() if v.get("bearer") and ":GET " in k] == ["pmg:GET /quarantine/link"]


def test_userinfo_is_masked_to_the_host_and_named(monkeypatch, config):
    body = {"http-proxy": "proxyuser:p@ss@proxy.example:3128", "email-from": "a@b"}
    monkeypatch.setattr(engine, "_client", lambda product, c=None: _Wire(body))
    row = engine.resolve("pbs", "GET", "/nodes/{node}/config")
    out = engine.execute(row, {}, config=config, ledger_config=config, path="/nodes/pbs1/config")
    assert out["data"] == {"http-proxy": "[redacted]@proxy.example:3128", "email-from": "a@b"}
    assert out["withheld"] == ["http-proxy"]


def test_a_nested_field_is_withheld_at_any_depth():
    data, withheld = envelope.withhold({"fabrics": [{"id": "f1", "lock-token": "L"}], "nodes": [{"lock-token": "M"}]},
                                     _rule("pve", "GET", "/cluster/sdn/fabrics/all"))
    assert data == {"fabrics": [{"id": "f1"}], "nodes": [{}]} and withheld == ["lock-token"]


def test_the_ledger_fingerprints_the_record_fields_a_name_rule_cannot_see(monkeypatch, config):
    """A mutation's UNDO read-back and its arguments land in the ledger, which proximo_ledger_entries
    hands the model. An ACME plugin's `data` is its DNS provider's API keys and is named like
    nothing secret: the name rule alone passes it raw, so the record's line covers both halves."""
    from proximo.vendor import arm as ag
    monkeypatch.setattr(ag, "arm_state", lambda config=None: ag.ArmGateState(True, True, None))
    assert ledger_row.ledgered({"data": "CF_Token=OLD"}) == {"data": "CF_Token=OLD"}   # the name rule alone
    before = {"plugin": "cf", "api": "cf", "data": "CF_Token=OLD"}
    monkeypatch.setattr(engine, "_client", lambda product, c=None: _Wire(before))
    row = Row(**{**engine.resolve("pmg", "PUT", "/config/acme/plugins/{id}").__dict__})
    engine.execute(row, {"data": "CF_Token=NEW", "validation-delay": 30}, config=config, ledger_config=config,
                   path="/config/acme/plugins/cf")
    rows = [json.loads(line) for line in open(config.ledger_log_path)]
    ledger = json.dumps(rows)
    assert "CF_Token" not in ledger
    undo = next(r for r in rows if r["action"] == "undo_point")["detail"]["before"]
    args = next(r for r in rows if r["outcome"] == "executing")["detail"]["args"]
    assert undo["api"] == "cf" and undo["data"].startswith("[redacted sha256:")   # the before-image IS there
    assert args["validation-delay"] == 30 and args["data"].startswith("[redacted sha256:")


def test_a_key_value_row_is_withheld_by_its_option_name():
    rows = [{"key": "cores", "value": "4"}, {"key": "cipassword", "value": "S3cr3t", "pending": "N3w"}]
    data, withheld = envelope.withhold(rows, _rule("pve", "GET", "/nodes/{node}/qemu/{vmid}/pending"))
    assert data == [{"key": "cores", "value": "4"},
                    {"key": "cipassword", "value": "[withheld]", "pending": "[withheld]"}]
    assert withheld == ["cipassword"]
    assert envelope.withhold(rows, _rule("pve", "GET", "/nodes/{node}/status")) == (rows, [])   # the control: no line


def test_the_rendered_cloud_init_hides_its_password_lines_and_keeps_the_rest():
    body = ("#cloud-config\nuser: admin\npassword: S3cr3t\nchpasswd:\n  expire: False\n"
            "ssh_authorized_keys:\n  - ssh-ed25519 AAAA\n")
    data, withheld = envelope.withhold(body, _rule("pve", "GET", "/nodes/{node}/qemu/{vmid}/cloudinit/dump"))
    assert "S3cr3t" not in data and "password: [withheld]" in data and withheld == ["password"]
    assert data.replace("password: [withheld]", "password: S3cr3t") == body


def test_a_mutation_that_echoes_its_resource_is_withheld_by_its_read(monkeypatch, tmp_path):
    """PBS's PUT of an OpenID realm returns the realm config, client-key included: the
    mutation's own response goes through its READ's line."""
    from proximo.vendor import arm as ag
    monkeypatch.setattr(ag, "arm_state", lambda config=None: ag.ArmGateState(True, True, None))
    config = _Config("pbs", "https://unreachable.invalid:8007/api2/json", "/dev/null",
               ledger_log_path=str(tmp_path / "audit.log"))
    echo = {"realm": "corp", "client-id": "proximo", "client-key": "OIDC-SECRET"}
    monkeypatch.setattr(engine, "_client", lambda product, c=None: _Wire(echo))
    put = engine.resolve("pbs", "PUT", "/config/access/openid/{realm}")
    row = Row(**{**put.__dict__})
    out = engine.execute(row, {}, config=config, ledger_config=config, path="/config/access/openid/corp")
    assert out["data"] == {"realm": "corp", "client-id": "proximo"} and out["withheld"] == ["client-key"]
    assert "OIDC-SECRET" not in json.dumps(out) and "OIDC-SECRET" not in open(config.ledger_log_path).read()


# ---- the ledger's masker, split at the LAST @ --------------------------------------------------

@pytest.mark.parametrize("text,want", [
    ("http://user:p@ss@host:3128/x", "http://[redacted]@host:3128/x"),
    ("user:pw@host:3128", "[redacted]@host:3128"),
    ("alice@pam", "alice@pam"),
    ("https://host/path@x", "https://host/path@x"),
])
def test_mask_userinfo_splits_at_the_last_at(text, want):
    assert ledger_row._mask_userinfo(text) == want


@pytest.mark.parametrize("line, match", [
    ('"pve:GET /nodes/{node}/not-a-thing" = { drop = ["password"], why = "an address nobody publishes [review]" }',
     "secrets.toml names 1 key"),
    ('"pve:POST /nodes/{node}/not-a-thing" = { args = ["password"], why = "a mutation nobody serves [review]" }',
     "secrets.toml names arg-secret key"),
])
def test_the_build_itself_refuses_an_inert_secret_line(records, line, match):
    """Not the function: the BUILD. A test that drives `refuse_inert_secrets` and
    `refuse_inert_arg_secrets` directly stays green when `build()` does not call them."""
    real = bj.read_inputs()[1]["secrets.toml"]
    with pytest.raises(ProximoError, match=match):
        records(**{"secrets.toml": real + "\n" + line + "\n"})
