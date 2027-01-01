"""Each remote has its own arm pair: `arm_source` and `readonly_source` in its table of the sites file.

Each remote of each product carries its own pair, and the pair of one remote never
arms a different one. No variable of the environment arms a remote.

PBS and PDM tokens carry the identity inside the file (`user@realm!tokenid=secret`), so swapping
the file swaps a read-only token for a write one. PMG in PASSWORD mode logs in with a username from
the sites file and a password file: a swap changes only the password, so the read-only and arm files
of one account would be the same secret and read as armed forever. In that mode PMG stays refused,
and the refusal says why. In CREDENTIAL mode the file is two lines,
`user@realm` then the password. The file carries the identity, as a token file does, so the swap
changes who logs in. PMG then arms by its own pair like PBS and PDM.
"""
from __future__ import annotations

import os

import pytest

from proximo.core import engine, governance
from proximo.operator import sites
from proximo.vendor import arm, wire

_ROW = {"pbs": ("POST", "/pull"), "pdm": ("POST", "/access/users"), "pmg": ("POST", "/config/ldap")}


def _secret(tmp_path, name, value):
    p = tmp_path / name
    p.write_text(value)
    p.chmod(0o600)
    return str(p)


_URL = {"pve": "https://pve.invalid:8006/api2/json", "pbs": "https://pbs.invalid:8007/api2/json",
        "pmg": "https://pmg.invalid:8006/api2/json", "pdm": "https://pdm.invalid:8443/api2/json"}


@pytest.fixture
def env(monkeypatch, tmp_path, estate):
    """No variable but the sites file, the ledger and the env-file pin. The value writes sites files."""
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_LEDGER_LOG", "PROXIMO_ENV_FILE", "PROXIMO_SITES"):
            monkeypatch.delenv(var)
    return _Environment(tmp_path, estate)


class _Environment:
    def __init__(self, tmp, estate):
        self.tmp, self.estate, self.tables = tmp, estate, {}

    def secret(self, name, value):
        return _secret(self.tmp, name, value)

    def table(self, product, served, *, arm_to=None, ro_to=None, secret_field=None, **more):
        """The table of the remote `lab/<product>`: a URL, the served secret, and the pair when given.
        A pmg table is in password mode unless `secret_field` is `credential_path`."""
        secret_field = secret_field or ("password_path" if product == "pmg" else "token_path")
        fields = {"product": product, "base_url": _URL[product],
                  secret_field: self.secret(f"{product}.served", served), **more}
        if arm_to is not None:
            fields["arm_source"] = self.secret(f"{product}.arm", arm_to)
        if ro_to is not None:
            fields["readonly_source"] = self.secret(f"{product}.ro", ro_to)
        return fields

    def install(self, product, served, **kw):
        """Add or replace `lab/<product>` in the sites file, and give the Remote that a call gets."""
        self.tables[product] = self.table(product, served, **kw)
        self.estate.write({"lab": dict(self.tables)})
        return sites.remote("lab", product)


def _verdict(product, config):
    method, path = _ROW[product]
    row = engine.resolve(product, method, path)
    return governance.govern(row, config=config, path=path)


@pytest.mark.parametrize("product", ["pbs", "pdm"])
def test_the_remotes_own_pair_arms_it_and_disarms_it(env, product):
    armed = env.install(product, "u@pbs!w=WRITE", arm_to="u@pbs!w=WRITE", ro_to="u@pbs!r=READ")
    assert arm.arm_state(armed).armed and _verdict(product, armed).needs != "arm"
    disarmed = env.install(product, "u@pbs!r=READ", arm_to="u@pbs!w=WRITE", ro_to="u@pbs!r=READ")
    v = _verdict(product, disarmed)
    assert not v.allowed and v.needs == "arm" and "read-only" in v.reason


@pytest.mark.parametrize("product", ["pbs", "pmg", "pdm"])
def test_the_pair_of_pve_never_arms_a_different_remote(env, product):
    """`lab/pve` is armed. The second remote of the same file serves the same bytes as the arm source
    of pve and has no pair of its own: it is not armed, and the reason is that it has no pair."""
    pve = env.install("pve", "u@pbs!w=WRITE", arm_to="u@pbs!w=WRITE")
    assert arm.arm_state(pve).armed, "the premise: PVE is armed"
    other = env.install(product, "u@pbs!w=WRITE", **({"username": "root@pam"} if product == "pmg" else {}))
    v = _verdict(product, other)
    assert not v.allowed and v.needs == "arm"
    state = arm.arm_state(other)
    assert not state.armed
    assert "password mode has no arm pair" in state.reason if product == "pmg" else state.reason == arm.NO_PATTERN


def test_a_variable_that_held_the_arm_source_of_a_product_arms_nothing(env, monkeypatch):
    """Proximo does not read `PROXIMO_PBS_ARM_SOURCE`: with it set to the bytes of the served token,
    `lab/pbs` has no pair and is not armed. (A door refuses to start while it is set:
    `test_the_sites_file_names_the_remotes`.)"""
    config = env.install("pbs", "u@pbs!w=WRITE")
    monkeypatch.setenv("PROXIMO_PBS_ARM_SOURCE", env.secret("stale.arm", "u@pbs!w=WRITE"))
    state = arm.arm_state(config)
    assert not state.armed and state.reason == arm.NO_PATTERN


def test_pmg_in_password_mode_is_refused_and_says_why(env):
    config = env.install("pmg", "pw", arm_to="pw", username="root@pam")
    assert not config.credential
    v = _verdict("pmg", config)
    assert not v.allowed and v.needs == "arm" and "password mode has no arm pair" in v.reason


@pytest.mark.parametrize("product", ["pve", "pbs"])
def test_an_arm_and_read_only_source_holding_one_secret_is_refused(env, product):
    """Two paths, one secret: the served token always equals the arm source, so the gate would
    read ARMED forever."""
    state = arm.arm_state(env.install(product, "same", arm_to="same", ro_to="same"))
    assert state.enforced and not state.armed and "same secret" in state.reason


# --- a shared token file and a password mode arm nothing -------------------------------------------

def test_a_second_remote_at_the_url_and_token_file_of_pve_is_not_armed_by_it(env):
    """A pbs remote that shares the URL and the token file of an armed pve (a copied table) does
    not inherit the arm of pve. Else a disruptive PBS mutation governs as allowed."""
    url = "https://box.invalid:8006/api2/json"
    pve = env.install("pve", "SHARED", arm_to="SHARED", base_url=url)
    assert arm.arm_state(pve).armed, "the premise: PVE is armed"
    env.tables["pbs"] = {"product": "pbs", "base_url": url, "token_path": pve.token_path}
    env.estate.write({"lab": dict(env.tables)})
    pbs = sites.remote("lab", "pbs")
    state = arm.arm_state(pbs)
    assert not state.armed and state.reason == arm.NO_PATTERN
    v = governance.govern(engine.resolve("pbs", "POST", "/pull"), config=pbs, path="/pull")
    assert not v.allowed and v.needs == "arm"


def test_a_pmg_remote_in_password_mode_with_an_arm_source_is_still_refused(env):
    """PMG in password mode has no pair on any path: an `arm_source` equal to the served password
    does not arm it."""
    fields = {"product": "pmg", "base_url": "https://pmg.invalid:8006/api2/json",
              "password_path": env.secret("pmg.pw", "same"), "username": "root@pam",
              "arm_source": env.secret("pmg.arm", "same")}
    config = wire.remote("lab", "lab-pmg", fields)
    state = arm.arm_state(config)
    assert not state.armed and "password mode has no arm pair" in state.reason


# --- PMG CREDENTIAL MODE --------------------------------------------------------------

AUDIT = "audit@pmg\nREADPW"
ADMIN = "admin@pmg\nWRITEPW"


def _pmg_cred(env, served, *, arm_to=None, ro_to=None, **more):
    return env.install("pmg", served, arm_to=arm_to, ro_to=ro_to, secret_field="credential_path", **more)


def test_pmg_credential_mode_arms_by_its_own_pair_and_disarms(env):
    armed = _pmg_cred(env, ADMIN, arm_to=ADMIN, ro_to=AUDIT)
    assert armed.credential and arm.arm_state(armed).armed and _verdict("pmg", armed).needs != "arm"
    disarmed = _pmg_cred(env, AUDIT, arm_to=ADMIN, ro_to=AUDIT)
    v = _verdict("pmg", disarmed)
    assert not v.allowed and v.needs == "arm" and "read-only" in v.reason


def test_the_swap_changes_who_logs_in(env):
    """The point of the mode: armed and disarmed are two USERS, read from the file the arm compared."""
    assert wire.pmg_login(_pmg_cred(env, ADMIN)) == ("admin@pmg", "WRITEPW")
    assert wire.pmg_login(_pmg_cred(env, AUDIT)) == ("audit@pmg", "READPW")


def test_the_client_posts_the_files_user_not_a_default(monkeypatch, env):
    config = _pmg_cred(env, AUDIT)
    client = wire.Client(config)
    sent = {}

    class _R:
        def raise_for_status(self):
            pass

        def json(self):
            return {"data": {"ticket": "T", "CSRFPreventionToken": "C"}}

    monkeypatch.setattr(client._client, "post", lambda url, data: sent.update(data) or _R())
    client._login()
    assert sent == {"username": "audit@pmg", "password": "READPW"}


@pytest.mark.parametrize("body", ["READPW", "audit@pmg\n", "audit\nREADPW", "audit@pmg\nREAD\nPW"])
def test_a_malformed_credential_file_refuses_by_shape_never_content(env, body):
    config = _pmg_cred(env, body)
    with pytest.raises(engine.ProximoError, match="two lines") as e:
        wire.pmg_login(config)
    assert "READ" not in str(e.value) and "audit" not in str(e.value)


def test_pmg_credential_mode_with_no_pair_is_refused_for_having_no_pair(env):
    config = _pmg_cred(env, ADMIN)
    v = _verdict("pmg", config)
    assert not v.allowed and v.needs == "arm"
    assert arm.arm_state(config).reason == arm.NO_PATTERN


def test_one_user_in_both_files_is_one_secret_and_refused(env):
    state = arm.arm_state(_pmg_cred(env, ADMIN, arm_to=ADMIN, ro_to=ADMIN))
    assert not state.armed and "same secret" in state.reason


def test_the_arm_of_pve_never_arms_pmg_in_credential_mode(env):
    pve = env.install("pve", ADMIN, arm_to=ADMIN)
    assert arm.arm_state(pve).armed, "the premise: PVE is armed with the same bytes"
    v = _verdict("pmg", _pmg_cred(env, ADMIN))
    assert not v.allowed and v.needs == "arm"


def test_credential_and_password_both_set_is_refused(env):
    with pytest.raises(engine.ProximoError, match="`credential_path` and `password_path`: give one way to log in"):
        _pmg_cred(env, ADMIN, password_path=env.secret("pmg.pw", "READPW"))


def test_a_pmg_remote_in_credential_mode_arms_by_its_pair(env):
    fields = {"product": "pmg", "base_url": "https://pmg.invalid:8006/api2/json",
              "credential_path": env.secret("pmg.cred", ADMIN),
              "arm_source": env.secret("pmg.arm", ADMIN), "readonly_source": env.secret("pmg.ro", AUDIT)}
    config = wire.remote("lab", "lab-pmg", fields)
    assert config.credential and arm.arm_state(config).armed
    with pytest.raises(engine.ProximoError, match="one way to log in"):
        wire.remote("lab", "lab-pmg", {**fields, "password_path": fields["credential_path"]})


def test_both_modes_set_is_refused_at_plan_time_and_nothing_is_judged_armed(env):
    """A remote with both modes set cannot be built, so a plan through the tools is refused with the
    reason before any gate. Else govern says ARMED and the client build refuses only after the spending
    gates."""
    from proximo.core import tools
    with pytest.raises(engine.ProximoError, match="one way to log in"):
        _pmg_cred(env, ADMIN, arm_to=ADMIN, ro_to=AUDIT, password_path=env.secret("pmg.pw", "READPW"))
    method, path = _ROW["pmg"]
    with pytest.raises(engine.ProximoError, match="one way to log in"):
        tools.run("proximo_plan", {"method": method, "path": path}, estate=sites.estate())


def test_a_bom_is_not_part_of_the_user(env):
    assert wire.pmg_login(_pmg_cred(env, "\ufeffaudit@pmg\nREADPW"))[0] == "audit@pmg"
