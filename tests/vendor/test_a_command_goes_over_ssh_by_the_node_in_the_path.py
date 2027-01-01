"""A pve remote routes a command over SSH by the node in the path, with its own `nodes`."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

import pytest

from proximo.core import diagnose, engine, gates, planner, target_state, task_wait
from proximo.errors import ProximoError
from proximo.operator import sites
from proximo.vendor import arm, pct, wire


@pytest.fixture
def remote_registry(monkeypatch, tmp_path):
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES"):
            monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setenv("PROXIMO_ENV_FILE", str(tmp_path / "absent.env"))
    token = tmp_path / "east.token"
    token.write_text("u@pam!t=11111111-1111-1111-1111-111111111111")
    token.chmod(0o600)
    reg = tmp_path / "sites.toml"
    reg.write_text(f'[sites.lab.east]\nproduct="pve"\nbase_url="https://east.invalid:8006/api2/json"\n'
                   f'token_path="{token}"\n[sites.lab.east.nodes]\npve1="east-one"\npve2="east-two"\n')
    monkeypatch.setenv(sites.ENV, str(reg))
    return {"token": token, "registry": reg, "tmp": tmp_path}


def _enable_lanes(monkeypatch):
    monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1")
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "*")
    monkeypatch.setenv("PROXIMO_ENABLE_NODE_SHELL", "1")


def _refusal_rows(tmp_path):
    log = tmp_path / "audit.log"
    return [json.loads(line) for line in log.read_text().splitlines()] if log.exists() else []


@pytest.mark.parametrize(("method", "path", "args"), [
    ("GET", "/nodes/pve1/lxc/101/logs", {"unit": "ssh"}),
    ("GET", "/nodes/pve1/lxc/101/probe", {"probe": "disk"}),
    ("GET", "/nodes/pve1/probe", {"probe": "disk"}),
    ("POST", "/nodes/pve1/lxc/101/exec", {"command": ["id"]}),
    ("POST", "/nodes/pve1/lxc/101/psql", {"sql": "select 1"}),
])
def test_concrete_plans_preflight_every_ssh_row_without_live_api_calls(
    remote_registry, monkeypatch, method, path, args
):
    _enable_lanes(monkeypatch)
    monkeypatch.setattr(arm, "arm_state", lambda config: arm.ArmGateState(True, True, "armed"))
    monkeypatch.setattr(engine, "_client", lambda *a, **k: pytest.fail("route refusal must precede live state"))
    monkeypatch.setattr(target_state, "_live_state", lambda *a, **k: pytest.fail("route refusal must skip live state"))
    registry = remote_registry["registry"]
    registry.write_text(registry.read_text().replace('pve1="east-one"\n', ""))
    sites._parse.cache_clear()
    config = sites.remote("lab", "east")
    row = engine.resolve("pve", method, path)
    plan = planner.plan(row, args, path, config=config)
    assert plan["allowed"] is False and plan["needs"] == "config"
    assert "pve1" in plan["reason"] and "lab/east" in plan["reason"]


@pytest.mark.parametrize(("method", "path", "args"), [
    ("GET", "/nodes/pve1/lxc/101/logs", {"unit": "ssh"}),
    ("GET", "/nodes/pve1/lxc/101/probe", {"probe": "disk"}),
    ("GET", "/nodes/pve1/probe", {"probe": "disk"}),
    ("POST", "/nodes/pve1/lxc/101/exec", {"command": ["id"]}),
    ("POST", "/nodes/pve1/lxc/101/psql", {"sql": "select 1"}),
])
def test_mapped_concrete_plans_accept_every_ssh_row(remote_registry, monkeypatch, method, path, args):
    _enable_lanes(monkeypatch)
    monkeypatch.setattr(arm, "arm_state", lambda config: arm.ArmGateState(True, True, "armed"))
    monkeypatch.setattr(target_state, "_live_state", lambda *a, **k: {})
    plan = planner.plan(engine.resolve("pve", method, path), args, path, config=sites.remote("lab", "east"))
    assert plan["allowed"] is True and plan["needs"] is None


def test_argument_conflict_keeps_priority_over_a_missing_route(remote_registry, monkeypatch):
    _enable_lanes(monkeypatch)
    registry = remote_registry["registry"]
    registry.write_text(registry.read_text().replace('pve1="east-one"\n', ""))
    sites._parse.cache_clear()
    config = sites.remote("lab", "east")
    path = "/nodes/pve1/lxc/101/exec"
    plan = planner.plan(engine.resolve("pve", "POST", path),
                       {"command": ["id"], "node": "pve2"}, path, config=config)
    assert plan["allowed"] is False and plan["needs"] == "arguments"


def test_trailing_slash_plan_and_execution_use_the_same_concrete_route(remote_registry, monkeypatch):
    _enable_lanes(monkeypatch)
    calls = []

    def run(argv, timeout):
        calls.append(argv)
        marker = re.search(r"proximo-ran-([0-9a-f]{32})", argv[-1]).group(1)
        return 0, "ok\n", f"proximo-ran-{marker}\n"

    monkeypatch.setattr(pct, "_run", run)
    config = sites.remote("lab", "east")
    path = "/nodes/pve1/lxc/101/logs/"
    row = engine.resolve("pve", "GET", path)
    preview = planner.plan(row, {"unit": "ssh"}, path, config=config)
    assert preview["allowed"] is True and preview["needs"] is None
    assert calls == []
    result = engine.execute(row, {"unit": "ssh"}, path=path, config=config)
    assert result["path"] == path.rstrip("/")
    assert len(calls) == 1 and calls[0][5] == "east-one"


def test_template_preview_and_closed_lane_keep_their_own_refusals(remote_registry, monkeypatch):
    config = sites.remote("lab", "east")
    template = engine.resolve("pve", "GET", "/nodes/{node}/lxc/{vmid}/logs")
    preview = planner.plan(template, {"unit": "ssh"}, config=config)
    assert preview["needs"] == "shell"
    concrete = "/nodes/pve1/lxc/101/logs"
    closed = planner.plan(engine.resolve("pve", "GET", concrete), {"unit": "ssh"}, concrete, config=config)
    assert closed["needs"] == "shell"


@pytest.mark.parametrize("destination", ["bad\ncommand", "bad\x00command", "bad;id"])
def test_control_characters_and_shell_fragments_never_enter_route_errors(remote_registry, destination):
    token = remote_registry["token"]
    encoded = json.dumps(destination)
    remote_registry["registry"].write_text(f'[sites.lab.bad]\nproduct="pve"\nbase_url="https://bad.invalid"\n'
                                           f'token_path="{token}"\n[sites.lab.bad.nodes]\npve1={encoded}\n')
    sites._parse.cache_clear()
    with pytest.raises(ProximoError) as ei:
        sites.remote("lab", "bad")
    assert destination not in str(ei.value)


def test_missing_route_refuses_before_consent_rate_snapshot_or_api(remote_registry, monkeypatch):
    remote_registry["registry"].write_text(
        remote_registry["registry"].read_text().replace('pve1="east-one"\n', ""))
    sites._parse.cache_clear()
    _enable_lanes(monkeypatch)
    config = sites.remote("lab", "east")
    monkeypatch.setattr(arm, "arm_state", lambda config: arm.ArmGateState(True, True, "armed"))
    spends, rates, api, ssh = [], [], [], []
    monkeypatch.setattr(gates, "spend_consent", lambda *a: spends.append(a))
    monkeypatch.setattr(gates, "reserve_rate", lambda *a, **k: rates.append(a))

    class Api:
        def call(self, method, path, params=None):
            api.append((method, path))
            return {"data": "snapshot"}

    monkeypatch.setattr(engine, "_client", lambda *a, **k: Api())
    monkeypatch.setattr(pct, "_run", lambda *a, **k: ssh.append(a) or (0, "", ""))
    path = "/nodes/pve1/lxc/101/exec"
    with pytest.raises(ProximoError, match="has no SSH destination for node"):
        engine.execute(engine.resolve("pve", "POST", path), {"command": ["id"], "snapshot": True},
                       config=config, path=path)
    assert spends == rates == api == ssh == []
    row = _refusal_rows(remote_registry["tmp"])[-1]
    assert (row["action"], row["outcome"]) == ("refuse", "refused")
    assert (row["site"], row["remote"]) == ("lab", "east")
    assert row["detail"]["needs"] == "config" and row["detail"]["path"] == path


@pytest.mark.parametrize("snapshot_fails", [False, True])
def test_mapped_snapshot_and_ssh_use_the_same_node_and_guest(remote_registry, monkeypatch, snapshot_fails):
    _enable_lanes(monkeypatch)
    monkeypatch.setattr(arm, "arm_state", lambda config: arm.ArmGateState(True, True, "armed"))
    monkeypatch.setattr(task_wait, "_SLEEP", lambda _: None)
    remote = sites.remote("lab", "east")
    upid = "UPID:pve1:000A1B2C:0D3E4F50:68DA0000:vzsnapshot:101:root@pam!proximo:"

    class Api:
        def __init__(self, config):
            self.config = config
            self.calls = []

        def call(self, method, path, params=None):
            self.calls.append((self.config, method, path, dict(params or {})))
            if snapshot_fails and method == "POST":
                raise RuntimeError("snapshot unavailable")
            if method == "GET" and path.endswith("/status"):
                return {"status": "stopped", "exitstatus": "OK", "upid": upid}
            return upid

    apis = []

    def client(product, config):
        api = Api(config)
        apis.append(api)
        return api

    monkeypatch.setattr(engine, "_client", client)

    class Runner:
        def __init__(self):
            self.calls = []

        def __call__(self, argv, timeout):
            self.calls.append(argv)
            marker = re.search(r"proximo-ran-([0-9a-f]{32})", argv[-1]).group(1)
            return 0, "ok\n", f"proximo-ran-{marker}\n"

    runner = Runner()
    monkeypatch.setattr(pct, "_run", runner)
    path = "/nodes/pve1/lxc/101/exec"
    row = engine.resolve("pve", "POST", path)
    if snapshot_fails:
        with pytest.raises(ProximoError, match="snapshot"):
            engine.execute(row, {"command": ["id"], "snapshot": True}, config=remote, path=path)
        assert runner.calls == []
    else:
        engine.execute(row, {"command": ["id"], "snapshot": True}, config=remote, path=path)
        assert len(runner.calls) == 1
        argv = runner.calls[0]
        assert argv[5] == "east-one" and 'test "$(hostname)" = pve1' in argv[-1]
        assert "pct exec 101 -- id" in argv[-1]
    calls = [call for api in apis for call in api.calls]
    posts = [call for call in calls if call[1] == "POST"]
    assert posts and posts[0][0] is remote
    assert posts[0][0].base_url == remote.base_url and posts[0][2] == "/nodes/pve1/lxc/101/snapshot"
    assert all(call[0] is remote for call in calls)


def test_two_concrete_nodes_select_distinct_destinations_and_keep_the_path(remote_registry, monkeypatch):
    _enable_lanes(monkeypatch)
    class Runner:
        def __init__(self):
            self.calls = []

        def __call__(self, argv, timeout):
            self.calls.append((argv, timeout))
            marker = argv[-1].split("proximo-ran-", 1)[1].split()[0]
            return 0, "", f"proximo-ran-{marker}\n"

    runner = Runner()
    monkeypatch.setattr(pct, "_run", runner)
    config = sites.remote("lab", "east")
    for node in ("pve1", "pve2"):
        path = f"/nodes/{node}/lxc/101/logs"
        engine.execute(engine.resolve("pve", "GET", path), {"unit": "ssh"}, config=config, path=path)
    assert [call[0][5] for call in runner.calls] == ["east-one", "east-two"]
    assert ['test "$(hostname)" = pve1' in call[0][-1] for call in runner.calls] == [True, False]
    assert 'test "$(hostname)" = pve2' in runner.calls[1][0][-1]


def test_same_node_name_in_two_remotes_uses_the_map_of_each(remote_registry, monkeypatch):
    token = remote_registry["token"]
    with remote_registry["registry"].open("a") as f:
        f.write(f'\n[sites.lab.west]\nproduct="pve"\nbase_url="https://west.invalid:8006/api2/json"\n'
                f'token_path="{token}"\n[sites.lab.west.nodes]\npve1="west-one"\n')
    sites._parse.cache_clear()
    _enable_lanes(monkeypatch)
    class Runner:
        def __init__(self):
            self.calls = []

        def __call__(self, argv, timeout):
            self.calls.append(argv)
            marker = re.search(r"proximo-ran-([0-9a-f]{32})", argv[-1]).group(1)
            return 0, "", f"proximo-ran-{marker}\n"

    runner = Runner()
    monkeypatch.setattr(pct, "_run", runner)
    path = "/nodes/pve1/lxc/101/logs"
    row = engine.resolve("pve", "GET", path)
    for remote in ("east", "west"):
        engine.execute(row, {"unit": "ssh"}, config=sites.remote("lab", remote), path=path)
    assert [argv[5] for argv in runner.calls] == ["east-one", "west-one"]


def test_a_bad_node_map_of_one_remote_does_not_disable_a_good_one(remote_registry):
    token = remote_registry["token"]
    with remote_registry["registry"].open("a") as f:
        f.write(f'\n[sites.lab.bad]\nproduct="pve"\nbase_url="https://bad.invalid"\ntoken_path="{token}"\n'
                '[sites.lab.bad.nodes]\npve1="-oProxyCommand=id"\n')
    sites._parse.cache_clear()
    assert dict(sites.remote("lab", "east").nodes)["pve1"] == "east-one"
    with pytest.raises(ProximoError, match="safe SSH destination"):
        sites.remote("lab", "bad")


def test_mapped_node_diagnosis_builds_its_shell_probes_for_the_route_of_the_remote(
        remote_registry, monkeypatch):

    fixture = json.loads((Path(__file__).parent.parent / "data" / "diagnose-pve.json").read_text())
    _enable_lanes(monkeypatch)

    class Api:
        def call(self, method, path, params=None):
            if path.endswith("/status"):
                return fixture["node_status"]
            if path.endswith("/storage"):
                return fixture["node_storage"]
            if path.endswith("/tasks"):
                return fixture["node_tasks"]
            raise AssertionError(path)

    monkeypatch.setattr(engine, "_client", lambda *a, **k: Api())

    class Runner:
        def __init__(self):
            self.calls = []

        def __call__(self, argv, timeout):
            self.calls.append(argv)
            marker = re.search(r"proximo-ran-([0-9a-f]{32})", argv[-1]).group(1)
            return 0, "", f"proximo-ran-{marker}\n"

    runner = Runner()
    monkeypatch.setattr(pct, "_run", runner)
    out = diagnose.run("pve", "/nodes/pve1", config=sites.remote("lab", "east"))
    assert out["incomplete"] is False and len(runner.calls) == 7
    assert all(argv[5] == "east-one" for argv in runner.calls)


def test_mapped_lxc_diagnosis_resolves_its_concrete_shell_probe(remote_registry, monkeypatch):
    monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1")
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", "*")
    config = sites.remote("lab", "east")
    subject = diagnose.subjects()["pve:GET /nodes/{node}/lxc/{vmid}"]
    closed = diagnose._closed_lanes("pve", subject, {"node": "pve1", "vmid": "101"}, config, None)
    assert closed == {}


@pytest.mark.parametrize("fields", [
    {"nodes": "bad"}, {"nodes": {"bad node": "east"}}, {"nodes": {"pve1": "-oProxyCommand=id"}},
    {"nodes": {"pve1": "east;id"}},
])
def test_malformed_node_maps_fail_closed_without_echoing_values(remote_registry, fields):
    token = remote_registry["token"]
    text = f'[sites.lab.bad]\nproduct="pve"\nbase_url="https://bad.invalid"\ntoken_path="{token}"\n'
    if isinstance(fields["nodes"], dict):
        node, destination = next(iter(fields["nodes"].items()))
        text += f'[sites.lab.bad.nodes]\n{json.dumps(node)}={json.dumps(destination)}\n'
    else:
        text += 'nodes="bad"\n'
    remote_registry["registry"].write_text(text)
    with pytest.raises(ProximoError) as ei:
        sites.remote("lab", "bad")
    assert not any(secret in str(ei.value) for secret in ("bad node", "ProxyCommand", "east;id"))


def test_a_remote_is_armed_by_its_own_pair_only(remote_registry, monkeypatch):
    """`east` is armed while its own `arm_source` has the bytes of its served token. When that field
    names a different file, `east` is not armed, also when a second remote of the same file is armed."""
    token = remote_registry["token"]
    write_token = remote_registry["tmp"] / "east.arm"
    readonly = remote_registry["tmp"] / "east.readonly"
    write_token.write_text(token.read_text())
    readonly.write_text("u@pam!r=22222222-2222-2222-2222-222222222222")
    for f in (write_token, readonly):
        f.chmod(0o600)
    reg = remote_registry["registry"]
    reg.write_text(reg.read_text().replace(
        "[sites.lab.east.nodes]", f'arm_source="{write_token}"\nreadonly_source="{readonly}"\n[sites.lab.east.nodes]'))
    sites._parse.cache_clear()
    assert arm.arm_state(sites.remote("lab", "east")).armed
    reg.write_text(reg.read_text().replace(f'arm_source="{write_token}"', 'arm_source="/missing/east-arm"')
                   + f'\n[sites.lab.west]\nproduct="pve"\nbase_url="https://west.invalid:8006/api2/json"\n'
                     f'token_path="{token}"\narm_source="{write_token}"\nreadonly_source="{readonly}"\n')
    sites._parse.cache_clear()
    assert arm.arm_state(sites.remote("lab", "west")).armed          # the control
    assert not arm.arm_state(sites.remote("lab", "east")).armed


def test_nodes_are_rejected_for_a_remote_that_is_not_pve(remote_registry):
    token = remote_registry["token"]
    remote_registry["registry"].write_text(f'[sites.lab.backup]\nproduct="pbs"\nbase_url="https://pbs.invalid"\n'
                                           f'token_path="{token}"\n[sites.lab.backup.nodes]\npbs1="pbs"\n')
    with pytest.raises(ProximoError, match="only for pve"):
        sites.remote("lab", "backup")


def test_product_keeps_an_immutable_copy_of_node_routes(remote_registry):
    fields = {"product": "pve", "base_url": "https://copy.invalid", "token_path": str(remote_registry["token"]),
              "nodes": {"pve1": "copy-one"}}
    config = wire.remote("lab", "copy", fields)
    fields["nodes"]["pve1"] = "changed"
    assert config.nodes == (("pve1", "copy-one"),)
