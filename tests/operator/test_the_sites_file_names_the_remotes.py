"""Sites: one Proximo, the remotes that the sites file names.

A site is a place. It holds remotes: any number, of any product. `PROXIMO_SITES` names the
file, and each table of it is one remote (`proximo.operator.sites`). A call names the site and
the remote. These tests hold the rules of that:

- A name that is left out is filled in only when there is one possible value. In each other case
  the call is refused and nothing connects. Proximo never chooses a remote for the caller.
- A tool offers `site` and `remote` only where the file gives a choice.
- The call connects to the URL of that remote and to nothing else. Each ledger row of the
  call carries its site and its name.
- The arm pair of that remote decides a change. The pair of a different remote does
  not, and no variable of the environment does.
- A wrong name is refused, and the refusal does not give the names that exist.
- A door does not start with no sites file. A variable that held a field of a remote is
  refused when it is still set.
"""
from __future__ import annotations

import asyncio
import json
import os

import pytest

from conftest import McpRefused, mcp_call, mcp_tools
from proximo.core import engine
from proximo.core import tools as core_tools
from proximo.doors import shell as shell
from proximo.doors.mcp import server as door
from proximo.errors import ProximoError
from proximo.operator import settings, sites
from proximo.vendor import arm

MAIN_URL = "https://home-main.invalid:8006/api2/json"
LAB_URL = "https://home-lab.invalid:8006/api2/json"
EDGE_URL = "https://edge-main.invalid:8006/api2/json"
PBS_URL = "https://home-backup.invalid:8007"


@pytest.fixture
def places(estate, monkeypatch, tmp_path):
    """Two sites. `home` has two pve remotes (`main`, `lab`) and one pbs (`backup`). `edge` has
    one pve (`main`). A recorder stands where the wire client is built, so a test sees the URL
    that each call connected to."""
    for var in list(os.environ):
        if var.startswith("PROXIMO_") and var not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES"):
            monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    estate.write({
        "home": {"main": {**estate.fields("pve"), "base_url": MAIN_URL, "default_node": "pve1",
                          "token_path": estate.secret("main.tok")},
                 "lab": {**estate.fields("pve"), "base_url": LAB_URL, "token_path": estate.secret("lab.tok")},
                 "backup": {**estate.fields("pbs"), "base_url": PBS_URL}},
        "edge": {"main": {**estate.fields("pve"), "base_url": EDGE_URL, "token_path": estate.secret("edge.tok")}},
    })
    dialed: list[tuple[str, str, str]] = []

    class Recorder:
        def __init__(self, config):
            self.config = config

        def call(self, method, path, params=None):
            dialed.append((self.config.base_url, method, path))
            return [{"node": "n1", "status": "online", "type": "node"}]

    monkeypatch.setattr(engine, "_client", lambda product, config: Recorder(config))
    return {"dialed": dialed, "tmp": tmp_path, "estate": estate}


def _rows(tmp):
    log = tmp / "audit.log"
    return [json.loads(x) for x in log.read_text().splitlines() if x.strip()] if log.exists() else []


def _run(name, arguments):
    return core_tools.run(name, arguments, estate=sites.estate())


# --- which remote a call means ----------------------------------------------------------

def test_the_names_give_the_remote(places):
    config = sites.remote("home", "lab")
    assert (config.site, config.name, config.product, config.base_url) == ("home", "lab", "pve", LAB_URL)
    assert sites.estate() == {"home": {"main": "pve", "lab": "pve", "backup": "pbs"}, "edge": {"main": "pve"}}


def test_with_one_remote_a_call_names_nothing(places):
    places["estate"].one("pve", base_url=MAIN_URL)
    config = sites.remote(None, None)
    assert (config.site, config.name, config.base_url) == ("lab", "pve", MAIN_URL)
    _run("proximo_read", {"path": "/nodes"})
    assert [d[0] for d in places["dialed"]] == [MAIN_URL]


def test_a_site_with_one_remote_needs_only_the_site(places):
    assert sites.remote("edge", None).base_url == EDGE_URL
    _run("proximo_read", {"site": "edge", "path": "/nodes"})
    assert [d[0] for d in places["dialed"]] == [EDGE_URL]


def test_a_missing_site_is_refused_and_nothing_connects(places):
    """Two sites, and the call names none. Proximo must not choose one."""
    with pytest.raises(ProximoError, match="more than one site: give `site`"):
        sites.remote(None, "main")
    with pytest.raises(core_tools.ToolRefusal, match="proximo_read needs: site"):
        _run("proximo_read", {"path": "/nodes"})
    with pytest.raises(core_tools.ToolRefusal, match="proximo_call needs: site"):
        _run("proximo_call", {"method": "DELETE", "path": "/nodes/n1/qemu/1", "confirm": True})
    assert places["dialed"] == []


def test_a_missing_remote_is_refused_and_nothing_connects(places):
    """`home` has three remotes, and the call names none of them."""
    with pytest.raises(ProximoError, match="site home has more than one remote: give `remote`"):
        _run("proximo_read", {"site": "home", "path": "/nodes"})
    with pytest.raises(ProximoError, match="give `remote`"):
        _run("proximo_call", {"site": "home", "method": "DELETE", "path": "/nodes/n1/qemu/1", "confirm": True})
    assert places["dialed"] == []


@pytest.mark.parametrize("site,name,said", [
    ("nope", "main", "unknown site 'nope'"),
    ("home", "nope", "unknown remote 'nope' at site home"),
])
def test_a_wrong_name_is_refused_and_the_refusal_gives_no_name_that_exists(places, site, name, said):
    with pytest.raises(ProximoError) as ei:
        sites.remote(site, name)
    text = str(ei.value)
    assert said in text
    assert not any(real in text for real in ("lab", "backup", "edge"))


def test_a_name_that_is_not_a_string_or_is_empty_is_refused(places):
    for bad in ("", "  "):
        with pytest.raises(ProximoError, match="site must be the name of a site"):
            sites.remote(bad, "main")
    with pytest.raises(core_tools.ToolRefusal, match="site must be a string"):
        _run("proximo_read", {"site": 5, "remote": "main", "path": "/nodes"})


def test_a_secret_that_other_users_can_read_is_refused_and_its_path_is_not_said(places):
    """A network caller can read the text of a ProximoError. The refusal says the fix and not
    the place of the file."""
    path = sites.load()["home"]["lab"]["token_path"]
    os.chmod(path, 0o644)
    with pytest.raises(ProximoError) as ei:
        sites.remote("home", "lab")
    assert "other users on this machine can read" in str(ei.value)
    assert path not in str(ei.value)


def test_two_names_for_one_url_share_the_tightest_limit(places):
    """A second name for one URL is not a second budget."""
    e = places["estate"]
    e.write({"home": {"main": {**e.fields("pve"), "base_url": MAIN_URL, "rate_max": 5, "rate_window": 60},
                      "alias": {**e.fields("pve"), "base_url": MAIN_URL + "/"}}})
    config = sites.remote("home", "alias")
    assert (config.rate_max, config.rate_window) == (5, 60)


# --- the file -----------------------------------------------------------------------------------

@pytest.mark.parametrize("text,said", [
    ("", "one table for each remote"),
    ('[sites.home]\n', "site 'home' needs one table for each remote"),
    ('[sites.home.main]\nbase_url = "https://x"\n', "remote home/main needs `product`"),
    ('[sites.home.main]\nproduct = "esx"\n', "remote home/main needs `product`"),
    ('[sites.Home.main]\nproduct = "pve"\n', "the name of a site is 1 to 63 characters"),
    ('[sites.home."a b"]\nproduct = "pve"\n', "the name of a remote is 1 to 63 characters"),
])
def test_a_file_that_is_wrong_is_refused_when_it_is_loaded(places, text, said):
    places["estate"].write_text(text)
    with pytest.raises(ProximoError) as ei:
        sites.load()
    assert said in str(ei.value)


@pytest.mark.parametrize("more,said", [
    ({"base_url": None}, "remote home/lab lacks base_url"),
    ({"nodes": {"pve1": "-oProxyCommand=id"}}, "must be a safe SSH destination"),
])
def test_a_value_that_is_wrong_stops_its_remote_and_no_other(places, more, said):
    """That remote cannot be used. Each other remote of the file still works."""
    e = places["estate"]
    tables = {s: {n: dict(f) for n, f in i.items()} for s, i in e.tables.items()}
    tables["home"]["lab"] = {k: v for k, v in {**tables["home"]["lab"], **more}.items() if v is not None}
    e.write(tables)
    with pytest.raises(ProximoError) as ei:
        sites.remote("home", "lab")
    assert said in str(ei.value)
    with pytest.raises(ProximoError):
        _run("proximo_read", {"site": "home", "remote": "lab", "path": "/nodes"})
    assert places["dialed"] == []
    assert sites.remote("home", "main").base_url == MAIN_URL
    assert any(said in p for p in sites.problems())


@pytest.mark.parametrize("where,more,said", [
    ("lab", {"forbit": "pve:DELETE"}, "remote home/lab has a field that Proximo does not read: forbit"),
    ("lab", {"rate_mx": 5}, "a field that Proximo does not read: rate_mx"),
    ("lab", {"credential_path": "/x"}, "`credential_path` is only for pmg, and this is pve"),
    ("backup", {"default_node": "n"}, "`default_node` is only for pve, and this is pbs"),
])
def test_a_field_name_that_is_wrong_refuses_the_whole_file(places, where, more, said):
    """A wrong name for `forbid` or `rate_max` is the dangerous case: Proximo would ignore the field,
    and the limit that the operator wrote would not apply. So no remote of the file can be
    used, a door does not start, and the refusal names the table and the field."""
    places["estate"].change(where, site="home", **more)
    for call in (sites.load, lambda: sites.remote("edge", "main"), door.build_server,
                 lambda: _run("proximo_read", {"site": "edge", "path": "/nodes"})):
        with pytest.raises(ProximoError) as ei:
            call()
        assert said in str(ei.value)
    assert places["dialed"] == []


def test_a_door_that_starts_says_each_remote_that_cannot_be_used(places, capsys):
    from proximo.doors.start import say_unusable
    places["estate"].change("lab", site="home", nodes={"pve1": "-oProxyCommand=id"})
    say_unusable("proximo-test")
    said = capsys.readouterr().err
    assert "proximo-test: remote home/lab: each value of `nodes` must be a safe SSH destination" in said


def test_the_installer_table_starts_a_door_and_no_call_sends_a_request(estate, monkeypatch, tmp_path):
    """The container installer writes one table with a token file that does not exist yet. The door
    starts and gives its tools. A call fails when it reads the token file, before a request is sent.
    The wire client is the real one here: only its `send` is replaced."""
    import httpx
    sent = []
    monkeypatch.setattr(httpx.Client, "send", lambda self, request, **k: sent.append(str(request.url)))
    estate.write({"home": {"main": {"product": "pve", "base_url": "https://pve.example.com:8006/api2/json",
                                    "token_path": str(tmp_path / "absent-token")}}})
    server = door.build_server()
    assert len(asyncio.run(mcp_tools(server))) == 6
    with pytest.raises(McpRefused, match="tool 'proximo_read' failed: remote home/main cannot be called: "
                                         "the file of its secret is not there"):
        asyncio.run(mcp_call("proximo_read", {"path": "/nodes"}, server=server))
    assert sent == []


@pytest.mark.parametrize("shape", ["directory", "not-text", "missing"])
def test_a_file_that_cannot_be_read_is_a_refusal_and_its_path_is_not_said(places, shape, monkeypatch):
    """A directory, bytes that are not text or no file: a refusal, not a traceback with the path in it. The
    shell door exits 3."""
    bad = places["tmp"] / "sites.toml"
    if shape == "directory":
        bad.mkdir()
    elif shape == "not-text":
        bad.write_bytes(b"\xff\xfe\x00bad")
    monkeypatch.setenv("PROXIMO_SITES", str(bad))
    with pytest.raises(ProximoError) as ei:
        sites.remote("home", "main")
    assert str(bad) not in str(ei.value)
    assert shell.main(["GET", "/nodes", "--site", "home", "--remote", "main"]) == shell.EXIT_USAGE


# --- the calls ----------------------------------------------------------------------------------

def test_a_read_connects_to_its_remote_and_the_row_names_it(places):
    core_tools.read(sites.remote("home", "lab"), "/nodes")
    core_tools.read(sites.remote("edge", "main"), "/nodes")
    assert [d[0] for d in places["dialed"]] == [LAB_URL, EDGE_URL]
    reads = [r for r in _rows(places["tmp"]) if r["action"] == "execute"]
    assert (reads[0]["site"], reads[0]["remote"]) == ("home", "lab")
    assert (reads[-1]["site"], reads[-1]["remote"]) == ("edge", "main")


def _arm(places, name="main"):
    """Arm `home/<name>` for real: its served token has the same bytes as its arm source."""
    e = places["estate"]
    served = sites.load()["home"][name]["token_path"]
    armed = e.secret(f"{name}.arm", open(served).read())
    readonly = e.secret(f"{name}.ro", "u@pam!ro=11111111-1111-1111-1111-111111111111\n")
    e.change(name, site="home", arm_source=armed, readonly_source=readonly)
    assert arm.arm_state(sites.remote("home", name)).armed, "the control: this remote must read ARMED"
    return armed


def test_a_change_is_judged_by_the_arm_pair_of_its_own_remote(places):
    """`home/main` is armed. That says nothing of `home/lab`: it has no arm pair, so it is not
    armed, and nothing connects."""
    _arm(places, "main")
    with pytest.raises(ProximoError, match="not armed"):
        core_tools.call(sites.remote("home", "lab"), "DELETE", "/nodes/n1/qemu/1", confirm=True)
    assert places["dialed"] == []
    last = _rows(places["tmp"])[-1]
    assert (last["site"], last["remote"], last["outcome"]) == ("home", "lab", "refused")


def test_a_variable_that_held_an_arm_source_arms_nothing(places, monkeypatch):
    """No variable arms a remote. Here `PROXIMO_ARM_SOURCE` names a file with the bytes of the
    served token of `home/lab`. `home/lab` is not armed, and each change is refused while the variable is set."""
    served = sites.load()["home"]["lab"]["token_path"]
    stale = places["estate"].secret("stale.arm", open(served).read())
    monkeypatch.setenv("PROXIMO_ARM_SOURCE", stale)
    state = arm.arm_state(sites.remote("home", "lab"))
    assert not state.armed and state.reason == arm.NO_PATTERN
    refusal = settings.retired_refusal()
    assert refusal is not None and "PROXIMO_ARM_SOURCE is set" in refusal.reason and "`arm_source`" in refusal.reason
    _arm(places, "main")
    with pytest.raises(ProximoError, match="PROXIMO_ARM_SOURCE is set"):
        core_tools.call(sites.remote("home", "main"), "DELETE", "/nodes/n1/qemu/1", confirm=True)
    assert places["dialed"] == []


@pytest.mark.parametrize("var,field", [
    ("PROXIMO_API_BASE_URL", "base_url"), ("PROXIMO_TOKEN_PATH", "token_path"),
    ("PROXIMO_READONLY_SOURCE", "readonly_source"), ("PROXIMO_FINGERPRINT", "fingerprint"),
    ("PROXIMO_SSH_TARGET", "nodes"), ("PROXIMO_NODE", "default_node"),
    ("PROXIMO_PBS_BASE_URL", "base_url"), ("PROXIMO_PMG_CREDENTIAL_PATH", "credential_path"),
    ("PROXIMO_PDM_ARM_SOURCE", "arm_source"),
])
def test_a_removed_variable_that_is_still_set_stops_a_door_at_its_start(places, monkeypatch, capsys, var, field):
    """An operator who set a base URL, a certificate pin or an arm source in a variable expects it to
    apply. Proximo does not read it, so it says so and does not start. It is never ignored."""
    from proximo.doors.start import refuse_surfaces
    assert refuse_surfaces("proximo-test") is False
    monkeypatch.setenv(var, "x")
    assert refuse_surfaces("proximo-test") is True
    said = capsys.readouterr().err
    assert f"{var} is set" in said and f"`{field}`" in said and "PROXIMO_SITES" in said


def test_the_variable_of_the_file_of_remotes_is_refused_also(places, monkeypatch):
    monkeypatch.setenv("PROXIMO_TARGETS", "/etc/proximo/targets.toml")
    refusal = settings.retired_refusal()
    assert refusal is not None and "PROXIMO_TARGETS is set" in refusal.reason and "PROXIMO_SITES" in refusal.reason


def test_a_variable_that_is_set_to_nothing_is_not_refused(places, monkeypatch):
    monkeypatch.setenv("PROXIMO_API_BASE_URL", "  ")
    monkeypatch.setenv("PROXIMO_PBS_", "x")          # a prefix and no name: not a field of a remote
    assert settings.retired_refusal() is None


def test_the_default_node_is_a_field_of_one_remote(places):
    """`home/main` has `default_node`. A path with `{node}` gets it there, and only there."""
    core_tools.read(sites.remote("home", "main"), "/nodes/{node}/status")
    assert places["dialed"] == [(MAIN_URL, "GET", "/nodes/pve1/status")]
    with pytest.raises(ProximoError):
        core_tools.read(sites.remote("home", "lab"), "/nodes/{node}/status")
    assert len(places["dialed"]) == 1


# --- the doors ----------------------------------------------------------------------------------

def _published(server):
    return {tool["name"]: tool["inputSchema"] for tool in asyncio.run(mcp_tools(server))}


def test_the_mcp_door_offers_site_and_remote_where_the_file_gives_a_choice(places):
    schema = _published(door.build_server())
    routed = {n for n, s in schema.items() if "site" in s["properties"]}
    assert routed == {"proximo_plan", "proximo_read", "proximo_call"}
    for name in routed:
        assert list(schema[name]["properties"])[:2] == ["site", "remote"]
        assert "site" in schema[name]["required"] and "remote" not in schema[name]["required"]
        assert "enum" not in schema[name]["properties"]["site"]            # the names are not published
        assert "plane" not in schema[name]["properties"] and "product" not in schema[name]["properties"]
    assert schema["proximo_find"]["properties"]["product"]["enum"] == ["pve", "pbs"]


def test_the_mcp_door_runs_the_call_on_the_remote_named(places):
    server = door.build_server()
    asyncio.run(mcp_call("proximo_read", {"site": "home", "remote": "lab", "path": "/nodes"}, server=server))
    asyncio.run(mcp_call("proximo_read", {"site": "edge", "path": "/nodes"}, server=server))
    assert [d[0] for d in places["dialed"]] == [LAB_URL, EDGE_URL]


def test_the_mcp_door_refuses_a_call_that_names_no_site(places):
    server = door.build_server()
    with pytest.raises(McpRefused, match="^proximo_read needs: site$"):
        asyncio.run(mcp_call("proximo_read", {"path": "/nodes"}, server=server))
    with pytest.raises(McpRefused, match="give `remote`"):
        asyncio.run(mcp_call("proximo_read", {"site": "home", "path": "/nodes"}, server=server))
    assert places["dialed"] == []


def test_with_one_remote_the_door_offers_no_selector(places):
    """A Proximo with one remote pays nothing for an argument with one possible value."""
    places["estate"].one("pve", base_url=MAIN_URL)
    schema = _published(door.build_server())
    for name, s in schema.items():
        assert not {"site", "remote", "product", "plane"} & set(s["properties"]), name


def test_one_site_with_two_remotes_offers_the_remote_and_requires_it(places):
    e = places["estate"]
    e.write({"home": {"main": {**e.fields("pve"), "base_url": MAIN_URL},
                      "lab": {**e.fields("pve"), "base_url": LAB_URL}}})
    schema = _published(door.build_server())
    assert "site" not in schema["proximo_read"]["properties"]
    assert schema["proximo_read"]["required"] == ["remote", "path"]
    assert "product" not in schema["proximo_find"]["properties"]            # one product: no choice


@pytest.mark.parametrize("how", ["no-file", "missing-file"])
def test_a_door_does_not_start_with_no_sites_file(places, monkeypatch, how):
    if how == "no-file":
        places["estate"].none()
    else:
        monkeypatch.setenv("PROXIMO_SITES", str(places["tmp"] / "missing.toml"))
    with pytest.raises(ProximoError) as ei:
        door.build_server()
    assert "PROXIMO_SITES" in str(ei.value) and str(places["tmp"]) not in str(ei.value)


def test_the_shell_door_takes_site_and_remote(places, capsys):
    assert shell.main(["GET", "/nodes", "--site", "home", "--remote", "lab"]) == shell.EXIT_OK
    assert places["dialed"][-1][0] == LAB_URL
    assert shell.main(["GET", "/nodes", "--site", "edge"]) == shell.EXIT_OK
    assert places["dialed"][-1][0] == EDGE_URL
    capsys.readouterr()
    assert shell.main(["GET", "/nodes", "--site", "nope"]) == shell.EXIT_USAGE
    assert "unknown site 'nope'" in capsys.readouterr().err
    assert shell.main(["GET", "/nodes"]) == shell.EXIT_USAGE
    assert "more than one site" in capsys.readouterr().err
    assert len(places["dialed"]) == 2


@pytest.mark.parametrize("one", [True, False], ids=["one-remote", "two-sites"])
def test_an_argument_that_a_tool_does_not_declare_is_refused_and_nothing_connects(places, one):
    """If a tool that does not offer `site` dropped it from a call, the call would run on a
    different remote. Each tool refuses an argument that it does not declare, also one with
    a wrong spelling."""
    if one:
        places["estate"].one("pve", base_url=MAIN_URL)
        bad = {"site": "edge", "path": "/nodes"}
    else:
        bad = {"site": "home", "instalation": "lab", "path": "/nodes"}
    server = door.build_server()
    with pytest.raises(McpRefused, match="^proximo_read takes no argument named"):
        asyncio.run(mcp_call("proximo_read", bad, server=server))
    with pytest.raises(core_tools.ToolRefusal, match="takes no argument named"):
        _run("proximo_read", bad)
    assert places["dialed"] == []


def test_the_product_argument_of_plan_read_and_call_is_gone(places):
    """The remote has one product. A call that gives a product is refused, and nothing connects."""
    for old in ("plane", "product"):
        with pytest.raises(core_tools.ToolRefusal, match="takes no argument named"):
            _run("proximo_read", {"site": "edge", old: "pve", "path": "/nodes"})
    assert places["dialed"] == []


def test_the_rest_door_answers_an_undeclared_argument_with_a_400(places):
    """The same refusal through the dispatch that the doors share: an error of the caller, 400."""
    from proximo.doors import dispatch
    places["estate"].one("pve", base_url=MAIN_URL)
    with pytest.raises(dispatch.DispatchError) as ei:
        asyncio.run(dispatch.call("proximo_read", {"site": "edge", "path": "/nodes"}, estate=sites.estate()))
    assert ei.value.status == 400
    assert places["dialed"] == []


def test_a_sites_file_that_changed_after_the_door_started_is_refused(places):
    """The door published arguments for the estate that it read at its start. A second remote
    at `edge` makes `remote` necessary there, and the door does not offer it for that site
    as required. The call is refused, and the refusal says what to do."""
    started = sites.estate()
    server = door.build_server()
    e = places["estate"]
    tables = {s: dict(i) for s, i in e.tables.items()}
    tables["edge"]["second"] = {**e.fields("pve"), "base_url": LAB_URL}
    e.write(tables)
    with pytest.raises(ProximoError, match="the sites file changed after this door started"):
        core_tools.run("proximo_read", {"site": "edge", "path": "/nodes"}, estate=started)
    with pytest.raises(McpRefused, match="the sites file changed after this door started"):
        asyncio.run(mcp_call("proximo_read", {"site": "edge", "path": "/nodes"}, server=server))
    assert places["dialed"] == []


def test_a_field_that_changes_is_read_with_no_new_start(places):
    """Only the names are fixed at the start of a door. A different token file or arm source of an
    remote applies on the next call."""
    started = sites.estate()
    places["estate"].change("lab", site="home", base_url=EDGE_URL)
    core_tools.run("proximo_read", {"site": "home", "remote": "lab", "path": "/nodes"}, estate=started)
    assert [d[0] for d in places["dialed"]] == [EDGE_URL]


# --- find ---------------------------------------------------------------------------------------

def test_find_gives_only_paths_of_a_product_that_the_estate_has(places):
    """The estate has pve and pbs. A path of pmg or pdm is a path that no call here can run."""
    out = _run("proximo_find", {"query": "list users", "limit": 50})
    assert out["matches"] and {m["product"] for m in out["matches"]} <= {"pve", "pbs"}
    only_pbs = _run("proximo_find", {"query": "list datastores", "product": "pbs"})
    assert only_pbs["matches"] and {m["product"] for m in only_pbs["matches"]} == {"pbs"}
    with pytest.raises(core_tools.ToolRefusal, match="product must be one of: pve, pbs"):
        _run("proximo_find", {"query": "list users", "product": "pmg"})
    with pytest.raises(ProximoError, match="unknown product"):
        core_tools.find("list users", product="pmg", estate=sites.estate())


def test_find_with_no_estate_searches_each_product(places):
    out = core_tools.find("list users", limit=50)
    assert {m["product"] for m in out["matches"]} == {"pve", "pbs", "pmg", "pdm"}


# --- the shell lanes ------------------------------------------------------------------------------

@pytest.mark.parametrize("lane,path,env", [
    ("node", "/nodes/n1", {"PROXIMO_ENABLE_NODE_SHELL": "1"}),
    ("shell", "/nodes/n1/lxc/101", {"PROXIMO_ENABLE_EXEC": "1", "PROXIMO_CT_ALLOWLIST": "*"}),
])
def test_a_diagnosis_on_a_remote_with_no_ssh_destination_connects_to_no_shell(places, monkeypatch, lane,
                                                                                    path, env):
    """With a shell lane on, the probes of a remote that names no SSH destination for the
    node must not run over SSH at all. The answer names the lane as closed."""
    from proximo.vendor import pct
    for k, v in env.items():
        monkeypatch.setenv(k, v)
    dialed_ssh = []
    monkeypatch.setattr(pct, "_run", lambda *a, **k: dialed_ssh.append(a) or (0, "", ""))
    out = core_tools.read(sites.remote("home", "lab"), path, diagnose=True)
    assert dialed_ssh == []
    assert out["incomplete"] is True and "home/lab" in out["shell"]["skipped"]
    assert {d[0] for d in places["dialed"]} == {LAB_URL}
