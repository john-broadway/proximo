"""The LXC install (packaging/lxc): what it installs follows the products and the doors chosen.

The tests run the shell of the install scripts themselves, cut out by their own markers. They run it
under `set -Eeo pipefail` with an ERR trap, as the community-scripts engine does.
"""
from __future__ import annotations

import hashlib
import pathlib
import re
import shutil
import subprocess
import tomllib

import pytest

from proximo.doors import a2a, rest
from proximo.doors.mcp import http
from proximo.vendor import mint

_LXC = pathlib.Path(__file__).resolve().parents[2] / "packaging" / "lxc"
_HOST = (_LXC / "ct" / "proximo.sh").read_text()
_INSTALL = (_LXC / "install" / "proximo-install.sh").read_text()

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")


def _function(text: str, name: str) -> str:
    start = text.index(f"function {name}()")
    return text[start:text.index("\n}\n", start) + 3]


def _bash(script: str, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    head = 'set -Eeo pipefail; trap "echo ERR-TRAP-FIRED" ERR\nmsg_error() { echo "error: $*"; }\n'
    return subprocess.run(["bash", "-c", head + script], env={"PATH": "/usr/bin:/bin", **env},  # noqa: S603, S607
                          capture_output=True, text=True, stdin=subprocess.DEVNULL, check=False)


def _choose(**env: str) -> subprocess.CompletedProcess[str]:
    script = _function(_HOST, "choose_proximo") + (
        'METHOD="${METHOD:-default}"; choose_proximo\n'
        'echo "products=[$var_proximo_products] doors=[$var_proximo_doors]"\n')
    return _bash(script, env)


# --- the host part: the choice ---------------------------------------------------------------

def test_default_settings_install_pve_and_the_shell_door_only():
    out = _choose()
    assert out.returncode == 0 and "products=[pve] doors=[]" in out.stdout, out


def test_the_choice_takes_commas_or_spaces_and_each_word_once():
    out = _choose(var_proximo_products="pve,pbs pve", var_proximo_doors="rest, mcp-http")
    assert "products=[pbs pve] doors=[mcp-http rest]" in out.stdout, out


@pytest.mark.parametrize("env", [
    {"var_proximo_doors": "mcp-http;touch x"}, {"var_proximo_doors": "mcp-stdio"},
    {"var_proximo_products": "PVE"}, {"var_proximo_products": "pve/../x"},
])
def test_an_unknown_word_is_refused_before_anything_is_built(env):
    out = _choose(**env)
    assert out.returncode != 0 and "Unknown" in out.stdout and "products=" not in out.stdout, out


def test_the_host_part_asks_before_the_container_is_built():
    """The install inside the container has no terminal: the choice is made between the engine's
    menu (`start`) and `build_container`."""
    assert re.search(r"^start\nchoose_proximo\nbuild_container\n", _HOST, re.M)


# --- the container part: the package -------------------------------------------------------

def _requirement(products: str, doors: str = "") -> str:
    cut = _INSTALL[_INSTALL.index('PRODUCTS="${var_proximo_products'):_INSTALL.index("# var_proximo_version pins")]
    out = _bash(cut + 'echo "REQ=${REQUIREMENT}"\n', {"var_proximo_products": products, "var_proximo_doors": doors})
    assert out.returncode == 0, out
    return re.search(r"REQ=(\S+)", out.stdout).group(1)


@pytest.mark.parametrize("products,doors,expected", [
    ("pve", "", "proximo-pve"),
    ("pbs", "rest", "proximo-pbs[rest]"),
    ("pbs pve", "", "proximo-proxmox"),
    ("pbs pdm pmg pve", "a2a mcp-http rest", "proximo-proxmox[a2a,mcp-http,rest]"),
])
def test_one_product_installs_its_package_and_more_than_one_installs_proximo_proxmox(products, doors, expected):
    assert _requirement(products, doors) == expected


def test_the_update_installs_the_same_package_as_the_install():
    """update_script reads /etc/proximo/install and names the package by the same rule."""
    update = _function(_HOST, "update_script")
    assert "/etc/proximo/install" in update and "proximo-proxmox" in update
    assert 'package="proximo-${list[0]}"' in update
    assert re.search(r"^products=\$\{PRODUCTS\}$", _INSTALL, re.M) and re.search(r"^doors=\$\{DOORS\}$", _INSTALL, re.M)


# --- the container part: the sites file ------------------------------------------------------

def _sites(products: str) -> str:
    start = _INSTALL.index("\n{\n") + 1
    block = _INSTALL[start:_INSTALL.index("} >/etc/proximo/sites.toml", start)] + "}\n"
    out = _bash(block, {"PRODUCTS": products})
    assert out.returncode == 0, out
    return out.stdout


@pytest.mark.parametrize("products", ["pve", "pbs pve", "pbs pdm pmg pve"])
def test_the_pve_table_is_the_only_table_and_the_last(products):
    """The host part rewrites `^base_url` and adds lines at the end of the file: they must land in
    the PVE table. A table of another product is a comment until its token is in the container."""
    text = _sites(products)
    text = re.sub(r"^base_url .*", 'base_url = "https://192.0.2.1:8006/api2/json"', text, flags=re.M)
    text += 'default_node = "n1"\n'
    sites = tomllib.loads(text)["sites"]["home"]
    assert list(sites) == ["main"]
    assert sites["main"]["default_node"] == "n1" and sites["main"]["base_url"].startswith("https://192.0.2.1")
    for other in set(products.split()) - {"pve"}:
        assert f"# [sites.home.{other}]" in text


# --- the doors -------------------------------------------------------------------------------

@pytest.mark.parametrize("door,port", [("mcp-http", http._DEFAULT_PORT), ("rest", rest._DEFAULT_PORT),
                                       ("a2a", a2a._DEFAULT_PORT)])
def test_each_door_has_the_port_of_its_command_in_both_parts(door, port):
    for text in (_INSTALL, _HOST):
        assert re.search(rf"{door}\) .*port={port}\b", text), (door, port)


def test_no_door_is_on_unless_it_is_chosen():
    """The install writes, enables and starts a unit only in the loop over the chosen doors."""
    assert _INSTALL.count("systemctl enable") == 1
    loop = _INSTALL[_INSTALL.index("for door in $DOORS; do"):]
    assert "systemctl enable -q --now \"proximo-${door}\"" in loop
    assert "bearer.token" not in _INSTALL[:_INSTALL.index("for door in $DOORS; do")]


# --- the host part: the read token, driven with stand-in pvesh, pveum and pct -----------------

_STUB = """#!/bin/bash
echo "$(basename "$0") $*" >>"$LOG"
case "$(basename "$0") $1" in
  "pvesh create") [[ -n "${FAIL_CREATE:-}" ]] && exit 1; echo '{"value":"S3CR3T-0000"}' ;;
  "pvesh get") [[ -n "${FAIL_ROLE:-}" && "$2" == /access/roles/* ]] && exit 1 ;;
  "pveum acl") [[ -n "${FAIL_GRANT:-}" && "$2" == modify ]] && exit 1 ;;
  "pct push") [[ -n "${FAIL_PUSH:-}" ]] && exit 1; cp "$3" "$PUSHED" ;;
  "pct exec") [[ "$*" == *" id -"[ug]* ]] && echo 999 ;;
esac
exit 0
"""


def _token(tmp_path: pathlib.Path, **env: str) -> tuple[subprocess.CompletedProcess[str], list[str], pathlib.Path]:
    bin_ = tmp_path / "bin"
    bin_.mkdir()
    for name in ("pvesh", "pveum", "pct"):
        (bin_ / name).write_text(_STUB)
        (bin_ / name).chmod(0o755)
    log, pushed = tmp_path / "log", tmp_path / "pushed"
    script = ('msg_info() { :; }; msg_ok() { :; }; CTID=180; TMPDIR="$T"\n' + _function(_HOST, "make_read_token")
              + 'if make_read_token; then echo RESULT=ok; else echo RESULT=failed; fi\n')
    tmpdir = tmp_path / "t"
    tmpdir.mkdir()
    out = _bash(script, {"PATH": f"{bin_}:/usr/bin:/bin", "LOG": str(log), "PUSHED": str(pushed),
                         "T": str(tmpdir), **env})
    assert "ERR-TRAP-FIRED" not in out.stdout, out
    assert not list(tmpdir.iterdir()), "a copy of the secret was left on the host"
    return out, log.read_text().splitlines() if log.exists() else [], pushed


def test_the_read_token_is_read_only_and_reaches_the_container_as_the_proximo_user(tmp_path):
    out, calls, pushed = _token(tmp_path)
    assert "RESULT=ok" in out.stdout
    assert pushed.read_text() == "proximo@pve!ct180-read=S3CR3T-0000"
    assert "pveum acl modify / --tokens proximo@pve!ct180-read --roles PVEAuditor" in calls
    assert "pveum acl modify / --users proximo@pve --roles PVEAuditor" in calls
    assert not any("Administrator" in c or "Admin " in c for c in calls)
    push = next(c for c in calls if c.startswith("pct push"))
    assert " /etc/proximo/pve-read.token " in push and "--perms 0600" in push and "--user 999 --group 999" in push
    assert any("/var/lib/proximo/pve.served" in c and "install -m 600 -o proximo -g proximo" in c for c in calls)
    # The secret is never an argument of any command.
    assert not any("S3CR3T" in c for c in calls)


def test_a_failed_push_removes_the_grant_and_the_token(tmp_path):
    out, calls, pushed = _token(tmp_path, FAIL_PUSH="1")
    assert "RESULT=failed" in out.stdout and not pushed.exists()
    assert calls[-2:] == ["pveum acl delete / --tokens proximo@pve!ct180-read --roles PVEAuditor",
                          "pvesh delete /access/users/proximo@pve/token/ct180-read"]


def test_a_failed_create_leaves_no_token(tmp_path):
    out, calls, _ = _token(tmp_path, FAIL_CREATE="1")
    assert "RESULT=failed" in out.stdout
    assert calls[-1] == "pvesh delete /access/users/proximo@pve/token/ct180-read"
    assert not any(c.startswith("pveum acl modify") for c in calls)


@pytest.mark.parametrize("env", [{"var_proximo_token": "no"}, {"var_proximo_products": "pbs"}])
def test_no_token_is_made_when_it_is_not_wanted_or_pve_is_not_chosen(tmp_path, env):
    out, calls, _ = _token(tmp_path, **env)
    assert "RESULT=ok" in out.stdout and calls == []


# --- the host part: the write token, which stays on the host ----------------------------------

def _write_token(tmp_path: pathlib.Path,
                 **env: str) -> tuple[subprocess.CompletedProcess[str], list[str], pathlib.Path]:
    bin_ = tmp_path / "bin"
    bin_.mkdir(parents=True)
    for name in ("pvesh", "pveum", "pct"):
        (bin_ / name).write_text(_STUB)
        (bin_ / name).chmod(0o755)
    log, home = tmp_path / "log", tmp_path / "home"
    home.mkdir(exist_ok=True)
    script = ('msg_info() { :; }; msg_ok() { :; }; CTID=180\n' + _function(_HOST, "make_write_token")
              + 'if make_write_token; then echo RESULT=ok; else echo RESULT=failed; fi\n'
              + 'echo "WRITE_MADE=$WRITE_MADE"\n')
    out = _bash(script, {"PATH": f"{bin_}:/usr/bin:/bin", "LOG": str(log), "HOME": str(home),
                         "var_proximo_write": "/", "var_proximo_write_role": "PVEVMAdmin", **env})
    assert "ERR-TRAP-FIRED" not in out.stdout, out
    calls = log.read_text().splitlines() if log.exists() else []
    return out, calls, home / ".config" / "proximo" / "pve-ct180-write.token"


def test_the_write_token_stays_on_the_host_and_the_container_gets_its_sha256(tmp_path):
    out, calls, file = _write_token(tmp_path)
    assert "RESULT=ok" in out.stdout, out
    token = "proximo@pve!ct180-write=S3CR3T-0000"
    assert file.read_text() == token and oct(file.stat().st_mode & 0o777) == "0o600"
    digest = hashlib.sha256(token.encode()).hexdigest()
    line = f"echo 'arm_sha256      = \"{digest}\"' >>/etc/proximo/sites.toml"
    assert f"pct exec 180 -- sh -c {line}" in calls, calls
    assert not any(c.startswith("pct push") for c in calls)       # the token never goes into the container
    create = [c for c in calls if c.startswith("pvesh create /access/users/proximo@pve/token/ct180-write ")]
    # The token is made expired: only an arm gives it a life at PVE.
    assert len(create) == 1
    assert re.fullmatch(r".* --privsep 1 --expire [1-9][0-9]{9} --output-format json", create[0]), create
    for who in ("--tokens proximo@pve!ct180-write", "--users proximo@pve"):
        assert f"pveum acl modify / {who} --roles PVEVMAdmin" in calls
        assert f"pveum acl modify / {who} --roles PVEAuditor" in calls
    assert not any("S3CR3T" in c for c in calls)                  # the secret is never an argument


@pytest.mark.parametrize(("scope", "role"),
                         [("/", "PVEVMAdmin"), ("/pool/lab", "PVEVMUser"), ("/vms/101", "PVEVMUser")])
def test_mint_makes_the_write_token_of_a_container_as_the_install_makes_it(tmp_path, scope, role):
    """`proximo-shell mint pve --write --ct` is where a failed install sends the operator. The install
    makes the token expired, with the role that was asked for, and the steps of mint must make the same
    token. The lines that mint prints, run with the stand-in commands, are the calls of the install: the same
    role check, the same token, the same grants in order."""
    out, install, _ = _write_token(tmp_path / "install", var_proximo_write=scope, var_proximo_write_role=role)
    assert "RESULT=ok" in out.stdout, out
    recipe = mint.build_recipe("pve", write=True, scope=[scope], role=role, ct=180)
    steps = {s["key"]: s["commands"] for s in recipe["steps"]}
    bin_, log, home = tmp_path / "install" / "bin", tmp_path / "mint.log", tmp_path / "mint-home"
    home.mkdir()
    # As pasted: each line runs, and no `set -e` stops the block.
    ran = _bash("\n".join([*steps["create"], *steps["write"], *steps["grant"]]),
                {"PATH": f"{bin_}:/usr/bin:/bin", "LOG": str(log), "HOME": str(home)})
    assert ran.returncode == 0, ran

    def calls(lines: list[str]) -> list[str]:
        """The calls at PVE, without the time of the run and without the install's line into the container."""
        return [re.sub(r"--expire [0-9]{10}", "--expire NOW", c) for c in lines if not c.startswith("pct ")]
    assert calls(log.read_text().splitlines()) == calls(install)
    assert (home / ".config/proximo/pve-ct180-write.token").read_text() == "proximo@pve!ct180-write=S3CR3T-0000"


def test_the_lines_of_mint_touch_no_token_on_a_host_that_has_no_such_role(tmp_path):
    """The lines are pasted as a block, and each line of a block runs. If one line only asks for the
    role, the next lines remove the working write token of the install and make one with no grant.
    The install returns before it touches the token; so do these lines."""
    out, install, _ = _write_token(tmp_path / "install", FAIL_ROLE="1", var_proximo_write_role="NoSuchRole")
    assert "RESULT=failed" in out.stdout and install == ["pvesh get /access/roles/NoSuchRole"]
    create = next(s for s in mint.build_recipe("pve", write=True, scope=["/"], role="NoSuchRole", ct=180)["steps"]
                  if s["key"] == "create")["commands"]
    log, home = tmp_path / "mint.log", tmp_path / "mint-home"
    home.mkdir()
    ran = _bash("\n".join(create), {"PATH": f"{tmp_path / 'install' / 'bin'}:/usr/bin:/bin", "LOG": str(log),
                                    "HOME": str(home), "FAIL_ROLE": "1"})
    assert log.read_text().splitlines() == install
    assert "this host has no role NoSuchRole: no token was made" in ran.stderr
    assert not (home / ".config").exists()


def test_mint_says_what_its_audit_lines_grant_and_which_grants_the_user_keeps():
    """Two scopes and a role whose name starts with the name of the audit role. The grant step says that the
    audit role on `/` is a read of everything. The wire step names each grant of the write role that the
    user keeps. A note that is chosen by a part of the name says nothing of `PVEAuditorPlus`."""
    recipe = mint.build_recipe("pve", write=True, scope=["/pool/lab", "/vms/101"], role="PVEAuditorPlus", ct=180)
    steps = {s["key"]: s for s in recipe["steps"]}
    grants = steps["grant"]["commands"]
    assert len(grants) == len(set(grants)) == 10          # the role on 2 scopes, audit on / and on 2 scopes; each twice
    assert "PVEAuditor on / and on the scope" in steps["grant"]["title"]
    said = " ".join(steps["grant"]["notes"])
    assert "the one on `/` is a read of everything, for the token and for the user" in said
    assert "This grants the scope and nothing outside it" not in said
    kept = next(n for n in steps["wire"]["notes"] if "keeps its grant" in n)
    for scope in ("/pool/lab", "/vms/101"):
        assert f"pveum acl delete {scope} --users 'proximo@pve' --roles PVEAuditorPlus" in kept
    assert "--roles PVEAuditor;" not in kept and not kept.endswith("--roles PVEAuditor")
    # A host token (no --ct) grants the scope alone, and says so.
    host = " ".join(next(s for s in mint.build_recipe("pve", write=True, scope=["/vms/101"])["steps"]
                         if s["key"] == "grant")["notes"])
    assert "This grants the scope and nothing outside it" in host


def test_mints_lines_for_a_container_arm_and_disarm_as_the_end_of_the_install_does():
    note = " ".join(next(s for s in mint.build_recipe("pve", write=True, scope=["/"], ct=180)["steps"]
                         if s["key"] == "wire")["notes"])
    end = _HOST[_HOST.index('msg_ok "Completed Successfully!\\n"'):]
    token = "/access/users/proximo@pve/token/ct180-write"
    assert (f"pvesh set {token} --expire $(( $(date +%s) + 7200 )) && "
            "pct exec 180 -- proximo-shell arm --token-stdin < ") in note
    assert f"pct exec 180 -- proximo-shell disarm; pvesh set {token} --expire $(date +%s)" in note
    assert "--expire \\$(( \\$(date +%s) + 7200 ))" in end           # the seconds of the install, the same


def test_mint_refuses_a_life_for_the_write_token_of_a_container_and_a_role_that_a_shell_could_misread():
    with pytest.raises(ValueError, match="--expire does not go with --ct --write"):
        mint.build_recipe("pve", write=True, scope=["/"], ct=180, expire="8h")
    for bad in ("PVEVMUser; id", "$(id)", "-x", ""):
        with pytest.raises(ValueError, match="--role"):
            mint.build_recipe("pve", write=True, scope=["/"], role=bad)
    with pytest.raises(ValueError, match="--role names the PVE role of a write token"):
        mint.build_recipe("pve", role="PVEVMUser")
    assert mint.build_recipe("pve", write=True, scope=["/"], ct=180)["expire"] == "expired until armed, then 2h"


def test_the_install_sends_a_failed_write_token_to_mint_with_the_role_that_was_asked_for():
    assert ("proximo-shell mint pve --write --scope ${var_proximo_write} "
            "--role ${var_proximo_write_role:-PVEVMAdmin} --ct ${CTID}") in _HOST


def test_the_digest_is_of_the_token_without_white_space_at_its_ends():
    """Proximo compares the SHA-256 of the stripped token (`arm.token_sha256`): a newline that an editor
    adds to the host file must not change the digest the installer writes."""
    body = _function(_HOST, "make_write_token")
    assert "hashlib.sha256(sys.stdin.buffer.read().strip()).hexdigest()" in body
    assert "sha256sum" not in body


def test_a_pool_scope_also_gives_the_read_role_on_the_pool(tmp_path):
    out, calls, _ = _write_token(tmp_path, var_proximo_write="/pool/lab")
    assert "RESULT=ok" in out.stdout, out
    for who in ("--tokens proximo@pve!ct180-write", "--users proximo@pve"):
        assert f"pveum acl modify /pool/lab {who} --roles PVEVMAdmin" in calls
        assert f"pveum acl modify /pool/lab {who} --roles PVEAuditor" in calls
        assert f"pveum acl modify / {who} --roles PVEAuditor" in calls     # reads outside the pool, armed
    assert not any(c.startswith("pveum acl modify / ") and "PVEVMAdmin" in c for c in calls)


def test_no_write_token_is_made_by_default_or_without_pve(tmp_path):
    for i, env in enumerate(({"var_proximo_write": "no"}, {"var_proximo_products": "pbs"})):
        sub = tmp_path / str(i)
        sub.mkdir()
        out, calls, file = _write_token(sub, **env)
        assert "RESULT=ok" in out.stdout and calls == [] and not file.exists()


def test_a_failed_grant_removes_the_token_and_its_file(tmp_path):
    out, calls, file = _write_token(tmp_path, FAIL_GRANT="1")
    assert "RESULT=failed" in out.stdout, out
    assert not file.exists()
    assert calls[-1] == "pvesh delete /access/users/proximo@pve/token/ct180-write"
    assert not any("arm_sha256" in c for c in calls)
    # The user is shared by every container on the host: the undo never takes a grant of the user.
    assert not any(c.startswith("pveum acl delete") and "--users" in c for c in calls)
    assert "trap 'undo_write_token; trap - INT TERM; exit 130' INT TERM" in _function(_HOST, "make_write_token")


@pytest.mark.parametrize("bad", ["/vms/101", "pool", "/pool/x;rm", "/nodes/../x", "/nodes/pve1", "yes", "/pool/"])
def test_a_write_scope_of_another_shape_is_refused_before_anything_is_built(bad):
    out = _choose(var_proximo_write=bad)
    assert out.returncode != 0 and "var_proximo_write" in out.stdout and "products=" not in out.stdout, out


def test_default_settings_make_no_write_token():
    script = _function(_HOST, "choose_proximo") + 'METHOD=default; choose_proximo\necho "write=[$var_proximo_write]"\n'
    out = _bash(script, {})
    assert "write=[no]" in out.stdout, out


# --- the settings that keep a door closed ------------------------------------------------------

def test_a_bearer_token_is_private_and_the_rebind_guard_is_on():
    loop = _INSTALL[_INSTALL.index("for door in $DOORS; do"):]
    assert '(umask 077 && openssl rand -hex 32 >"/etc/proximo/${door}-bearer.token")' in loop
    allowed = re.search(r"^PROXIMO_\$\{prefix\}_ALLOWED_HOSTS=(.*)$", loop, re.M).group(1)
    assert "*" not in allowed and "0.0.0.0" not in allowed  # noqa: S104 -- a string the test refuses, not a bind


def test_no_service_starts_outside_the_loop_of_the_chosen_doors():
    before = _INSTALL[:_INSTALL.index("for door in $DOORS; do")]
    assert not re.search(r"systemctl (enable|start|restart)", before)


def test_the_checklists_answer_one_word_on_each_line():
    """Without --separate-output, whiptail answers "pve" "pbs" with the quotes."""
    chooser = _function(_HOST, "choose_proximo")
    assert chooser.count("--separate-output --checklist") == 2


def test_an_update_of_an_install_with_no_record_keeps_proximo_proxmox_and_the_mcp_door():
    update = _function(_HOST, "update_script")
    assert 'products="pve pbs pmg pdm" doors="mcp-http"' in update


def test_the_end_of_the_install_says_how_to_arm_and_how_to_disarm():
    """An operator learns at the end of the install how to turn on changes and how to turn them off:
    a login from a shell in the container, and the read token back from the host. The lines come
    after the install says it completed."""
    end = _HOST[_HOST.index('msg_ok "Completed Successfully!\\n"'):]
    assert "pct exec ${CTID} -- proximo-shell arm --user <user>@<realm>" in end   # one line, from the host
    assert "proximo-shell arm --user root@pam" not in end     # the user is narrowed, never handed root
    assert "pct exec ${CTID} -- proximo-shell disarm" in end
    assert end.index("proximo-shell arm") < end.index("proximo-shell disarm")
    block = end[end.index("Turn on changes, from a terminal") - 200:end.index("proximo-shell arm --user")]
    assert 'elif [[ " ${var_proximo_products} " == *" pve "* ]]; then' in block   # only where PVE is installed


def test_the_end_of_the_install_arms_from_the_host_when_it_made_the_write_token():
    """With a write token, the arm line pipes it from its file on this host into the container; the
    container never holds it while disarmed. The removal line takes the token, its grants and its file."""
    end = _HOST[_HOST.index('msg_ok "Completed Successfully!\\n"'):]
    assert 'if [[ " ${var_proximo_products} " == *" pve "* && "$WRITE_MADE" == yes ]]; then' in end
    # Arm gives the token two hours at PVE, then serves it; disarm takes it out, then expires it.
    assert ("pvesh set ${_token} --expire \\$(( \\$(date +%s) + 7200 )) && "
            "pct exec ${CTID} -- proximo-shell arm --token-stdin < ${WRITE_FILE}") in end
    assert "pct exec ${CTID} -- proximo-shell disarm; pvesh set ${_token} --expire \\$(date +%s)" in end
    assert "pveum acl delete / --tokens 'proximo@pve!ct${CTID}-write' --roles PVEAuditor" in end
    assert "pvesh delete /access/users/proximo@pve/token/ct${CTID}-write; shred -u ${WRITE_FILE}" in end


def test_the_proximo_user_reads_the_sites_file_and_cannot_rewrite_it():
    """The user that serves the doors must not rewrite its own remote: its URL, its arm, its rules."""
    script = (_LXC / "install" / "proximo-install.sh").read_text(encoding="utf-8")
    assert "chown root:proximo /etc/proximo/sites.toml\nchmod 640 /etc/proximo/sites.toml" in script
    assert "chown proximo:proximo /etc/proximo/sites.toml" not in script


def test_the_ledger_key_the_memory_and_the_store_are_kept_out_of_the_log_folder():
    """Each defaults to the folder of the ledger, and the installer puts the ledger in /var/log, a folder
    that is copied and shipped. The key signs the chain: it is kept in the proximo user's folder."""
    script = (_LXC / "install" / "proximo-install.sh").read_text(encoding="utf-8")
    env = dict(re.findall(r"^(PROXIMO_[A-Z_]+)=(\S+)$", script, re.M))
    assert env["PROXIMO_LEDGER_LOG"].startswith("/var/log/proximo/")
    for name in ("PROXIMO_LEDGER_KEY_PATH", "PROXIMO_MEMORY_PATH", "PROXIMO_STORE_DIR"):
        assert env[name].startswith("/var/lib/proximo/"), name


def test_the_end_of_the_install_says_the_user_keeps_the_write_role_and_how_to_remove_it():
    """The removal line takes the grants of the TOKEN. The install also grants the role to the user (a
    token can do no more than its user), and that grant stays: the user holds the role on the scope when no
    container is left. It is authority, because a login as that user holds it. The end says it, says when it
    is safe to remove, and gives the line. The line is its own line, after the removal of the token: the user
    is shared by each container."""
    end = _HOST[_HOST.index('msg_ok "Completed Successfully!\\n"'):]
    block = end[end.index('if [[ "$WRITE_MADE" == yes ]]; then\n  echo'):]
    assert "The user proximo@pve keeps ${var_proximo_write_role} on ${var_proximo_write} after that" in block
    assert "When no other container uses that role there, remove it too" in block
    # The audit grant is never offered for removal: each read token of the user needs it.
    assert ('if [[ "${var_proximo_write_role}" != PVEAuditor ]]; then'
            in block[:block.index("The user proximo@pve keeps")])
    line = "pveum acl delete ${var_proximo_write} --users 'proximo@pve' --roles ${var_proximo_write_role}"
    assert line in block
    assert block.index("shred -u ${WRITE_FILE}") < block.index(line)        # not part of the token's line
    assert "--users" not in block[:block.index("shred -u ${WRITE_FILE}")]


def _the_end_says(tmp_path, write: str, *, made: bool, file: bool, products: str = "pve") -> str:
    """The lines after `Completed Successfully!`, run by bash with the values of one install. `made` is
    what `make_write_token` left in WRITE_MADE."""
    home = tmp_path / "home"
    (home / ".config" / "proximo").mkdir(parents=True)
    if file:
        (home / ".config" / "proximo" / "pve-ct123-write.token").write_text("x")
    end = _HOST[_HOST.index('WRITE_FILE="${HOME:?}'):]
    assert "WRITE_MADE=" not in end                    # only make_write_token says that it made the token
    end = end.replace('pct exec "$CTID" -- systemctl restart', "true")
    script = (f"msg_ok() {{ :; }}\nCTID=123 IP=192.0.2.1 var_proximo_products={products} var_proximo_doors= "
              f"var_proximo_write={write} var_proximo_write_role=PVEVMUser WRITE_MADE={'yes' if made else 'no'}\n"
              + end)
    out = _bash(script, {"HOME": str(home)})
    assert out.returncode == 0 and "ERR-TRAP-FIRED" not in out.stdout, out.stdout + out.stderr
    return out.stdout


STALE = "This install made no write token."


@pytest.mark.parametrize(("write", "products"), [("no", "pve"), ("/pool/lab", "pve"), ("/", "pbs")])
def test_a_write_token_file_of_an_earlier_container_is_not_this_installs_token(tmp_path, write, products):
    """A host holds the write token file of an earlier container with the same id, and this run made no
    token: it has no scope, or it has a scope and `make_write_token` failed before it wrote the file, or
    PVE is not among the products. The end must not print `pveum acl delete no --tokens ...` or the arm
    line of a token that this container cannot arm. That line first gives the earlier token two hours at
    PVE. The end says whose the file is and gives the lines to look and to remove. It names no grant
    of the user: this run made none."""
    said = _the_end_says(tmp_path, write, made=False, file=True, products=products)
    assert "acl delete no" not in said and "arm --token-stdin" not in said and "--expire" not in said
    assert "--users" not in said and "keeps" not in said
    assert ("arm --user <user>@<realm>" in said) is (products == "pve")     # the way to arm with no write token
    assert STALE in said and "an earlier container with the id 123" in said
    assert "pveum acl list | grep 'ct123-write'" in said
    assert "pvesh delete /access/users/proximo@pve/token/ct123-write; shred -u " in said


def test_the_end_of_an_install_that_made_its_write_token_arms_from_the_host(tmp_path):
    said = _the_end_says(tmp_path, "/pool/lab", made=True, file=True)
    assert "arm --token-stdin" in said and STALE not in said
    assert "pveum acl delete /pool/lab --tokens 'proximo@pve!ct123-write' --roles PVEVMUser" in said
    assert "pveum acl delete /pool/lab --users 'proximo@pve' --roles PVEVMUser" in said


def test_the_end_of_an_install_with_no_write_token_and_no_file_names_none(tmp_path):
    for i, write in enumerate(("no", "/pool/lab")):       # the second: the token could not be made
        said = _the_end_says(tmp_path / str(i), write, made=False, file=False)
        assert "write token" not in said and "arm --token-stdin" not in said
        assert "arm --user <user>@<realm>" in said


def test_only_a_run_that_made_the_write_token_says_so(tmp_path):
    """WRITE_MADE is yes after the last step of `make_write_token` and in no other way: not with a file
    of an earlier container and a role that this host does not have, not with a scope and no PVE."""
    made, _, file = _write_token(tmp_path / "a")
    assert "RESULT=ok" in made.stdout and "WRITE_MADE=yes" in made.stdout and file.exists()

    for i, env in enumerate(({"FAIL_ROLE": "1"}, {"var_proximo_products": "pbs"}, {"var_proximo_write": "no"},
                             {"FAIL_GRANT": "1"}, {"FAIL_CREATE": "1"})):
        home = tmp_path / str(i) / "home" / ".config" / "proximo"
        home.mkdir(parents=True)
        (home / "pve-ct180-write.token").write_text("of-an-earlier-container")
        out, _, _ = _write_token(tmp_path / str(i), **env)
        assert "WRITE_MADE=no" in out.stdout, (env, out.stdout)


def test_the_install_does_not_take_the_mask_of_the_host_shell():
    """A host shell with `umask 077` gives its mask to the install in the container. With that mask,
    /opt/proximo has mode 700 of root, the install says `Completed Successfully!`, and the printed
    `proximo-shell doctor` answers `Permission denied`. The install sets its own mask before it makes a file."""
    lines = _INSTALL.splitlines()
    mask = lines.index("umask 022")
    made = next(i for i, line in enumerate(lines) if "uv venv" in line or "mkdir" in line or "install -" in line)
    assert mask < made
    assert [line for line in lines if line.startswith("umask")] == ["umask 022"]   # nothing sets it back


def test_the_container_has_the_short_name_of_the_shell_door():
    """`proximo` in the container is the same script as `proximo-shell`, so it runs as the proximo user too."""
    assert "\nln -sf proximo-shell /usr/bin/proximo " in _INSTALL
    assert _INSTALL.index("chmod 755 /usr/bin/proximo-shell") < _INSTALL.index("ln -sf proximo-shell")
