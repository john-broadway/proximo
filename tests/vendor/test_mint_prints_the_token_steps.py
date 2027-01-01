"""MINT: the token steps for a read credential and a write credential the VENDOR scopes and expires.

The core keeps no scope file and no arm TTL; the token's ACL and its own `expire`
are the bounds. These tests hold the recipe to the vendor:

- every API path it prints is one the vendor publishes;
- every grant is on the scope asked for;
- the expiry is computed when the command runs;
- nothing a shell would misread is in an unquoted argument.
"""
from __future__ import annotations

import json
import pathlib
import re

import pytest

from proximo.core import engine
from proximo.doors import shell as shell
from proximo.vendor import mint

ALL = mint.PRODUCTS
SCOPED = ("pve", "pbs", "pdm")


def _recipe(product, **kw):
    if kw.get("write") and product != "pmg":
        kw.setdefault("scope", ["/vms/101"])
    return mint.build_recipe(product, **kw)


def _text(recipe):
    return "\n".join(c for s in recipe["steps"] for c in s["commands"])


def _step(recipe, key):
    return next(s for s in recipe["steps"] if s["key"] == key)


# --- the vendor's own paths --------------------------------------------------------------------

_API = [
    (re.compile(r"\bpvesh (create|set|get|delete) (/\S+)"), "pve"),
    (re.compile(r"\bpmgsh (create|set|get|delete) (/\S+)"), "pmg"),
]
_VERB = {"create": "POST", "set": "PUT", "get": "GET", "delete": "DELETE"}


def _printed_paths(product, text):
    out = []
    for rx, of_product in _API:
        out += [(of_product, _VERB[v], p) for v, p in rx.findall(text)]
    out += [(product, m, p) for m, p in re.findall(r"-X (GET|POST|PUT|DELETE) \S+/api2/json(/\S+)", text)]
    out += [(product, "GET", p) for p in re.findall(r"proximo-shell GET (/\S+)", text)]
    return out


@pytest.mark.parametrize("write", [False, True])
@pytest.mark.parametrize("product", ALL)
def test_every_api_path_a_recipe_prints_is_one_the_vendor_publishes(product, write):
    """Every printed path resolves in the vendor's own table. A step with an invented path fails on the
    operator's host: the users of PMG are at /access/users, and PMG publishes no /config/users."""
    paths = _printed_paths(product, _text(_recipe(product, write=write)))
    assert paths
    for of_product, method, path in paths:
        assert engine.resolve(of_product, method, path.rstrip("\\")).method == method, (of_product, method, path)


# --- write needs a scope; the scope is what is granted -----------------------------------------

@pytest.mark.parametrize("product", SCOPED)
def test_a_write_credential_must_name_its_scope(product):
    with pytest.raises(ValueError, match="--write needs --scope"):
        mint.build_recipe(product, write=True)


@pytest.mark.parametrize("product", SCOPED)
def test_every_scope_is_granted_and_nothing_else(product):
    r = mint.build_recipe(product, write=True, scope=["/vms/101", "/pool/lab"])
    grant = "\n".join(_step(r, "grant")["commands"])
    for path in ("/vms/101", "/pool/lab"):
        assert path in grant
    granted = set(re.findall(r"acl (?:modify|update) (\S+)", grant)) | set(re.findall(r"'path=(\S+?)'", grant))
    assert granted == {"/vms/101", "/pool/lab"}


@pytest.mark.parametrize("product,both", [("pve", True), ("pdm", True), ("pbs", True)])
def test_privsep_products_grant_the_token_and_the_user(product, both):
    """On each product with tokens, the permissions are user ∩ token. PBS has no privsep TOGGLE, but the
    intersection holds there too: with a grant to the token only, PBS answers "permission check failed"."""
    r = mint.build_recipe(product, write=True, scope=["/vms/101"])
    grant = "\n".join(_step(r, "grant")["commands"])
    user, authid = r["user"], f"{r['user']}!{r['token_name']}"
    assert authid in grant
    assert (f"'{user}'" in grant or f"auth-id={user}'" in grant) is both


def test_a_pmg_user_is_created_enabled():
    """PMG publishes `enable` with default 0: without --enable 1 the new user is disabled and every
    login answers 401 (PMG 9.1). PVE, PBS and PDM default to enabled."""
    for write in (False, True):
        create = _step(mint.build_recipe("pmg", write=write), "create")["commands"][-1]
        assert re.search(r"pmgsh create /access/users .*--enable 1", create)


def test_pmg_refuses_a_scope_and_says_why():
    with pytest.raises(ValueError, match="pmg has no ACL paths"):
        mint.build_recipe("pmg", write=True, scope=["/"])


@pytest.mark.parametrize("bad", ["vms/101", "/vms/101; rm -rf /", "/vms/$(id)", "/vms 101", "",
                                 "/vms//101", "/vms/101/", "/vms:101", "/a@b"])
def test_a_scope_a_shell_would_read_is_refused(bad):
    with pytest.raises(ValueError, match="not an ACL path"):
        mint.build_recipe("pve", write=True, scope=[bad])


# --- expire: finite by default for write, computed when the command runs ------------------------

@pytest.mark.parametrize("product", ALL)
def test_a_write_credential_expires_by_default_computed_at_run_time(product):
    r = _recipe(product, write=True)
    assert r["expire"] == mint.WRITE_EXPIRE_DEFAULT
    create = "\n".join(_step(r, "create")["commands"])
    assert "$(( $(date +%s) + 28800 ))" in create
    assert not re.search(r"expire\S*\s*=?\s*\"?1[0-9]{9}", create)     # no epoch baked at print time


@pytest.mark.parametrize("product", ALL)
def test_never_is_the_vendors_zero_and_only_when_asked(product):
    r = _recipe(product, write=True, expire="never")
    create = "\n".join(_step(r, "create")["commands"])
    assert re.search(r"expire[ =]0\b", create)
    assert mint.build_recipe(product)["expire"] == "never"            # read: no expiry unless asked


@pytest.mark.parametrize("bad", ["8", "0h", "8w", "-1h", "soon", ""])
def test_an_unreadable_lifetime_is_refused_not_turned_into_forever(bad):
    with pytest.raises(ValueError, match="--expire"):
        mint.expire_seconds(bad)


def test_lifetimes():
    assert [mint.expire_seconds(x) for x in ("30m", "8h", "2d", "never")] == [1800, 28800, 172800, 0]


# --- two credentials, two files, the arm pair -------------------------------------------------

def _table(recipe) -> dict:
    """The lines of the sites file that the `wire` step gives, read as TOML. Each line has `#` in front
    in the recipe, so a pasted recipe runs none of them. The first is the sentence that says where they go."""
    import tomllib
    lines = [c.removeprefix("#   ") for c in _step(recipe, "wire")["commands"] if c.startswith("#   ")]
    assert lines, "the wire step gives no line of the sites file"
    return tomllib.loads("\n".join(lines))


@pytest.mark.parametrize("product", ALL)
def test_read_and_write_are_two_files_wired_as_the_arm_pair(product):
    read, write = mint.build_recipe(product), _recipe(product, write=True)
    assert read["token_file"] != write["token_file"]
    assert _table(read)["readonly_source"] == read["token_file"]
    assert _table(write) == {"arm_source": write["token_file"]}
    # the served file is a third file: it is never one of the two sources
    served = _table(read)["credential_path" if product == "pmg" else "token_path"]
    assert served not in (read["token_file"], write["token_file"])


def test_pmg_read_and_write_are_two_users_in_credential_files():
    """PMG has no tokens: the credential is a user. Arm can switch users only when the file carries
    the user (credential mode). Password mode takes the user from config."""
    read, write = mint.build_recipe("pmg"), mint.build_recipe("pmg", write=True)
    assert read["user"] != write["user"]
    assert "credential_path" in _table(read) and "password_path" not in _text(read) + _text(write)
    assert "token_path" not in _table(read)
    assert f"echo '{write['user']}'" in _text(write)


@pytest.mark.parametrize("product", ALL)
def test_the_lines_of_the_table_are_fields_that_the_sites_file_reads(product, estate):
    """The recipe gives the table of the remote. The test puts that table into a sites file as it is
    printed, with the arm source of the write recipe. The file loads, and the remote that it makes is
    the one of the recipe."""
    from proximo.operator import sites
    fields = {**_table(mint.build_recipe(product)), **_table(_recipe(product, write=True))}
    assert fields["product"] == product
    estate.write({"home": {"main": fields}})
    config = sites.remote("home", "main")
    assert config.product == product and config.base_url.startswith(f"https://<{product}-host>:")
    assert (config.readonly_source, config.arm_source) == (fields["readonly_source"], fields["arm_source"])
    assert config.credential is (product == "pmg")


@pytest.mark.parametrize("product", ALL)
def test_the_recipe_sets_no_variable_that_proximo_no_longer_reads(product):
    """A variable that held a field of a remote stops a door at its start. The recipe must not
    tell the operator to export one."""
    from proximo.operator import settings
    for recipe in (mint.build_recipe(product), _recipe(product, write=True)):
        text = _text(recipe)
        assert "export PROXIMO_" not in text
        assert not [v for v in settings.RETIRED_REMOTE_ENV if v in text]
        assert not [pre for pre in settings.RETIRED_REMOTE_PREFIXES if pre in text]


# --- no secret through a command line; nothing a shell misreads ---------------------------------

@pytest.mark.parametrize("product", ALL)
def test_verify_reads_the_file_itself(product):
    import re
    v = "\n".join(_step(_recipe(product, write=True), "verify")["commands"])
    assert v.startswith("proximo-shell GET /version")
    assert "cat " not in v and "curl" not in v
    # the shell door takes no product in front of the method: the remote has one
    assert not re.search(r"proximo-shell (pve|pbs|pmg|pdm) ", v), v


def _bangs_bash_expands(line: str) -> list[int]:
    """Offsets of every `!` an interactive bash would history-expand: outside quotes, or inside
    DOUBLE quotes. Only single quotes (and a backslash outside them) make it literal."""
    out, quote, i = [], None, 0
    while i < len(line):
        ch = line[i]
        if quote == "'":
            quote = None if ch == "'" else quote
        elif ch == "\\":
            i += 1
        elif ch in "'\"" and quote is None:
            quote = ch
        elif ch == '"' and quote == '"':
            quote = None
        elif ch == "!":
            out.append(i)
        i += 1
    return out


def test_the_bang_scanner_sees_what_bash_sees():
    assert _bangs_bash_expands("echo a!b") == [6]
    assert _bangs_bash_expands('echo "a!b"') == [7]
    assert _bangs_bash_expands("echo 'a!b'") == []
    assert _bangs_bash_expands("python3 -c 'print(\"a!b\")'") == []


@pytest.mark.parametrize("product", SCOPED)
def test_no_auth_id_bang_is_left_where_bash_expands_it(product):
    """Interactive bash expands `!write` as history: an auth-id outside single quotes is a broken
    command."""
    for line in _text(_recipe(product, write=True)).split("\n"):
        assert _bangs_bash_expands(line) == [], line


@pytest.mark.parametrize("product", ALL)
def test_the_secret_lands_in_a_600_file_never_on_stdout(product):
    r = _recipe(product, write=True)
    assert "umask 177" in _text(r) and f"chmod 600 {r['token_file']}" in _text(r)
    assert "SECRET" not in _text(r)          # the placeholder lives in notes, never in a command


def test_pdm_bootstrap_keeps_root_out_of_argv_and_out_of_shared_tmp():
    """The jar holds a root@pam ticket and the password is root's: a fixed /tmp name can be
    pre-created or symlinked by another user, and a password in curl's argv is in `ps`."""
    create = "\n".join(_step(_recipe("pdm", write=True), "create")["commands"])
    assert "/tmp/" not in create  # noqa: S108 -- asserts the path is ABSENT
    lines = create.split("\n")
    first = {k: next(i for i, x in enumerate(lines) if k in x) for k in ("umask 177", "mktemp")}
    assert first["umask 177"] < first["mktemp"]
    assert "password@-" in create and "password=$PDM_PASS" not in create
    assert 'printf %s "$PDM_PASS" | curl' in create


@pytest.mark.parametrize("product", ALL)
def test_no_recipe_names_a_fixed_file_in_shared_tmp(product):
    assert "/tmp/" not in _text(_recipe(product, write=True)) + _text(mint.build_recipe(product))  # noqa: S108 -- asserts the path is ABSENT


@pytest.mark.parametrize("product,sep", [("pve", "="), ("pbs", ":"), ("pdm", ":")])
def test_the_token_file_separator_is_the_vendors(product, sep):
    r = _recipe(product, write=True)
    assert f'print("{r["user"]}!{r["token_name"]}{sep}" + v' in _text(r)


# --- the doors -------------------------------------------------------------------------------

def test_the_core_door_prints_the_token_steps(capsys):
    assert shell.main(["mint", "pve", "--write", "--scope", "/vms/101"]) == shell.EXIT_OK
    out = capsys.readouterr().out
    assert out.startswith("proximo-shell mint: pve write credential, scope /vms/101, expire 8h")
    assert "[5/5] verify" in out


def test_the_core_door_refuses_a_write_without_scope_as_usage(capsys):
    assert shell.main(["mint", "pbs", "--write"]) == shell.EXIT_USAGE
    assert "--write needs --scope" in capsys.readouterr().err


def test_the_core_door_json_is_only_json(capsys):
    assert shell.main(["mint", "pdm", "--write", "--scope", "/", "--json"]) == shell.EXIT_OK
    r = json.loads(capsys.readouterr().out)
    assert r["write"] is True and r["scope"] == ["/"] and r["expire"] == "8h"
    assert [s["key"] for s in r["steps"]] == ["create", "write", "grant", "wire", "verify"]


@pytest.mark.parametrize("flag,value", [
    ("user", "a@pbs;touch /tmp/PWNED;#"), ("user", "root"), ("user", "a b@pve"),
    ("token_name", "$(id>&2)"), ("token_name", "w'x"), ("token_name", "1abc"),
    ("token_file", "/tmp/f;id"),  # noqa: S108 -- a hostile input the recipe must refuse
    ("token_file", "~/x.token"), ("token_file", "a b"),
])
def test_every_typed_value_is_held_to_a_shape_a_shell_cannot_misread(flag, value):
    """--user, --token-name and --token-file go into `pvesh`, `generate-token`, a `python3 -c '...'`
    string and a redirect, so the recipe checks the shape of each one."""
    with pytest.raises(ValueError, match="printed into a shell command"):
        mint.build_recipe("pbs", write=True, scope=["/datastore/x"], **{flag: value})


@pytest.mark.parametrize("product", ["pve", "pbs"])
def test_the_user_step_is_a_no_op_when_the_user_exists(product):
    """The read recipe and then the write recipe share one user: a second `user add` fails with
    "already exists", and a script stops there."""
    lines = _step(_recipe(product, write=True), "create")["commands"][-1].split("\n")
    first = next(x for x in lines if not x.startswith("if "))      # pve asks for the role of a write token first
    assert " || " in first and re.search(r"pveum user add|user create", first.split(" || ")[-1])


@pytest.mark.parametrize("product", ALL)
def test_a_re_mint_rotates_the_past_credential_of_the_same_name(product):
    """The vendor keeps an expired token (or user), and refuses a second one of the same name as
    "already exists". The create step deletes the expired one first, then creates."""
    create = _step(_recipe(product, write=True), "create")["commands"][-1].split("\n")
    rotate = next(i for i, x in enumerate(create) if "# rotate" in x)
    make = next(i for i, x in enumerate(create)
                if re.search(r"pvesh create|generate-token|-X POST \S+/token/|pmgsh create", x))
    assert rotate < make, create


def _bash(script: str, **kw):
    """One printed line, run as the operator would run it. A fresh session: the subprocess inherits
    no controlling terminal, so a `</dev/tty` fails at once instead of waiting on a keyboard."""
    import subprocess
    return subprocess.run(["bash", "-s"], input=script, capture_output=True, text=True,  # noqa: S603, S607
                          timeout=20, start_new_session=True, **kw)


def _mkdir_line(product):
    r = _recipe(product, write=True)
    create = _step(r, "create")["commands"][-1].split("\n")
    write = next(i for i, x in enumerate(create) if x.rstrip().endswith(f"> {r['token_file']}"))
    return create, write, next(x for x in create[:write] if "700" in x)


@pytest.mark.parametrize("product", ALL)
def test_the_secret_has_a_directory_a_umask_and_an_emptiness_check(product):
    """The vendor's create succeeds even when the redirect fails (no ~/.config/proximo on a fresh
    host), and the secret it printed once is gone. A failed create leaves an empty 600 file."""
    r = _recipe(product, write=True)
    create, write, _ = _mkdir_line(product)
    assert any("umask 177" in x for x in create[:write])
    assert any(f"test -s {r['token_file']}" in x for x in create[write:])
    assert create[-1] == 'umask "$OLD_UMASK"' or any('umask "$OLD_UMASK"' in x for x in create[write:])


@pytest.mark.parametrize("product", ALL)
def test_the_secrets_directory_is_made_when_missing_and_left_alone_when_present(product, tmp_path):
    """DRIVEN: the printed line, run with $HOME in a scratch dir. `install -d -m 700 "$(dirname F)"`
    RE-MODES a directory that already exists: with `--token-file /tmp/x.token` as root, it turns /tmp from
    1777 to 700, and other users cannot write there. Made when missing, 0700; present, untouched."""
    import os
    _, _, line = _mkdir_line(product)
    env = {**os.environ, "HOME": str(tmp_path)}
    shared = tmp_path / ".config" / "proximo"
    shared.mkdir(parents=True)
    shared.chmod(0o1777)
    assert _bash(line, env=env).returncode == 0
    assert oct(shared.stat().st_mode & 0o7777) == oct(0o1777), line
    shared.rmdir()
    assert _bash(line, env=env).returncode == 0
    assert oct(shared.stat().st_mode & 0o7777) == oct(0o700), line


def test_the_pdm_password_prompt_reads_the_terminal_not_the_scripts_stdin():
    """DRIVEN: the recipe is pasted, or fed to `bash -s`. A bare `read` then takes its answer from
    the SCRIPT: the next line becomes root's password, and a syntax error follows. Fed as a script
    with a sentinel line after it, the prompt must leave that line to bash. Here there is no
    terminal, so the read fails at once and the sentinel still runs."""
    prompt = _step(_recipe("pdm", write=True), "create")["commands"][0]
    assert prompt.startswith("read ") and "PDM_PASS" in prompt and "\n" not in prompt
    out = _bash(prompt + "\necho SENTINEL-$((40+2))\n")
    assert "SENTINEL-42" in out.stdout, (out.stdout, out.stderr)


@pytest.mark.parametrize("listed,rc", [(True, 0), (False, 1)])
def test_the_pbs_user_check_exits_zero_only_when_the_user_is_listed(listed, rc):
    """DRIVEN, not grepped (a grep does not see `u["user"]` or an inverted exit):
    the printed `python3 -c` is fed a user list with and without the user. The list shape is the
    vendor's published one for GET /access/users: an array of objects keyed `userid`. It is not a
    capture of the CLI's JSON output."""
    import subprocess
    import sys
    r = _recipe("pbs", write=True)
    first = _step(r, "create")["commands"][-1].split("\n")[0].split(" || ")[0]
    snippet = re.search(r"python3 -c '([^']*)'", first).group(1)
    users = [{"userid": "root@pam", "enable": True}]
    if listed:
        users.append({"userid": r["user"], "enable": True, "comment": "Proximo"})
    out = subprocess.run([sys.executable, "-c", snippet], input=json.dumps(users),  # noqa: S603
                         capture_output=True, text=True)
    assert out.returncode == rc, out.stderr


def test_pdm_root_password_goes_only_to_this_hosts_own_listener():
    """`-k` skips the certificate: root's password may go only to loopback, never a network."""
    create = _step(_recipe("pdm", write=True), "create")["commands"][-1]
    assert "https://localhost:8443/api2/json/access/ticket" in create and "<pdm-host>" not in create


@pytest.mark.parametrize("product", ALL)
def test_paths_are_home_relative_so_an_env_file_reads_them(product):
    """`~` stays literal in a sourced env file and the wire does not expand it."""
    assert "~" not in _text(_recipe(product, write=True)) + _text(mint.build_recipe(product))


# --- the capture, driven on the vendor's real output -----------------------------------------

_VENDOR_OUTPUT = {
    # PBS's generate-token takes no --output-format and answers `Result: {json}` (PBS 4.2).
    "pbs": 'Result: {\n  "tokenid": "proximo@pbs!write",\n  "value": "S3CR3T"\n}\n',
    "pve": '{"full-tokenid": "proximo@pve!write", "info": {"privsep": "1"}, "value": "S3CR3T"}',
    "pdm": '{"data": {"tokenid": "proximo@pdm!write", "value": "S3CR3T"}}',
}


@pytest.mark.parametrize("product,sep", [("pve", "="), ("pbs", ":"), ("pdm", ":")])
def test_the_printed_capture_writes_the_token_line_from_the_vendors_real_output(product, sep):
    """Driven, not grepped: the `python3 -c` the recipe prints, fed what the vendor prints. The
    generate-token of PBS refuses `--output-format json`: with that option the capture gets nothing
    and the token file is empty."""
    import subprocess
    import sys
    r = _recipe(product, write=True)
    create = _step(r, "create")["commands"][-1]
    made = create[re.search(r"pvesh create|generate-token|-X POST \S+/token/", create).start():]
    assert "--output-format" not in made.split("\n")[0] or product == "pve"
    snippet = re.search(r"python3 -c '([^']*)'", made).group(1)
    out = subprocess.run([sys.executable, "-c", snippet], input=_VENDOR_OUTPUT[product],  # noqa: S603
                         capture_output=True, text=True, check=True).stdout
    assert out == f"{r['user']}!{r['token_name']}{sep}S3CR3T"


# --- the token file: a place root's `>` may write ----------------------------------------------

@pytest.mark.parametrize("value", [
    "/etc/shadow",            # root's `> /etc/shadow` truncates it
    "/proc/1/mem", "/usr/bin/env", "/var/lib/proximo/x.token", "/dev/sda", "/boot/x.token",
    "/ETC/x.token",           # a case-insensitive filesystem reads it as /etc
    "/vmlinuz", "/initrd.img", "/x.token",   # a file at the root: Debian's kernel symlinks live there
])
def test_a_token_file_under_a_system_directory_is_refused(value):
    """`_FILE` admits any absolute path of plain segments, and the recipe writes the file with `>` as
    root: `--token-file /etc/shadow` would truncate that file. The file goes under
    $HOME or a data directory; the system's own trees are refused."""
    with pytest.raises(ValueError, match="system directory"):
        mint.build_recipe("pve", write=True, scope=["/"], token_file=value)


@pytest.mark.parametrize("value", [
    "-rf",                    # a flag, not a file: `chmod 600 -rf` reads it as an option
    "$HOMEevil/x.token",      # `$HOME` glued to a name is another variable
    "$HOME",                  # the directory itself, not a file in it
    "a/b.token",              # relative: the recipe runs in a cwd nobody chose
    "/a/../etc/x.token",      # a dot-dot segment walks out of the directory named
    "/a/./x.token", "/a/-x.token",
])
def test_a_token_file_is_home_relative_or_absolute_with_plain_segments(value):
    """The shape, not the place: relative, a dot-dot or dot segment, a flag, a glued `$HOME`."""
    with pytest.raises(ValueError, match="printed into a shell command"):
        mint.build_recipe("pve", write=True, scope=["/"], token_file=value)


@pytest.mark.parametrize("value", [
    "$HOME/.config/proximo/pve-write.token", "$HOME/etc/x.token", "$HOME/var/pve.token",
    "/srv/proximo/x.token", "/opt/proximo-2.token", "/home/ops/.proximo/pbs.token",
])
def test_a_plain_token_file_is_accepted_as_typed(value):
    """`$HOME/etc` is the operator's own directory: the system-tree rule reads absolute paths only."""
    assert mint.build_recipe("pve", write=True, scope=["/"], token_file=value)["token_file"] == value


@pytest.mark.parametrize("value", ["/home/ops/.ssh/authorized_keys", "$HOME/.ssh/x.token", "/srv/a/.ssh/b"])
def test_a_token_file_under_a_ssh_directory_is_refused(value):
    """`> ~/.ssh/authorized_keys` as root is a lockout, not a token."""
    with pytest.raises(ValueError, match=r"\.ssh"):
        mint.build_recipe("pve", write=True, scope=["/"], token_file=value)


# --- a pool scope and the vendor's deeper-ACL rule (PVE 9.2.2) ---
# An ACL on a deeper path REPLACES what a principal inherits there. The write recipe's
# PVEVMAdmin on /pool/<name> for the USER replaces the user's inherited PVEAuditor on that path.
# With that role alone, the read token (user ∩ token) keeps only VM.Audit and VM.GuestAgent.Audit there.
# The write token holds no Pool.Audit, and GET /pools/<name> answers 403 to both. PVEAuditor on the same
# path for the user and the write token gives both reads back and adds only audit privileges.

def _pve_grant(scope):
    return _step(mint.build_recipe("pve", write=True, scope=scope), "grant")


def test_a_pool_scope_also_grants_audit_on_the_pool_to_the_user_and_the_write_token():
    g = _pve_grant(["/pool/lab"])
    cmds = g["commands"]
    assert cmds == [
        "pveum acl modify /pool/lab --tokens 'proximo@pve!write' --roles PVEVMAdmin",
        "pveum acl modify /pool/lab --users 'proximo@pve' --roles PVEVMAdmin",
        "pveum acl modify /pool/lab --tokens 'proximo@pve!write' --roles PVEAuditor",
        "pveum acl modify /pool/lab --users 'proximo@pve' --roles PVEAuditor",
    ]
    said = " ".join(g["notes"])
    assert "replaces" in said and "Pool.Audit" in said and "inherits" in said


@pytest.mark.parametrize("path", ["/vms/101", "/pools/lab", "/poolx", "/storage/pool"])
def test_a_scope_that_is_not_a_pool_grants_no_audit_line(path):
    """A path that only starts with the letters `/pool` is not a pool."""
    g = _pve_grant([path])
    assert not any("PVEAuditor" in c for c in g["commands"]) and len(g["commands"]) == 2
    assert "Pool.Audit" not in " ".join(g["notes"])


def test_the_bare_pool_path_is_every_pool_and_gets_the_audit_pair_too():
    cmds = _pve_grant(["/pool"])["commands"]
    assert [c for c in cmds if "PVEAuditor" in c] == [
        "pveum acl modify /pool --tokens 'proximo@pve!write' --roles PVEAuditor",
        "pveum acl modify /pool --users 'proximo@pve' --roles PVEAuditor"]


def test_each_pool_in_a_mixed_scope_gets_its_audit_line_and_nothing_else_does():
    cmds = _pve_grant(["/vms/101", "/pool/a", "/pool/b"])["commands"]
    audited = sorted(re.findall(r"acl modify (\S+) --\S+ '\S+' --roles PVEAuditor", "\n".join(cmds)))
    assert audited == ["/pool/a", "/pool/a", "/pool/b", "/pool/b"]


def test_a_pve_write_recipe_says_what_a_clone_needs_beyond_the_scope():
    """With the pool-scoped grants, PVE 9.2.2 refuses a full or a linked clone of a template outside the
    pool on exactly these three, in turn. The clone runs when the token and the user have each one by the
    role named here."""
    said = " ".join(_pve_grant(["/pool/lab"])["notes"])
    for want in ("VM.Clone on /vms/<template> (PVETemplateUser)",
                 "Datastore.AllocateSpace on /storage/<target> (PVEDatastoreUser)",
                 "/sdn/zones/localnetwork/<bridge>", "SDN.Use", "(PVESDNUser)", "the token AND the user"):
        assert want in said, want


def test_the_read_recipe_and_the_other_products_are_unchanged_by_the_pool_rule():
    # the read recipe at its default scope `/` names no pool; scope it to one
    g = _step(mint.build_recipe("pve", scope=["/pool/lab"]), "grant")
    assert g["commands"] == ["pveum acl modify /pool/lab --tokens 'proximo@pve!read' --roles PVEAuditor",
                             "pveum acl modify /pool/lab --users 'proximo@pve' --roles PVEAuditor"]
    assert "Pool.Audit" not in " ".join(g["notes"]) and "VM.Clone" not in " ".join(g["notes"])
    for product in ("pbs", "pdm"):
        r = mint.build_recipe(product, write=True, scope=["/pool/lab"] if product == "pdm" else ["/datastore/x"])
        assert "Pool.Audit" not in " ".join(_step(r, "grant")["notes"])


def test_the_read_recipe_says_how_to_give_the_user_a_password_and_the_write_recipe_does_not():
    """The ticket is the arm: a person logs in as the realm user mint creates. So the read recipe says
    how to give that user a password. A job holds a write token and needs none. The password
    is a note, never a command line: `pveum passwd` prompts, so in a pasted block the next pasted lines
    become the password, and it replaces the password of a user that has one."""
    r = _recipe("pve", write=False)
    assert "pveum passwd" not in _text(r)
    notes = " ".join(n for s in r["steps"] for n in s["notes"])
    assert "pveum passwd proximo@pve" in notes and "proximo-shell arm" in notes
    assert "pveum passwd" not in mint.render_text(_recipe("pve", write=True))


_PROMPT = re.compile(r"(^|[;&|]\s*)(pveum\s+passwd|passwd)\b|(^|[;&|]\s*)read\s+-[a-zA-Z]*s", re.M)


@pytest.mark.parametrize("product", ALL)
@pytest.mark.parametrize("write", [False, True])
def test_a_prompt_is_a_command_of_its_own_and_its_step_says_to_run_it_alone(product, write):
    """A prompt inside a pasted block takes the next pasted lines as its answer. So a line that asks
    for a password is a command of one line, and the notes of its step say to run it alone."""
    for step in _recipe(product, write=write)["steps"]:
        for command in step["commands"]:
            if _PROMPT.search(command):
                assert "\n" not in command, command
                assert any("ALONE" in note for note in step["notes"]), step["notes"]


def test_the_prompt_check_sees_both_kinds_of_prompt():
    assert _PROMPT.search("pveum passwd proximo@pve")
    assert _PROMPT.search("read -rsp 'x' PDM_PASS </dev/tty")
    assert not _PROMPT.search("pvesh create /access/users/x/token/read --privsep 1")
    assert not _PROMPT.search("# the credential file, two lines: the user, then a fresh password")


# --- the LXC install: Proximo runs in a container on this PVE host ---------------------------

@pytest.mark.parametrize("write", [False, True])
def test_a_container_recipe_prints_only_the_vendors_paths(write):
    paths = _printed_paths("pve", _text(_recipe("pve", write=write, ct=180)))
    assert paths
    for of_product, method, path in paths:
        assert engine.resolve(of_product, method, path.rstrip("\\")).method == method, (of_product, method, path)


def test_a_container_recipe_writes_on_the_host_and_puts_a_read_token_in_the_container():
    """The secret is written with `>` as root on the host, so its file stays under $HOME and the
    system-directory guard holds. The wire step pushes a READ token into the container's /etc/proximo,
    owned by the container's proximo user, and removes the host copy."""
    r = _recipe("pve", write=False, ct=180)
    assert r["token_file"] == "$HOME/.config/proximo/pve-ct180-read.token"
    wire = _step(r, "wire")["commands"]
    assert wire[0].startswith(f"pct push 180 {r['token_file']} /etc/proximo/pve-read.token ")
    assert '--user "$(pct exec 180 -- id -u proximo)"' in wire[0]
    assert '--group "$(pct exec 180 -- id -g proximo)"' in wire[0] and "--perms 0600" in wire[0]
    # One line: the host copy goes only after a push that worked.
    assert wire[0].endswith(f" --perms 0600 && shred -u {r['token_file']}")
    assert not any(line.startswith("shred") for line in wire)
    table = [line for line in wire if line.startswith("#   ")]
    # arm and disarm replace the served file as the proximo user: its folder is that user's.
    assert "pct exec 180 -- install -m 600 -o proximo -g proximo /etc/proximo/pve-read.token " \
           "/var/lib/proximo/pve.served" in wire
    assert table == ['#   token_path = "/var/lib/proximo/pve.served"',
                     '#   readonly_source = "/etc/proximo/pve-read.token"']


def test_a_container_recipe_keeps_the_write_token_on_the_host():
    """A write token never goes into the container: the container gets only its SHA-256 (`arm_sha256`),
    and the arm line pipes the token in from the host file."""
    r = _recipe("pve", write=True, scope=["/"], ct=180)
    assert r["token_file"] == "$HOME/.config/proximo/pve-ct180-write.token"
    wire = _step(r, "wire")["commands"]
    assert not any("pct push" in line for line in wire)
    assert not any(line.startswith("shred") for line in wire)
    assert "hashlib.sha256(sys.stdin.buffer.read().strip()).hexdigest()" in wire[0]   # as arm.token_sha256
    assert wire[0].endswith(f"< {r['token_file']}")
    assert [line for line in wire if line.startswith("#   ")] == [
        '#   arm_sha256 = "<the 64 hex digits that the line above printed>"']
    # A pasted block must not arm before arm_sha256 is written: arm and disarm are notes, not commands.
    assert not any("proximo-shell arm" in line or "proximo-shell disarm" in line for line in wire)
    notes = " ".join(_step(r, "wire")["notes"])
    assert f"pct exec 180 -- proximo-shell arm --token-stdin < {r['token_file']}" in notes
    assert "pct exec 180 -- proximo-shell disarm" in notes
    assert "arm_source" not in "\n".join(wire)


def test_two_containers_on_one_host_never_rotate_each_others_token():
    """Re-minting rotates the token of the same name. Two installs that both take `read` revoke
    each other's token: with --ct the token has the name of its container."""
    names = {_recipe("pve", ct=ct)["token_name"] for ct in (180, 181)}
    assert names == {"ct180-read", "ct181-read"}
    assert _recipe("pve")["token_name"] == "read"


def test_a_container_recipe_verifies_through_the_door_in_the_container():
    verify = _step(_recipe("pve", ct=180), "verify")["commands"]
    assert all(c.startswith("pct exec 180 -- proximo-shell GET ") for c in verify), verify


def test_a_container_recipe_says_how_to_remove_its_token():
    note = _step(_recipe("pve", ct=180), "wire")["notes"][-1]
    assert "pvesh delete /access/users/proximo@pve/token/ct180-read" in note
    assert "pveum acl delete / --tokens 'proximo@pve!ct180-read' --roles PVEAuditor" in note
    write = next(n for n in _step(_recipe("pve", ct=180, write=True, scope=["/vms/101"]), "wire")["notes"]
                 if n.startswith("When you destroy the container"))
    assert "pveum acl delete /vms/101 --tokens 'proximo@pve!ct180-write' --roles PVEVMAdmin" in write
    assert "pvesh delete /access/users/proximo@pve/token/ct180-write" in write
    # Its path is one the vendor publishes.
    path = re.search(r"pvesh delete (\S+)", note).group(1)
    assert engine.resolve("pve", "DELETE", path).method == "DELETE"
    assert "--users" not in note        # the user holds the grants of every install on the host
    # PVE refuses to delete the ACL of a token that is gone ("no such token"): grants go first.
    assert note.index("pveum acl delete") < note.index("pvesh delete"), note


@pytest.mark.parametrize("product", [p for p in ALL if p != "pve"])
def test_a_container_is_refused_for_a_token_not_made_on_a_pve_host(product):
    with pytest.raises(ValueError, match="--ct names a container on a PVE host"):
        mint.build_recipe(product, ct=180)


@pytest.mark.parametrize("ct", [0, 99, 1_000_000_000])
def test_a_container_id_outside_the_vendors_range_is_refused(ct):
    with pytest.raises(ValueError, match="a container id is 100 to 999999999"):
        mint.build_recipe("pve", ct=ct)


def test_the_core_door_takes_a_container(capsys):
    assert shell.main(["mint", "pve", "--ct", "180"]) == shell.EXIT_OK
    out = capsys.readouterr().out
    assert "token=ct180-read" in out and "[4/5] wire: put it in container 180" in out


# --- the LXC install and mint name the same files --------------------------------------------

_LXC = pathlib.Path(__file__).resolve().parents[2] / "packaging" / "lxc"


def test_the_install_names_the_files_that_mint_puts_in_the_container():
    """The sites file the install writes and the table mint prints for the container are one table:
    with a served file or a read file of different names, the container cannot arm."""
    install = (_LXC / "install" / "proximo-install.sh").read_text()
    table = [line[4:] for line in _step(_recipe("pve", ct=180), "wire")["commands"] if line.startswith("#   ")]
    for line in table:
        key, value = (x.strip() for x in line.split("=", 1))
        assert re.search(rf"^{key}\s*=\s*{re.escape(value)}$", install, re.M), (key, value)


def test_the_host_part_of_the_install_rewrites_the_base_url_line_the_container_part_writes():
    """ct/proximo.sh points the sites file at the host with `sed s#^base_url .*#`. A line it does not
    match leaves the example URL in place, and nothing says so."""
    install = (_LXC / "install" / "proximo-install.sh").read_text()
    host = (_LXC / "ct" / "proximo.sh").read_text()
    pattern = re.search(r"s#\^(base_url [^#]*)#", host).group(1)
    assert pattern == "base_url .*"
    assert re.search(r"^base_url .*$", install, re.M)


def test_the_host_part_of_the_install_puts_the_token_where_mint_and_the_sites_file_put_it():
    """ct/proximo.sh makes the read token on the host and pushes it into the container. Its files are
    the ones mint prints for the container, and so the ones the sites file names."""
    host = (_LXC / "ct" / "proximo.sh").read_text()
    wire = " ".join(_step(_recipe("pve", ct=180), "wire")["commands"])
    for path in ("/etc/proximo/pve-read.token", "/var/lib/proximo/pve.served"):
        assert path in host and path in wire, path
    assert 'name="ct${CTID}-read"' in host and "token=ct180-read" not in host
    # The secret goes only into a file: nothing that holds PVE's answer is echoed or an argument.
    body = host[host.index("function make_read_token"):]
    body = body[:body.index("\n}\n")]
    assert '["value"]' in body and ">\"$tmp\"" in body and "shred -u \"$tmp\"" in body
    assert "echo \"$" not in body.replace('echo "${', "")


def test_the_write_steps_for_a_container_say_the_user_keeps_the_role_and_how_to_remove_it():
    """The same fact as at the end of the LXC install: the steps grant the write role to the user too, and
    the removal note takes only the grants of the token."""
    notes = _step(_recipe("pve", write=True, scope=["/pool/lab"], ct=180), "wire")["notes"]
    text = notes[-1]
    assert notes[-2].startswith("When you destroy the container")          # it comes after the removal
    assert "The user proximo@pve keeps its grant after that" in text
    assert "pveum acl delete /pool/lab --users 'proximo@pve' --roles PVEVMAdmin" in text
    assert "acl delete /pool/lab --users 'proximo@pve' --roles PVEAuditor" not in text    # audit stays


def test_the_control_the_read_steps_say_nothing_of_a_write_role():
    assert not any("keeps its grant" in n for n in _step(_recipe("pve", write=False, ct=180), "wire")["notes"])
