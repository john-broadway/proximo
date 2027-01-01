"""MINT -- the token steps for the two credentials Proximo serves: a read token, and a write token
that Proxmox scopes and expires.

Proximo keeps no scope file and no arm TTL. The ACL of a write token names the guests that it can touch,
and that is the scope. The `expire` of the token is the lease. Proxmox enforces both, so no bug of Proximo
can widen them. `mint` prints the commands of Proxmox that make such a token.

`mint` makes no API call, holds no credential and writes nothing. The operator makes the credential on the host
of Proxmox, and the token secret goes from Proxmox directly into a file with mode 600.
One secret does go on a command line, and the recipe says so: `pmgsh` of PMG takes the service password only
as an argument. The bootstrap of PDM sends the password of root on stdin.
A second mint rotates the token. It first deletes the token of the same name, so Proxmox does not refuse the new
token as "already exists".

    proximo-shell mint pve                                  # the read token
    proximo-shell mint pve --write --scope /vms/101         # a write token for one guest, 8h
    proximo-shell mint pbs --write --scope /datastore/main --expire 2d
    proximo-shell mint pve --write --scope /pool/lab --role PVEVMUser --ct 180
                                                            # the write token of an LXC install, made as the
                                                            # install makes it: expired until it is armed

The form of the credential of each product (note the separator, `=` or `:`):
    PVE  token file  USER@REALM!NAME=SECRET   Authorization: PVEAPIToken={file}
    PBS  token file  USER@REALM!NAME:SECRET   Authorization: PBSAPIToken={file}
    PDM  token file  USER@REALM!NAME:SECRET   Authorization: PDMAPIToken {file}
    PMG  credential  the user, then the password   ticket auth (PMG has no API tokens)

A PVE `--privsep 1` token, each PBS token and each PDM token is privilege-separated. The effective permissions
are the intersection of those of the user and those of the token, so the grant names both.
PBS has no privsep toggle, but the intersection still applies: a grant to the token alone gives
"permission check failed". PMG has no tokens and no ACL paths. Its roles are global, so a PMG credential has no
scope, only an expiry.
"""
from __future__ import annotations

import re
from typing import TypedDict

from proximo.vendor import api_tree


class Step(TypedDict):
    key: str            # create, write, grant, wire, verify (the stable --json contract)
    title: str
    commands: list[str]  # for copy and paste; an entry can be a block of lines
    notes: list[str]


class Recipe(TypedDict):
    product: str
    user: str
    token_name: str
    token_file: str
    write: bool
    scope: list[str]
    expire: str
    steps: list[Step]


PRODUCTS: tuple[str, ...] = api_tree.PRODUCTS     # the products of this install
#: The default lifetime of a write credential: one work session.
WRITE_EXPIRE_DEFAULT = "8h"
#: `mint` makes the write token of a container (`--ct`) expired, as the LXC install does. The arm line gives
#: the token this number of seconds at PVE, and the disarm line expires it again.
CT_ARM_SECONDS = 7200
CT_EXPIRE = "expired until armed, then 2h"

_READ_ROLE = {"pve": "PVEAuditor", "pbs": "Audit", "pdm": "Auditor", "pmg": "audit"}
_WRITE_ROLE = {"pve": "PVEVMAdmin", "pbs": "DatastoreAdmin", "pdm": "Administrator", "pmg": "admin"}
_PORT = {"pve": 8006, "pbs": 8007, "pmg": 8006, "pdm": 8443}
_UNITS = {"m": 60, "h": 3600, "d": 86400}
# `mint` prints each value that the operator types into a shell command. A shell must not read a value wrong,
# so each has one of these forms: an ACL path of Proxmox, a userid, a token name, a plain file path.
_SCOPE = re.compile(r"/|(?:/[A-Za-z0-9_][A-Za-z0-9._-]*)+")
_USER = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._-]*@[A-Za-z0-9_][A-Za-z0-9._-]*")
_NAME = re.compile(r"[A-Za-z][A-Za-z0-9._-]*")
_ROLE = re.compile(r"[A-Za-z][A-Za-z0-9_-]*")
# The token file is `$HOME/...` or an absolute path of plain segments. No segment is `.` or `..`, and no
# segment starts with `-`, because `chmod` would read it as a flag. The recipe writes the file with `>` as root,
# so `build_recipe` refuses the system directories below. Else a path such as `/etc/shadow` would lose its content.
_SEG = r"(?!\.\.?(?:/|$))[A-Za-z0-9_.][A-Za-z0-9_.-]*"
_FILE = re.compile(rf"\$HOME(?:/{_SEG})+|/{_SEG}(?:/{_SEG})*")
_SYSTEM_DIRS = frozenset({"bin", "boot", "dev", "etc", "lib", "lib32", "lib64", "proc", "run", "sbin", "sys", "usr",
                          "var"})
_DIR = "$HOME/.config/proximo"
#: `_CT_DIR` is where the LXC install (`packaging/lxc`) keeps its credentials in the container.
#: `_CT_STATE` is the folder of the proximo user there, which holds the served file.
_CT_DIR = "/etc/proximo"
_CT_STATE = "/var/lib/proximo"
_SEPARATOR_HINT = "Minted by hand and seeing 401? Check the separator: PVE '=', PBS/PDM ':'."


def _step(key: str, title: str, commands: list[str], notes: list[str]) -> Step:
    return {"key": key, "title": title, "commands": commands, "notes": notes}


def expire_seconds(expire: str) -> int:
    """The seconds of `<n>m`, `<n>h` or `<n>d`, or 0 for `never` (the "no expiration" of Proxmox).

    Any other value is a ValueError, so a lifetime that `mint` cannot read never gives a token with no expiry."""
    if expire == "never":
        return 0
    m = re.fullmatch(r"([1-9][0-9]*)([mhd])", expire)
    if not m:
        raise ValueError(f"--expire {expire!r}: use <n>m, <n>h or <n>d (e.g. 8h), or `never`")
    return int(m.group(1)) * _UNITS[m.group(2)]


def _epoch(seconds: int) -> str:
    """The expiry as a shell expression, which the shell computes when the command runs.

    An operator can run the steps a day later and still get a token with the full lifetime."""
    return "0" if seconds == 0 else f"$(( $(date +%s) + {seconds} ))"


def _lines_before(file: str) -> list[str]:
    """The lines before the shell writes a secret: make the directory, and set a umask that gives mode 600.

    The directory must exist. The create of Proxmox succeeds even when the redirect fails, and Proxmox prints the
    secret only one time. The lines use `mkdir -p -m`, because `install -d -m` changes the mode of a directory
    that exists, such as `/tmp`."""
    return [f'mkdir -p -m 700 "$(dirname {file})"', "OLD_UMASK=$(umask); umask 177"]


def _lines_after(file: str) -> list[str]:
    """The lines after the write: an empty file means that the create failed, so the operator must not use it."""
    return [f"test -s {file} || echo 'mint: {file} is EMPTY: the secret was not captured; fix "
            "the error above and run this step again' >&2", 'umask "$OLD_UMASK"']


def _wire_ct(product: str, token_file: str, write: bool, ct: int, user: str, name: str,
             grants: list[str]) -> Step:  # noqa: PLR0913 -- one step, each part of it named
    """The wire step when Proximo runs in container `ct` on this PVE host, as the LXC install puts it.

    The recipe writes the secret on the host, under `$HOME`. A read token goes into the container, with the
    `proximo` user of the container as owner, and the recipe removes the host copy. A write token stays on the
    host. The container gets only its SHA-256 (`arm_sha256`). `arm --token-stdin` takes the token from the host
    for the time that the container is armed."""
    kind = "write" if write else "read"
    inside = f"{_CT_DIR}/{product}-{kind}.token"
    owner = f'--user "$(pct exec {ct} -- id -u proximo)" --group "$(pct exec {ct} -- id -g proximo)"'
    table = f"# in {_CT_DIR}/sites.toml of container {ct}, the table of this remote:"
    if write:
        # Compute the digest as `arm.token_sha256` does: of the token with no white space at its ends.
        digest = ("python3 -c 'import hashlib,sys; "
                  "print(hashlib.sha256(sys.stdin.buffer.read().strip()).hexdigest())' < " + token_file)
        commands = [digest, table, '#   arm_sha256 = "<the 64 hex digits that the line above printed>"']
        # The arm and disarm lines are notes, not commands. Else a pasted block would arm before the table has
        # `arm_sha256`.
        notes = ["The write token stays in this file on this host, root only. The container holds only its "
                 "SHA-256, so nothing in the container can arm it. The token is made expired. When "
                 "`arm_sha256` is in the table, turn on changes from this host with "
                 f"`pvesh set /access/users/{user}/token/{name} --expire $(( $(date +%s) + {CT_ARM_SECONDS} )) && "
                 f"pct exec {ct} -- proximo-shell arm --token-stdin < {token_file}` (it gives the token two "
                 "hours at PVE and serves it in the container) and turn them off with "
                 f"`pct exec {ct} -- proximo-shell disarm; pvesh set /access/users/{user}/token/{name} "
                 "--expire $(date +%s)` (the read token is served again, the write token leaves the container, "
                 "and PVE expires it). PVE ends the token's life at its `expire` whatever we do: a copy taken "
                 "while it is served lives until then."]
        undo = "; ".join([*(g.replace(" acl modify ", " acl delete ", 1) for g in grants if f"!{name}'" in g),
                          f"pvesh delete /access/users/{user}/token/{name}", f"shred -u {token_file}"])
        notes.append(f"When you destroy the container, remove the token, its grants and its file: {undo}")
        # The grant of the write role to the user stays after that. A login as that user has it, so the note names
        # it and says when the operator can remove it safely. Other tokens can share the user.
        kept = [g.replace(" acl modify ", " acl delete ", 1) for g in grants
                if f"--users '{user}'" in g and not g.endswith(f" --roles {_READ_ROLE['pve']}")]
        if kept:
            notes.append(f"The user {user} keeps its grant after that: each token of that user shares it, in the whole "
                         "cluster, and a token can do no more than its user. When no other token of it uses that "
                         f"role there, remove it too: {'; '.join(kept)}")
        return _step("wire", f"name it in container {ct}", commands, notes)
    # The push and the shred are one line: a pasted block runs each line, and a shred after a failed push
    # destroys the only copy. `arm` and `disarm` run as the proximo user and replace the served file through a
    # temporary file beside it. The served file is thus in a folder that the user can write, not in /etc/proximo.
    served = f"{_CT_STATE}/{product}.served"
    commands = [f"pct push {ct} {token_file} {inside} {owner} --perms 0600 && shred -u {token_file}",
                f"pct exec {ct} -- install -m 600 -o proximo -g proximo {inside} {served}", table,
                f'#   token_path = "{served}"',
                f'#   readonly_source = "{inside}"']
    notes = ["The SERVED file is what Proximo reads; arm swaps its bytes for the write "
             "credential and disarm swaps them back."]
    # Delete the grants first. After the token is gone, PVE refuses to delete an ACL entry that names it
    # ("no such token"), and the entry stays in user.cfg.
    undo = "; ".join([*(g.replace(" acl modify ", " acl delete ", 1) for g in grants if f"!{name}'" in g),
                      f"pvesh delete /access/users/{user}/token/{name}"])
    notes.append(f"Container {ct} holds the credential now, and this host holds no copy. When you "
                 f"destroy the container, remove its token and the token's grants: {undo}")
    return _step("wire", f"put it in container {ct}", commands, notes)


def _wire(product: str, token_file: str, write: bool, extra: list[str]) -> Step:
    """The step that points Proximo at the credential.

    A remote is one table of the sites file (`PROXIMO_SITES`), so this step gives the lines of that table.
    Each line of the table starts with `#`, because it is not a shell command. A pasted recipe thus runs none."""
    secret = "credential_path" if product == "pmg" else "token_path"
    table = "# in the sites file, the table of this remote ([sites.<site>.<remote>]):"
    if write:
        commands = [table, f'#   arm_source = "{token_file}"']
        notes = ["This is the ARM source: arming serves these bytes; disarming serves the read "
                 "credential again. The vendor ends its life at `expire` whatever we do."]
    else:
        served = f"{_DIR}/{product}.served"
        base = f"https://<{product}-host>:{_PORT[product]}" + ("" if product == "pdm" else "/api2/json")
        commands = [f"install -m 600 {token_file} {served}", table,
                    f'#   product = "{product}"',
                    f'#   base_url = "{base}"',
                    f'#   {secret} = "{served}"',
                    f'#   readonly_source = "{token_file}"']
        notes = ["The SERVED file is what Proximo reads; arm swaps its bytes for the write "
                 "credential and disarm swaps them back."]
    notes.append("Created on the vendor's host: if Proximo runs elsewhere, move the 600 file over "
                 "scp to the same path there, never through a chat or a transcript.")
    return _step("wire", "point Proximo at it", commands + extra, notes)


def _verify_step(product: str, authid: str, write: bool, ct: int | None = None) -> Step:
    when = "after `arm` (the write credential is served only while armed)" if write else "now"
    door = f"pct exec {ct} -- proximo-shell" if ct else "proximo-shell"
    commands = [f"{door} GET /version   # with --site and --remote when the sites file has more than one"]
    notes = [f"Run {when}. Proximo reads the file itself: the token never lands in a command "
             "line where `ps` could show it."]
    if product != "pmg":
        arg = "userid" if product == "pve" else "auth-id"
        # The quotes are necessary: an interactive bash reads `!write` in an auth-id as history expansion.
        commands.append(f"{door} GET /access/permissions '{arg}={authid}'")
        notes.append("The vendor's own answer to what this token can do, path by path. "
                     "If it shows more than the scope you meant, fix the grant, not Proximo.")
        if product == "pbs":
            notes.append("PBS applies an ACL change a few seconds late (on PBS 4.2: 403 at once, "
                         "200 after six seconds): if verify shows less than you granted, run it again.")
    return _step("verify", "ask the vendor what the credential can do", commands, notes)


def _pve(user: str, name: str, file: str, write: bool, scope: list[str], ttl: int,
         ct: int | None = None, role: str | None = None) -> list[Step]:
    authid = f"{user}!{name}"
    role = (role or _WRITE_ROLE["pve"]) if write else _READ_ROLE["pve"]
    # Make the write token of a container expired, as the LXC install does. The arm line gives it its hours.
    expire = "$(date +%s)" if ct and write else _epoch(ttl)
    # Ask for the role first, as the LXC install does, and change nothing on a host without it. A pasted block
    # runs each line, so the lines that rotate and make the token are inside the `if`.
    create = "\n".join([
        *([f"if pvesh get /access/roles/{role} >/dev/null; then"] if write else []),
        f"pvesh get /access/users/{user} >/dev/null 2>&1 || "
        f"pveum user add {user} --comment 'Proximo (least-privilege)'",
        f"pvesh delete /access/users/{user}/token/{name} 2>/dev/null || true  # rotate",
        *_lines_before(file),
        f"pvesh create /access/users/{user}/token/{name} --privsep 1 --expire {expire} "
        "--output-format json \\",
        "  | python3 -c 'import json,sys; v=json.load(sys.stdin)[\"value\"]; "
        f"print(\"{authid}=\" + v, end=\"\")' \\",
        f"  > {file}",
        *_lines_after(file),
        *([f"else echo 'mint: this host has no role {role}: no token was made, and the grants below will fail' >&2; fi"]
          if write else []),
    ])
    def both(path: str, held: str) -> list[str]:
        return [f"pveum acl modify {path} --tokens '{authid}' --roles {held}",
                f"pveum acl modify {path} --users '{user}' --roles {held}"]

    grants = [line for path in scope for line in both(path, role)]
    grant_notes = ["A --privsep 1 token's permissions are the INTERSECTION of the user's ACL and the "
                   "token's: grant both, or a new user (no ACL) leaves the token able to do nothing."]
    # A deeper ACL replaces what a user or a token inherits there. The write role on /pool/<name> for the user
    # replaces the PVEAuditor that the user inherits from /. Then neither token can read the pool. The audit role
    # on the same path, for the user and the write token, gives the reads back and adds only audit privileges.
    pools = [path for path in scope if path == "/pool" or path.startswith("/pool/")] if write else []
    if ct and write:
        # These are the grants of the LXC install (`make_write_token`), in its order:
        # - the role on the scope;
        # - the audit role on `/`, for the reads of an armed Proximo, also outside the scope;
        # - the audit role on a deeper scope.
        grants = [line for path in scope for held in (
            [(path, role), ("/", _READ_ROLE["pve"])] + ([] if path == "/" else [(path, _READ_ROLE["pve"])]))
            for line in both(*held)]
        grants = list(dict.fromkeys(grants))
        grant_notes.append(
            f"The {_READ_ROLE['pve']} lines are those of the LXC install: on `/` so that the armed door reads "
            "what the read token reads, and on a deeper scope because an ACL there replaces what is inherited.")
    else:
        for path in pools:
            grants += both(path, _READ_ROLE["pve"])
    if pools and not (ct and write):
        grant_notes.append(
            f"An ACL on a deeper path replaces what a user or token inherits there: {role} on "
            f"{pools[0]} for the user replaces the {_READ_ROLE['pve']} it inherits (the read recipe "
            f"grants it on /), and without the {_READ_ROLE['pve']} lines here neither token holds "
            f"Pool.Audit and a read of the pool answers 403. They add audit privileges only.")
    if write:
        grant_notes.append(
            (f"The {role} lines grant the scope and nothing outside it; the {_READ_ROLE['pve']} lines add reads, and "
             "the one on `/` is a read of everything, for the token and for the user. " if ct else
             "This grants the scope and nothing outside it. ")
            + "A clone (full or linked) of a template the scope does not cover also needs, for the token AND "
            "the user: VM.Clone on "
            "/vms/<template> (PVETemplateUser), Datastore.AllocateSpace on /storage/<target> "
            "(PVEDatastoreUser) and SDN.Use on the bridge, /sdn/zones/localnetwork/<bridge> for a "
            "plain Linux bridge (PVESDNUser); each role adds only its own audit privilege beside it. "
            "Proximo does not guess those paths; the vendor's 403 names each path and privilege in "
            "turn. Re-running this recipe rotates the token, and a new token needs those grants again.")
    return [
        _step("create", "mint the token on the PVE host (as root)", [create], [
            "pvesh + JSON is the robust capture: `pveum user token add` prints the secret "
            "ONCE to a table and it is gone. The secret goes straight into the file.",
            # The password is not a step line. A prompt in a pasted block reads the next lines as its answer,
            # and the user can already have a password.
            *([f"A person arms by logging in as {user} (proximo-shell arm). To arm that way, give the "
               f"user a password once, by hand, as its own command: pveum passwd {user}. It asks for the "
               "password, and it replaces the password of a user that has one. A job with no one at a "
               "keyboard holds a write token and needs no password."] if not write else []),
        ]),
        _step("write", "the token file on this host, until the wire step moves it" if ct else
              "the token file (what Proximo reads)", [f"chmod 600 {file}"],
              [f"Exactly one line: {authid}=SECRET. PVE uses '='.", _SEPARATOR_HINT]),
        _step("grant", f"grant {role} on {', '.join(scope)} to the token AND the user"
              + (f", and {_READ_ROLE['pve']} on / and on the scope" if ct and write else ""), grants, grant_notes),
        _wire_ct("pve", file, write, ct, user, name, grants) if ct else _wire("pve", file, write, []),
        _verify_step("pve", authid, write, ct),
    ]


def _pbs(user: str, name: str, file: str, write: bool, scope: list[str], ttl: int) -> list[Step]:
    authid = f"{user}!{name}"
    role = _WRITE_ROLE["pbs"] if write else _READ_ROLE["pbs"]
    create = "\n".join([
        "proxmox-backup-manager user list --output-format json | python3 -c 'import json,sys; "
        f"sys.exit(not any(u[\"userid\"] == \"{user}\" for u in json.load(sys.stdin)))' || "
        f"proxmox-backup-manager user create {user}",
        f"proxmox-backup-manager user delete-token {user} {name} 2>/dev/null || true  # rotate",
        *_lines_before(file),
        # No --output-format: generate-token refuses it ("schema does not allow additional
        # properties") and answers `Result: {json}`.
        f"proxmox-backup-manager user generate-token {user} {name} --expire {_epoch(ttl)} \\",
        "  | python3 -c 'import json,sys; t=sys.stdin.read(); v=json.loads(t[t.index(\"{\"):])[\"value\"]; "
        f"print(\"{authid}:\" + v, end=\"\")' \\",
        f"  > {file}",
        *_lines_after(file),
    ])
    return [
        _step("create", "mint the token on the PBS host (as root)", [create], [
            "The secret goes straight into the file; it is never echoed.",
            "generate-token takes --expire and answers `Result: {json}`; delete-token rotates "
            "(both on PBS 4.2).",
        ]),
        _step("write", "the token file (what Proximo reads)", [f"chmod 600 {file}"],
              [f"Exactly one line: {authid}:SECRET. PBS uses ':', not '='.", _SEPARATOR_HINT]),
        _step("grant", f"grant {role} on {', '.join(scope)} to the token AND the user",
              [f"proxmox-backup-manager acl update {path} {role} --auth-id '{who}'"
               for path in scope for who in (authid, user)],
              ["A PBS token's permissions are those that the user and the token both hold, like PVE's: "
               "PBS has no privsep switch, "
               "not no intersection. A token-only grant reads \"permission check failed\" "
               "(live, 2026-06-15)."]),
        _wire("pbs", file, write, []),
        _verify_step("pbs", authid, write),
    ]


def _pdm(user: str, name: str, file: str, write: bool, scope: list[str], ttl: int) -> list[Step]:
    authid = f"{user}!{name}"
    role = _WRITE_ROLE["pdm"] if write else _READ_ROLE["pdm"]
    # Run these lines on the PDM host, over loopback. `curl -k` does not check the certificate, so the password
    # of root goes only to the listener of this machine, never across a network.
    api = "https://localhost:8443/api2/json"
    jar = '-b "$JAR"'
    csrf = '-H "CSRFPreventionToken: $CSRF"'
    # `read` takes the password from the terminal, and it is its own command. A bare `read` in `bash -s` takes the
    # next line of the recipe as the password, and a paste gives it the lines after it. The note says to run it alone.
    ask = "read -rsp 'PDM root password (one bootstrap call, never stored): ' PDM_PASS </dev/tty && echo"
    create = "\n".join([
        # The jar holds a root@pam ticket. `mktemp` makes a private file under the umask. A fixed name in the
        # shared /tmp would let another user create the file first or point a symlink through it.
        *_lines_before(file),
        "JAR=$(mktemp)",
        # The password goes on stdin: `printf` is a builtin, so the password is never a process argument.
        f"CSRF=$(printf %s \"$PDM_PASS\" | curl -sk -c \"$JAR\" -X POST {api}/access/ticket \\",
        "  --data-urlencode 'username=root@pam' --data-urlencode 'password@-' \\",
        "  | python3 -c 'import json,sys; print(json.load(sys.stdin)[\"data\"][\"CSRFPreventionToken\"])')",
        "unset PDM_PASS",
        f"curl -sk {jar} {csrf} -X POST {api}/access/users --data-urlencode 'userid={user}'"
        "  # an existing user answers an error and changes nothing",
        f"curl -sk {jar} {csrf} -X DELETE {api}/access/users/{user}/token/{name} >/dev/null  # rotate",
        f"curl -sk {jar} {csrf} -X POST {api}/access/users/{user}/token/{name} \\",
        f"  --data-urlencode \"expire={_epoch(ttl)}\" \\",
        "  | python3 -c 'import json,sys; v=json.load(sys.stdin)[\"data\"][\"value\"]; "
        f"print(\"{authid}:\" + v, end=\"\")' \\",
        f"  > {file}",
        *_lines_after(file),
    ])
    grant = "\n".join([
        *(f"curl -sk {jar} {csrf} -X PUT {api}/access/acl --data-urlencode 'auth-id={who}' "
          f"--data-urlencode 'path={path}' --data-urlencode 'role={role}' --data-urlencode 'propagate=true'"
          for path in scope for who in (authid, user)),
        'rm -f "$JAR"; unset CSRF JAR',
    ])
    return [
        _step("create", "mint the token over REST, on the PDM host (PDM has no CLI verb for tokens)", [ask, create], [
            "Run the first line ALONE and type root's password. Then paste the rest: a line pasted "
            "after it would be read as the password.",
            "PDM returns the ticket as an HttpOnly cookie, hence the jar; it is removed after "
            "the grant. The token secret goes straight into the file.",
        ]),
        _step("write", "the token file (what Proximo reads)", [f"chmod 600 {file}"],
              [f"Exactly one line: {authid}:SECRET. PDM uses ':'; its header is space-separated.",
               _SEPARATOR_HINT]),
        _step("grant", f"grant {role} on {', '.join(scope)} to the token AND the user", [grant], [
            "PDM tokens are always privilege-separated: effective permissions are those that the user and the "
            "token both hold.",
            "PDM does not publish its ACL path vocabulary in its API schema: the path is passed "
            "as you gave it. Check it against PDM's documentation, then against verify.",
        ]),
        _wire("pdm", file, write, []),
        _verify_step("pdm", authid, write),
    ]


def _pmg(user: str, name: str, file: str, write: bool, scope: list[str], ttl: int) -> list[Step]:
    # PMG has no API tokens, so the credential is a user: read and write are two users. The file holds the user
    # and the password (credential mode), so `arm` swaps both. In password mode, the username comes from the
    # config, and `arm` cannot switch users.
    role = _WRITE_ROLE["pmg"] if write else _READ_ROLE["pmg"]
    create = "\n".join([
        "# on the PMG host: the credential file, two lines: the user, then a fresh password",
        *_lines_before(file),
        f"{{ echo '{user}'; openssl rand -base64 30; }} > {file}",
        *_lines_after(file),
        f"pmgsh delete /access/users/{user} 2>/dev/null || true  # rotate",
        # --enable 1: PMG publishes `enable` with default 0. A user without it is disabled, and each
        # login answers 401.
        f"pmgsh create /access/users --userid {user} --role {role} --enable 1 --expire {_epoch(ttl)} "
        f"--password \"$(sed -n 2p {file})\"",
    ])
    return [
        _step("create", "create a dedicated PMG service user (PMG has no API tokens)", [create], [
            "`pmgsh` takes the password only as an argument, so it is in the process list for "
            "the moment the command runs: run it where no one else lists processes.",
        ]),
        _step("write", "the credential file (what Proximo reads)", [f"chmod 600 {file}"],
              [f"Exactly two lines: {user}, then its password. Wired as `credential_path` of the remote."]),
        _step("grant", f"the {role} role is the user's own", [f"pmgsh set /access/users/{user} --role {role}"], [
            "PMG roles are global: audit is read-only, admin is full control. There is no path "
            "to scope a PMG credential to; its expiry is the only bound.",
        ]),
        _wire("pmg", file, write, []),
        _verify_step("pmg", user, write),
    ]


_BUILDERS = {"pve": _pve, "pbs": _pbs, "pdm": _pdm, "pmg": _pmg}


def build_recipe(product: str = "pve", user: str | None = None, token_name: str | None = None,
                 token_file: str | None = None, write: bool = False,
                 scope: list[str] | tuple[str, ...] = (), expire: str | None = None,
                 ct: int | None = None, role: str | None = None) -> Recipe:
    """The five steps for one credential. The function does no I/O and reads no env and no host.

    `ct` names the container on this PVE host where Proximo runs (the LXC install). The token then
    has the name of the container, so two installs on one host never rotate the token of each other.

    A write credential must name its scope, so the caller asks for everything only with `/` or `/vms`. It gets a
    finite lifetime unless the caller asks for `expire="never"`. The function refuses a scope for PMG, which has
    none."""
    if product in api_tree.ALL_PRODUCTS and product not in PRODUCTS:
        raise ValueError(api_tree.not_installed(product))
    if product not in PRODUCTS:
        raise ValueError(f"unknown product {product!r}: valid are {', '.join(PRODUCTS)}")
    scope = list(scope)
    if product == "pmg" and scope:
        raise ValueError("pmg has no ACL paths: its roles are global, so a PMG credential cannot "
                         "be scoped, only expired (--expire)")
    if write and product != "pmg" and not scope:
        raise ValueError("--write needs --scope: the token's ACL is the only bound on what it may "
                         "touch. e.g. --scope /vms/101, --scope /pool/<name>, or --scope /vms for "
                         "every guest")
    for path in scope:
        if not _SCOPE.fullmatch(path):
            raise ValueError(f"--scope {path!r} is not an ACL path: `/`, or segments like /vms/101, "
                             "/pool/lab, /datastore/main (letters, digits, . _ -)")
    if ct is not None and product != "pve":
        raise ValueError(f"--ct names a container on a PVE host; a {product} token is made on the {product} "
                         "host, so copy its file into the container with scp")
    if ct is not None and not 100 <= ct <= 999_999_999:
        raise ValueError(f"--ct {ct}: a container id is 100 to 999999999")
    if role is not None and not (product == "pve" and write):
        raise ValueError("--role names the PVE role of a write token: it goes with `mint pve --write`")
    if role is not None and not _ROLE.fullmatch(role):
        raise ValueError(f"--role {role!r}: it is printed into a shell command, so it may hold only letters, "
                         "digits and _ - (a PVE role, such as PVEVMUser)")
    born_expired = ct is not None and write
    if born_expired and expire is not None:
        raise ValueError("--expire does not go with --ct --write: the write token of a container is made expired, "
                         "and the arm line of the steps gives it two hours at PVE, as the LXC install does")
    expire = CT_EXPIRE if born_expired else expire or (WRITE_EXPIRE_DEFAULT if write else "never")
    ttl = 0 if born_expired else expire_seconds(expire)
    name = token_name or (f"ct{ct}-" if ct else "") + ("write" if write else "read")
    # For PMG, the read and write credentials are two users. For the other products, one user holds two tokens.
    user = user or (f"proximo-{name}@pmg" if product == "pmg" else f"proximo@{product}")
    file = token_file or f"{_DIR}/{product}-{name}.{'credential' if product == 'pmg' else 'token'}"
    for flag, value, shape in (("--user", user, _USER), ("--token-name", name, _NAME), ("--token-file", file, _FILE)):
        if not shape.fullmatch(value):
            raise ValueError(f"{flag} {value!r}: it is printed into a shell command, so it may hold only "
                             "letters, digits and . _ - (a user also one @; a file is $HOME/... or an "
                             "absolute path of such segments)")
    segments = file.split("/")[1:]
    if file.startswith("/") and (len(segments) == 1 or segments[0].lower() in _SYSTEM_DIRS):
        # `>` runs as root, so refuse /etc/shadow or /vmlinuz (a symlink into /boot). $HOME/etc belongs to the
        # operator.
        raise ValueError(f"--token-file {file!r} lives under a system directory or at the root of the filesystem; "
                         "the recipe writes it with `>` as root, so it goes under $HOME or a data directory of yours")
    if ".ssh" in segments:
        raise ValueError(f"--token-file {file!r} is under a .ssh directory; the recipe writes it with `>` as root")
    scope = scope or ([] if product == "pmg" else ["/"])
    if ct:
        steps = _pve(user, name, file, write, scope, ttl, ct, role)
    elif role is not None:
        steps = _pve(user, name, file, write, scope, ttl, None, role)
    else:
        steps = _BUILDERS[product](user, name, file, write, scope, ttl)
    return {"product": product, "user": user, "token_name": name, "token_file": file,
            "write": write, "scope": scope, "expire": expire, "steps": steps}


def render_text(recipe: Recipe) -> str:
    """The numbered token steps as text to copy and paste. This is the default output of the command."""
    mode = "write" if recipe["write"] else "read"
    lines = [f"proximo-shell mint: {recipe['product']} {mode} credential, "
             f"scope {', '.join(recipe['scope']) or 'none (PMG roles are global)'}, "
             f"expire {recipe['expire']}",
             f"# user={recipe['user']}  token={recipe['token_name']}  file={recipe['token_file']}", ""]
    total = len(recipe["steps"])
    for i, step in enumerate(recipe["steps"], 1):
        lines.append(f"[{i}/{total}] {step['key']}: {step['title']}")
        for command in step["commands"]:
            lines.extend(f"    {line}" for line in command.split("\n"))
        lines.extend(f"  note: {note}" for note in step["notes"])
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def add_mint_options(parser) -> None:
    """Add the options of `proximo-shell mint <product>` to `parser`."""
    parser.add_argument("--write", action="store_true",
                        help="the write credential: needs --scope, expires in "
                             f"{WRITE_EXPIRE_DEFAULT} unless --expire says otherwise (with --ct it is made "
                             "expired, and the arm line gives it two hours)")
    parser.add_argument("--scope", action="append", default=[], metavar="PATH",
                        help="an ACL path the token is granted on (repeatable): /vms/101, "
                             "/pool/<name>, /datastore/<store>; not on pmg")
    parser.add_argument("--expire", default=None,
                        help=f"lifetime: <n>m, <n>h or <n>d, or `never` (write default "
                             f"{WRITE_EXPIRE_DEFAULT}, read default never; not with --ct --write)")
    parser.add_argument("--user", default=None, help="service user (default: proximo@<product>)")
    parser.add_argument("--token-name", default=None, help="token name (default: read or write)")
    parser.add_argument("--token-file", default=None,
                        help="credential file: $HOME/... or an absolute path outside the system's own "
                             "trees (default: $HOME/.config/proximo/<product>-<name>.token, pmg: .credential)")
    parser.add_argument("--role", default=None, metavar="ROLE",
                        help="the PVE role of a write token (default PVEVMAdmin), such as PVEVMUser: the token "
                             "and the user get it on each --scope")
    parser.add_argument("--ct", type=int, default=None, metavar="CTID",
                        help="Proximo runs in this container on the PVE host (the LXC install): the "
                             "recipe puts a read token in it, keeps a write token on the host and names it "
                             "in the container by its SHA-256, and the token has the container's name")
    parser.add_argument("--json", action="store_true", help="the recipe as JSON")


def recipe_from_args(args) -> Recipe:
    return build_recipe(product=args.product, user=args.user, token_name=args.token_name,
                        token_file=args.token_file, write=args.write, scope=args.scope,
                        expire=args.expire, ct=args.ct, role=getattr(args, "role", None))
