"""ARM: does the remote serve a credential that can write?

Two credentials arm:

- The login ticket of a person (`proximo-shell arm`) arms for the two hours of Proxmox, from the issue time
  that Proxmox signs into the ticket.
- A write token arms when the bytes of the served token equal the bytes of the arm source. When the box holds
  no copy of the write token, the SHA-256 of the served token must equal the `arm_sha256` of the remote.
  This is the LXC install: the write token stays on the PVE host, and `proximo-shell arm --token-stdin` takes it.

The module does not use the inverse rule, "armed unless it matches the read-only source". That rule fails open
on a garbled, rotated or truncated token. Equality with the arm source fails closed, and is correct again after
a rotation. The module reads `readonly_source` for better messages, and to refuse an arm source that holds the
same token. It never reads it to say armed. No token leaves it.

`config` is the Remote of the call. Its `token_path`, `arm_source` and `readonly_source` are fields of its
table in the sites file. The module reads no variable of the environment.
The ARM section of SECURITY.md gives the full reason: the fail-open on the ssh path that ARM closes.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
import tempfile
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from proximo.errors import ProximoError
from proximo.vendor import credential, wire

#: The reason of the arm gate with no served ticket and no `arm_source`: the gate refuses each mutation.
#: An install that arms by login (pve, pbs, pdm) gives this reason until the operator logs in.
NO_PATTERN = "no login ticket is served and the remote has no `arm_source`"


@dataclass(frozen=True)
class ArmGateState:
    """The state of the arm gate.

    ``enforced`` is always true: with no arm configured, ``armed`` is false and the gate refuses each mutation.

    ``reason`` is a short explanation with no secret, for the ledger and the refusal text. It names the
    condition of a file, never its content.
    """

    enforced: bool
    armed: bool
    reason: str = ""


def _others_can_read(path: str) -> bool:
    """True when the mode of a POSIX file gives any permission to the group or to others.

    A path that `os.stat` cannot read gives False here, because the read of the file reports that error."""
    if os.name != "posix":
        return False
    try:
        st = os.stat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and bool(st.st_mode & 0o077)   # a directory is the read's refusal


def ticket_state(cred: dict[str, Any], product: str, url: str) -> ArmGateState:
    """The arm state for a served ticket.

    The ticket arms only if it is a ticket of this product, for this box, and younger than the two hours of Proxmox.
    Any other ticket does not arm, and the state says why. Proximo cannot extend the time."""
    prefix = credential.TICKET_PREFIX.get(product)
    if prefix is None:
        return ArmGateState(enforced=True, armed=False,
                            reason=f"a ticket file is not {product.upper()}'s credential: its wire logs in itself")
    if not credential.remote_url(url):
        return ArmGateState(enforced=True, armed=False,
                            reason="this remote has no URL, so no ticket can be its own")
    if cred["prefix"] != prefix:
        return ArmGateState(enforced=True, armed=False,
                            reason=f"the served ticket is a {cred['prefix']} ticket and this box is {product}")
    if cred["box"] != credential.remote_url(url):
        return ArmGateState(enforced=True, armed=False, reason="the served ticket is for another box")
    age = time.time() - cred["issued"]
    dies = datetime.fromtimestamp(cred["issued"] + credential.TICKET_LIFETIME, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    if age < 0:
        return ArmGateState(enforced=True, armed=False, reason="the served ticket is from the future; not trusted")
    if age >= credential.TICKET_LIFETIME:
        return ArmGateState(enforced=True, armed=False,
                            reason=f"the ticket died at {dies} (the vendor's two hours); arm again")
    return ArmGateState(enforced=True, armed=True, reason=f"a ticket for {cred['user']}, armed until {dies}")


#: The auth id of Proxmox that a token line holds before its secret: `user@realm!name`.
TOKEN_ID = re.compile(r"[^\s!=:@]+@[^\s!=:@]+![^\s!=:@]+")


def served_id(config: Any) -> str | None:
    """The public id of the served credential of the box, or None when it is unknown.

    The function reads the file through `served_credential`, as the wire client does. The id is:

    - the `user@realm!name` of a token line, the part before the `=` of PVE or the `:` of PBS and PDM;
    - the `user@realm` of a live ticket for this box: this product, this box, within two hours.

    It gives None for an unreadable file, a ticket that is not live for this box, or a line with no id.
    `config` needs only `product`, `base_url` and `token_path`. The function never returns a secret byte: it cuts
    the line at its first separator. PMG has no tokens: see `_pmg_user`."""
    if getattr(config, "product", "") == "pmg":
        return _pmg_user(config)
    kind, cred = credential.served_credential(getattr(config, "token_path", "") or "")
    if kind == "ticket":
        live = ticket_state(cred, getattr(config, "product", ""), getattr(config, "base_url", "")).armed
        return cred["user"] if live else None
    if kind != "token":
        return None
    head = cred.decode("utf-8", "replace").lstrip("\ufeff").split("\n", 1)[0].strip()
    head = head.split("=", 1)[0].split(":", 1)[0]
    return head if TOKEN_ID.fullmatch(head) else None


#: A PMG user, `user@realm`, as the first line of a PMG credential file names it.
PMG_USER = re.compile(r"[^\s!=:@]+@[^\s!=:@]+")


def _pmg_user(config: Any) -> str | None:
    """The user of the served credential of a PMG box, or None.

    In credential mode (`config.credential`), the file has two lines: `user@realm`, then the password. The function
    checks the form as `wire.pmg_login` does. In password mode, the whole file is the password, so no user is
    known. The function returns only the first line, and only when it is a user."""
    if not getattr(config, "credential", False):
        return None
    kind, cred = credential.served_credential(getattr(config, "token_path", "") or "")
    if kind != "token":
        return None
    user, _, password = cred.decode("utf-8", "replace").partition("\n")
    user, password = user.strip().lstrip("\ufeff"), password.strip()
    return user if password and "\n" not in password and PMG_USER.fullmatch(user) else None


def _same_path(a: str, b: str) -> bool:
    """True if two config values name one file.

    The function does not resolve symlinks or compare inodes. `arm` and `disarm` refuse to write over a symlink
    at `token_path`, so a symlink there is not their work. Two fields of the sites file with the same path are
    the case that this function finds. `disarm` would write the read-only token over the arm source, and the check
    would be of no use."""
    return os.path.normpath(os.path.abspath(a)) == os.path.normpath(os.path.abspath(b))


def arm_state(config: Any) -> ArmGateState:
    """Decide if the remote `config` serves a credential that can write. Read each file again on each call.

    `config` is the remote that the call runs on. Its own `arm_source` and `readonly_source` decide.
    The pair of a different remote never arms it, and no variable of the environment arms it.
    Each branch refuses when it cannot decide.
    """
    # Judge a served ticket first, by its own time. It needs no pair.
    token_path = (getattr(config, "token_path", None) or "").strip()
    product = getattr(config, "product", None)
    kind, cred = credential.served_credential(token_path) if token_path else ("unreadable", "no served path")
    if kind == "ticket" and isinstance(cred, dict):
        url = getattr(config, "base_url", None) or getattr(config, "api_base_url", None) or ""
        return ticket_state(cred, product or "pve", url)
    if kind == "unreadable" and token_path and credential.raw_is_ticket_shaped(token_path):
        return ArmGateState(enforced=True, armed=False, reason=f"not armed: {cred}")
    arm_source = (getattr(config, "arm_source", None) or "").strip()
    readonly = (getattr(config, "readonly_source", None) or "").strip()
    if product == "pmg" and not getattr(config, "credential", False):
        # In password mode, the user name is in the sites file and only the password is in a file.
        # A `credential_path` file holds the user also.
        return ArmGateState(
            enforced=True, armed=False,
            reason="PMG in password mode has no arm pair: the username comes from the sites file and "
                   "only the password from a file, so swapping the password cannot switch a "
                   "read-only user for a write one. Give the remote `credential_path` (a file of "
                   "two lines: user@realm, then the password) with `arm_source` and "
                   "`readonly_source` in the same form")

    digest = (getattr(config, "arm_sha256", None) or "").strip()
    if digest:
        return _digest_state(token_path, arm_source, digest, readonly)

    if not arm_source:
        # With no arm configured, the engine refuses each mutation (`governance.govern` reads only `armed`).
        # The gate thus enforces, and a refusal never says "not enforced".
        return ArmGateState(enforced=True, armed=False, reason=NO_PATTERN)

    # One path for both sides would report armed forever, with no error.
    if token_path and _same_path(token_path, arm_source):
        return ArmGateState(enforced=True, armed=False,
                            reason="misconfigured: the served token and the arm source are the "
                                   "same file, so the check would compare it to itself")

    served = credential.read_token(token_path)
    if served is None:
        return ArmGateState(enforced=True, armed=False,
                            reason="the served token is missing, unreadable, or not a regular file")
    if not served:
        # Else an empty token would match an empty arm source, because b"" == b"".
        return ArmGateState(enforced=True, armed=False, reason="the served token is empty")

    if _others_can_read(arm_source):
        # The arm source is the write token at rest. `secret_file` checks the mode of a served token before
        # Proximo sends it. Without this check, a 0644 arm source would arm while any user on the box could read it.
        return ArmGateState(enforced=True, armed=False,
                            reason="the arm source is group/other-accessible, so anything on this box "
                                   "could read the write token; chmod 600 it")
    expected = credential.read_token(arm_source)
    readonly_bytes = credential.read_token(readonly)
    if expected is not None and readonly_bytes is not None and expected == readonly_bytes:
        # Two paths can hold one secret. Then the served token equals the arm source when it equals the
        # read-only token, and the gate would read armed forever.
        return ArmGateState(enforced=True, armed=False,
                            reason="misconfigured: the arm source and the read-only source hold the "
                                   "same secret, so disarming could never change anything")
    if expected is None:
        return ArmGateState(enforced=True, armed=False,
                            reason="the arm source is missing, unreadable, or not a regular file")
    if served == expected:
        return ArmGateState(enforced=True, armed=True, reason="the served token is the arm source")

    # The gate already refuses. This branch only gives a clearer message.
    if readonly_bytes is not None and served == readonly_bytes:
        return ArmGateState(enforced=True, armed=False, reason="disarmed (serving the read-only token)")
    return ArmGateState(enforced=True, armed=False,
                        reason="the served token matches neither the arm nor the read-only source")


#: The start of the line of `doctor` when `disarm` has no token to put in place of a served credential.
NO_READONLY = "`disarm` has no read-only token to put back"


def no_readonly_said(config: Any) -> str | None:
    """The line of `doctor` for a remote that serves a token and names no `readonly_source`, else None.

    `disarm` puts the read-only token back. With no such token, `disarm` removes a served write credential.
    A login ticket is always one. It knows a token as one from `arm_source` or `arm_sha256`. With neither, it
    refuses and does not change a served token. PMG has no token to serve."""
    if getattr(config, "product", "") == "pmg" or not (getattr(config, "token_path", None) or "").strip():
        return None
    if (getattr(config, "readonly_source", None) or "").strip():
        return None
    names_write = (getattr(config, "arm_source", None) or "").strip() or (getattr(config, "arm_sha256",
                                                                                  None) or "").strip()
    return "the remote has no `readonly_source`" + (
        "" if names_write else "; it has no `arm_source` and no `arm_sha256` either, so `disarm` refuses and "
                               "leaves a served token as it is")


def token_sha256(data: bytes) -> str:
    """The SHA-256 of a token as `arm_sha256` names it, in lowercase hex, as `sha256sum` prints it.

    The hash covers the bytes without white space at the ends, as `read_token` reads a served file."""
    return hashlib.sha256(data.strip()).hexdigest()


def digest_matches(data: bytes, digest: str) -> bool:
    """True when `data` is the write token that `digest` names. The comparison takes constant time."""
    return bool(data.strip()) and hmac.compare_digest(token_sha256(data), digest)


def _digest_state(token_path: str, arm_source: str, digest: str, readonly: str) -> ArmGateState:
    """The arm state of a remote with `arm_sha256`: armed only if the SHA-256 of the served token is it.

    The box holds the digest, not the token, so nothing on the box can arm without the token that the operator
    keeps elsewhere. Each branch that cannot decide refuses."""
    if arm_source:
        return ArmGateState(enforced=True, armed=False,
                            reason="misconfigured: the remote has `arm_source` and `arm_sha256`; give one")
    served = credential.read_token(token_path)
    if served is None:
        return ArmGateState(enforced=True, armed=False,
                            reason="the served token is missing, unreadable, or not a regular file")
    if not served:
        return ArmGateState(enforced=True, armed=False, reason="the served token is empty")
    if digest_matches(served, digest):
        return ArmGateState(enforced=True, armed=True, reason="the served token is the write token of `arm_sha256`")
    readonly_bytes = credential.read_token(readonly)
    if readonly_bytes is not None and digest_matches(readonly_bytes, digest):
        return ArmGateState(enforced=True, armed=False,
                            reason="misconfigured: the read-only source is the write token of `arm_sha256`")
    if readonly_bytes is not None and served == readonly_bytes:
        return ArmGateState(enforced=True, armed=False, reason="disarmed (serving the read-only token)")
    return ArmGateState(enforced=True, armed=False,
                        reason="the served token is neither the write token of `arm_sha256` nor the read-only source")


# ---- Write the file that a door reads its credential from ----------------------------------------

def log_in(config: Any, user: str, ask: Callable[[str], str], served_path: str) -> int:
    """Log `user` in to the remote of `config` and serve the ticket at `served_path`. Return its issue time.

    The login is `POST /access/ticket`: the password, then the second factor when Proxmox asks for one. The reader
    of a served file reads the answer before the function writes it. The function thus never serves a ticket that
    the reader cannot read. The ticket never leaves this module. `ask` prompts the person. On EOFError or
    KeyboardInterrupt, the function sends nothing more and serves nothing.

    Errors:
    - A refused login raises the error of the wire client.
    - A ticket that cannot be served raises ProximoError.
    - A file that cannot be written raises OSError."""
    out = wire.ticket_login(config, user, ask("password: "))
    if "tfa_challenge" in out:
        out = wire.ticket_login(config, user, ask("second factor: "), tfa_challenge=out["tfa_challenge"])
    data = json.dumps({"ticket": out["ticket"], "csrf": out["csrf"], "box": config.base_url}).encode("utf-8")
    kind, cred = credential.credential_from_bytes(data)
    if kind != "ticket" or not isinstance(cred, dict):
        raise ProximoError(f"the vendor's ticket cannot be served: {cred}")
    serve(data, served_path)
    return int(cred["issued"])


def serve_file(src: str, served_path: str) -> None:
    """Copy `src` over `served_path` with `serve`.

    The function reads the whole source before it changes the served file, so an unreadable source leaves no
    truncated credential."""
    with open(src, "rb") as f:
        data = f.read()
    serve(data, served_path)


def serve(data: bytes, served_path: str) -> None:
    """Write `data` to `served_path` with mode 600, through a temporary file in the same directory and a rename.

    A door that reads the credential for each call thus sees the old bytes or the new bytes, never a partial
    write. The function makes a missing directory as private. A failure leaves no temporary file."""
    directory = os.path.dirname(os.path.abspath(served_path)) or "."
    if not os.path.isdir(directory):
        # A new state directory has no served/ directory, so make the directory of the token, as private.
        # A missing parent of it is an error for the operator to correct. When two runs of `arm` race,
        # the second finds the directory that the first made, and continues.
        try:
            os.mkdir(directory, 0o700)
        except FileExistsError:
            if not os.path.isdir(directory):
                raise
    fd, tmp = tempfile.mkstemp(prefix=".tok.", dir=directory)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as out:
            out.write(data)
        os.replace(tmp, served_path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
