"""The download lane: a byte stream that Proxmox serves goes to the disk of this host, never into an answer.

Five published GETs answer bytes, not JSON. They give a file out of a backup (PVE, PBS), a PBS blob or index,
or a quarantined mail (PMG). The lane writes the bytes under PROXIMO_RESTORE_DIR, in a new private directory, up
to PROXIMO_RESTORE_MAX_BYTES. It answers the local path, the byte count and the sha256, never the bytes. A backup
holds guest secrets, which must not be in a transcript. The lane is opt-in, as each lane that touches this host
(PROXIMO_ENABLE_DOWNLOAD).

The local name comes from the caller, never from Proxmox. An attacker writes the `Content-Disposition` of a
quarantined mail, and guests write the names in a list. The name is the basename of the argument of the
caller, with each control byte and separator replaced. The file is in a directory that only this process made, and
`O_EXCL` and `O_NOFOLLOW` stop an overwrite or a write through a link. Each refusal or error removes the partial
file and the empty directory.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import os
import re
import secrets
import time
from typing import Any

import httpx

from proximo.errors import ProximoError
from proximo.vendor import wire

DIR_ENV = "PROXIMO_RESTORE_DIR"
CAP_ENV = "PROXIMO_RESTORE_MAX_BYTES"
DEFAULT_DIR = "~/.local/state/proximo/restores"
_DEFAULT_MAX = 256 * 1024 * 1024
TIMEOUT = httpx.Timeout(600.0, connect=30.0)   # a restore of a VM image boots a restore VM on the node
#: The arguments that name the thing to download, one for each kind of path:
#: - `filepath`: a path inside a backup (pve, pbs pxar), in base64 on the wire;
#: - `file-name`: a file in a snapshot (pbs download, download-decoded);
#: - `mailid`: the id of a quarantined mail (pmg).
NAME_ARGS = ("filepath", "file-name", "mailid")
_UNSAFE = re.compile(r"[\x00-\x1f\x7f/\\]")


def settings() -> tuple[str, int]:
    """(download directory, maximum bytes) from the environment.

    A maximum that is not a positive integer gives a refusal."""
    d = os.path.expanduser(os.environ.get(DIR_ENV) or DEFAULT_DIR)
    raw = os.environ.get(CAP_ENV)
    if raw is None or raw == "":
        return d, _DEFAULT_MAX
    # Accept digits only, because int() would read "1_0" as ten and "-1" as a number.
    cap = int(raw.strip()) if raw.strip().isdigit() else 0
    if cap <= 0:
        raise ProximoError(f"{CAP_ENV} must be a positive integer of bytes, got {raw!r}")
    return d, cap


def _truthy(v: Any) -> bool:
    return str(v).strip().lower() in ("1", "true", "yes", "on")


def local_name(args: dict[str, Any]) -> str:
    """The name of the file on this host.

    It is the basename of the naming argument of the caller. The function first decodes a base64 `filepath`, as
    Proxmox reads it. It replaces each separator and control byte and keeps 200 bytes at most.
    An empty name, `.` and `..` become `download`. It adds `.tar.zst` when the caller asks for tar."""
    key, raw = next(((k, str(args[k])) for k in NAME_ARGS if args.get(k) not in (None, "")), ("", ""))
    if key == "filepath":     # only a filepath is in base64 on the wire; a mail id is plain text
        try:
            decoded = base64.b64decode(raw, validate=True).decode("utf-8", "replace")
            raw = decoded or raw
        except (binascii.Error, ValueError):
            pass
    base = _UNSAFE.sub("_", raw.rstrip("/").rsplit("/", 1)[-1])
    base = base.encode("utf-8")[:200].decode("utf-8", "ignore")    # count bytes, as the filesystem does
    if base in ("", ".", ".."):
        base = "download"
    if _truthy(args.get("tar")):
        base += ".tar.zst"
    return base


def make_landing(dest_dir: str, name: str) -> str:
    """Make `<dest_dir>/download-<utc>-<rand>/` (0700) and a new 0600 file in it. Return the path of the file.

    `O_EXCL` and `O_NOFOLLOW` stop an overwrite or a write through a link."""
    os.makedirs(dest_dir, mode=0o700, exist_ok=True)
    if os.stat(dest_dir).st_mode & 0o077:      # `exist_ok` does not change the mode, and the directory is private
        os.chmod(dest_dir, 0o700)
    sub = os.path.join(dest_dir, f"download-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{secrets.token_hex(3)}")
    os.mkdir(sub, 0o700)
    path = os.path.join(sub, name)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    except OSError:
        os.rmdir(sub)
        raise
    os.close(fd)
    return path


def pull(client: wire.Client, path: str, params: dict[str, Any]) -> tuple[dict[str, Any], int]:
    """Stream `GET path` into a new private file. Return ({path, bytes, sha256}, the maximum bytes)."""
    dest_dir, cap = settings()
    dest = make_landing(dest_dir, local_name(params))
    try:
        return _stream(client, path, params, dest, cap), cap
    except BaseException:
        try:
            os.rmdir(os.path.dirname(dest))   # this process made it; it is empty after the partial file goes
        except OSError:
            pass
        raise


def _stream(client: wire.Client, path: str, params: dict[str, Any], dest: str, cap: int) -> dict[str, Any]:
    """Write the bytes into `dest`, up to `cap`.

    The function refuses a `Content-Length` over `cap` before the first byte. It also counts the bytes during the
    stream, because the header is usually absent. On 401, a product with a ticket logs in again one time, as
    `wire.Client.call` does. Each refusal or error removes the partial file."""
    h = hashlib.sha256()
    n = 0
    try:
        for attempt in (1, 2):
            with client._client.stream("GET", path, headers=client._headers(False),
                                       params=wire._form(params), timeout=TIMEOUT) as r:
                if r.status_code == 401 and client.spec.get("auth") == "ticket" and attempt == 1:
                    client._relogin()
                    continue
                if r.status_code != 200:
                    # Only a 200 is a download. A 3xx or a 204 would write an empty file or an HTML "moved" page,
                    # and the receipt would say ok. The error does not repeat the body. The text of a 401 can
                    # hold the credential, and an attacker writes the text of a quarantined mail. The operator
                    # needs the status, and the receipt holds it.
                    r.read()
                    raise ProximoError(f"download refused by the API: HTTP {r.status_code}; "
                                       "the body is not echoed")
                declared = r.headers.get("content-length")
                if declared and declared.isdigit() and int(declared) > cap:
                    raise ProximoError(f"download is {declared} bytes, over {CAP_ENV}={cap}; "
                                       "raise the cap or pull a smaller path")
                with open(dest, "wb") as out:
                    for chunk in r.iter_bytes():
                        n += len(chunk)
                        if n > cap:
                            raise ProximoError(f"download passed {CAP_ENV}={cap} while streaming (no length "
                                               "header); partial removed, raise the cap or pull a smaller path")
                        h.update(chunk)
                        out.write(chunk)
                return {"path": dest, "bytes": n, "sha256": h.hexdigest()}
        raise ProximoError("download refused by the API: HTTP 401 after one re-login")
    except BaseException:
        try:
            os.unlink(dest)
        except OSError:
            pass
        raise
