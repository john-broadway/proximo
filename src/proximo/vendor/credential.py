"""The served credential: the one reader of the file that a door takes its token or its ticket from.

`arm.py` asks this module what the file holds, and `wire.py` sends it, so the two never disagree.
"""
from __future__ import annotations

import json
import os
import re
import stat
from typing import Any

from proximo.secret_file import register_secret

#: A token is an identity: Proxmox ships it with `expire` 0, as a standing credential with an ACL. A ticket is a
#: session: `POST /access/ticket` gives it, and it ends on its own after two hours. A person arms by logging in,
#: and the served file then holds the ticket. The arm check reads the issue time from the text of the ticket, in
#: hex seconds, which Proxmox signs. A job with no one at a keyboard uses a token pair instead.
TICKET_LIFETIME = 7200            # the lifetime of a ticket in seconds, fixed by Proxmox


TICKET_PREFIX = {"pve": "PVE", "pbs": "PBS", "pdm": "PDM"}   # the products whose client sends a ticket; PMG logs in


#: The exact form of a ticket of Proxmox: PREFIX:user@realm:<8 hex>::<base64 signature>. A user with `!` is a token,
#: not a login. A `!tfa!` mark is a challenge, never a credential. A string with any other byte is not a ticket.
#: For a header with a newline, h11 repeats the whole ticket in its error.
TICKET_RE = re.compile(r"^(PVE|PBS|PDM|PMG):([^:!\s@]+@[^:!\s@]+):([0-9A-Fa-f]{8})::([A-Za-z0-9+/=_-]+)$")


PRINTABLE = re.compile(r"^[!-~]+$")


def read_token(path: str) -> bytes | None:
    """The stripped bytes of a readable regular file, else None, which never reads as armed.

    The function refuses a directory by name. ``open()`` would raise IsADirectoryError, which also fails closed,
    but this way the failure is clear.
    """
    if not path:
        return None
    try:
        st = os.stat(path)
        if not stat.S_ISREG(st.st_mode):
            return None
        with open(path, "rb") as f:
            data = f.read().strip()
        register_secret(data.decode("utf-8", errors="replace"))  # the arm token is a token
        return data
    except OSError:
        return None


def served_credential(path: str) -> tuple[str, Any]:
    """What the served file holds, as the arm check and the client both read it.

    The result is ("token", bytes), ("ticket", {ticket, csrf, box, prefix, user, issued}) or ("unreadable", why).
    `proximo-shell arm` writes a ticket file as JSON `{"ticket", "csrf", "box"}`. The function reads `issued` from
    the text of the ticket (`PREFIX:user@realm:<hex seconds>::<sig>`), so Proximo stores no time of its own.
    A TFA challenge (`PREFIX:!tfa!...`) is never a served credential."""
    raw = read_token(path)
    if raw is None:
        return "unreadable", "the served credential is missing, unreadable, or not a regular file"
    return credential_from_bytes(raw)


def credential_from_bytes(raw: bytes) -> tuple[str, Any]:
    """`served_credential` on bytes that the caller has.

    `arm` reads the answer of Proxmox with this before it serves it, so it never writes what the reader refuses."""
    if not raw:
        return "unreadable", "the served credential is empty"
    if raw[:1] != b"{":
        return "token", raw
    try:
        doc = json.loads(raw)
    except ValueError:
        return "unreadable", "the served ticket file is not JSON"
    if not isinstance(doc, dict):
        return "unreadable", "the served ticket file is not a JSON object"
    ticket, csrf, url = doc.get("ticket"), doc.get("csrf"), doc.get("box")
    if not (isinstance(ticket, str) and ticket and isinstance(csrf, str) and csrf and isinstance(url, str) and url):
        return "unreadable", "the served ticket file lacks ticket, csrf or box"
    fields = ticket_fields(ticket)
    if fields is None:
        return "unreadable", "the served ticket is not a vendor ticket"
    if not PRINTABLE.match(csrf):
        return "unreadable", "the served CSRF token is not one a header can carry"
    if not remote_url(url):
        return "unreadable", "the served ticket names no box"
    register_secret(ticket)
    register_secret(csrf)
    prefix, user, issued = fields
    return "ticket", {"ticket": ticket, "csrf": csrf, "box": remote_url(url), "prefix": prefix, "user": user,
                      "issued": issued}


def ticket_fields(text: object) -> tuple[str, str, int] | None:
    """(prefix, user, issued) when `text` is exactly a ticket of Proxmox, else None."""
    m = TICKET_RE.fullmatch(text) if isinstance(text, str) else None     # use fullmatch: `$` accepts a last newline
    return (m.group(1), m.group(2), int(m.group(3), 16)) if m else None


def raw_is_ticket_shaped(path: str) -> bool:
    """True when the served file starts with `{`, as a ticket file does.

    A bad ticket file then fails closed with its own message, and the arm check does not compare it as a token."""
    raw = read_token(path)
    return raw is not None and raw[:1] == b"{"


def remote_url(value: object) -> str:
    """A `base_url` as the identity of a box, stripped and with no slash at the end, or "" for no URL."""
    return value.strip().rstrip("/") if isinstance(value, str) else ""
