"""Who asked: the name tag and the door that each ledger row holds.

The operator gives the name (`PROXIMO_PRINCIPAL`) to the process of a door. It is identity, never authority: the
Proxmox token and the gates decide what a call can do, and this names who asked. A ledger row from before can
have `via: verified`, which means that Proximo then read a signed badge of the caller.
"""
from __future__ import annotations

import os

_MAX_ID_LEN = 120

# The name of the door that this process serves. A process that is not a door (a script that imports the core)
# has none, and its rows name no door.
_door: str | None = None


def sanitize_id(raw: str) -> str:
    """A printable, single-line text with a length limit, by the same rule as `ledger.clean`."""
    cleaned = "".join(ch for ch in raw if ch.isprintable() and ch not in "\r\n")
    return cleaned.strip()[:_MAX_ID_LEN]


def process_principal() -> str | None:
    """The name tag that the operator declares (``PROXIMO_PRINCIPAL``), or None if it is unset or blank."""
    raw = os.environ.get("PROXIMO_PRINCIPAL", "")
    return sanitize_id(raw) or None


def set_serving_door(door: str) -> None:
    """Set the name of the door that this process serves: `mcp-stdio`, `mcp-http`, `rest`, `a2a` or `shell`. A
    door sets it one time when it starts."""
    global _door
    _door = sanitize_id(door) or None


def ledger_principal() -> dict | None:
    """The ``principal`` object of a ledger row: the name tag of the operator and the door that ran the call. With
    no name tag, the row still names the door (`door` alone, no `id`). `door` is there only if a door named itself
    (`set_serving_door`). None in a process that is not a door and has no name tag."""
    door = {"door": _door} if _door else {}
    tag = process_principal()
    return {"id": tag, "via": "spawn", **door} if tag else door or None
