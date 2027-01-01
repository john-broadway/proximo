"""What a process that runs as the user of the door can reach, outside the protection of the pillars.

The pillars hold against a caller that comes through the door. A process that runs as the same Unix user as the
door does not come through it. Such a process can:

- edit the env file for the next start;
- rewrite the ledger with the key that is beside it;
- read the arm source;
- replace the operator's words.

A check of the owner cannot stop that, because the process and the door have the same owner.

`proximo-shell doctor` reports it as one advisory flag. The flag names the kinds of file and never their paths,
so a hijacked session does not learn where the switches are. It fires on almost every system, because a door
owns the ledger key that it creates. That is correct. SECURITY.md, on the hardened deployment, says what an
operator can put out of the reach of this user. This flag does not claim to know which of it your host has done.
It checks only ownership and write permission. It does not see a file that this user can only read.
It is advice and never a refusal.
"""
from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from typing import Any

from proximo.operator import settings

#: The first words of the flag. `doctor` treats a flag that starts with them as advice.
ADVISORY = ("the door's own user can write",)


def _mine(path: str | None) -> bool:
    """Return True when the user of this process owns the file or can write it.

    A path that `os.stat` cannot read does not count: nobody owns an absent env file."""
    if not path:
        return False
    full = os.path.expanduser(path)
    try:
        st = os.stat(full)
    except OSError:
        return False
    return st.st_uid == os.geteuid() or os.access(full, os.W_OK)


def _arm_sources() -> list[str | None]:
    """Return the `arm_source` of each remote in the sites file.

    If Proximo cannot read the file, return none: a door does not start with such a file, and the doctor reports it."""
    from proximo.operator import sites  # noqa: PLC0415 -- this module stays importable alone
    try:
        found = sites.load()
    except Exception:  # noqa: BLE001 -- the check must never stop a refusal
        return []
    return [fields.get("arm_source") for remotes in found.values() for fields in remotes.values()
            if isinstance(fields.get("arm_source"), str)]


def station(ledger_config: Any, flags: list[str], more: Mapping[str, Sequence[str | None]] | None = None) -> list[str]:
    """Return the kinds of file with authority that the user of this door can write, and add one flag for them.

    `more` holds kinds that only the caller knows: only the doors and the doctor know that the operator's words
    exist."""
    held = {
        "the env file": [os.environ.get(settings.PATH_ENV) or settings.DEFAULT_PATH],
        "the ledger key": [getattr(ledger_config, "ledger_key_path", None)
                           or os.path.join(os.path.dirname(ledger_config.ledger_log_path) or ".", "audit.key")],
        "an arm source": _arm_sources(),
        **(more or {}),
    }
    kinds = [kind for kind, paths in held.items() if any(_mine(p) for p in paths)]
    if kinds:
        flags.append(f"{ADVISORY[0]}: {', '.join(kinds)}. A process running as this same user is not "
                     "through the door and can change what is listed; SECURITY.md (the hardened deployment) "
                     "says what can be put out of its reach")
    return kinds
