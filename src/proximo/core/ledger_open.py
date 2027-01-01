"""Open the ledger of one site: with its key, with an old log put aside and with the anchor after each write."""
from __future__ import annotations

import os
import warnings
from typing import Any

from proximo.core import anchor
from proximo.core.ledger import Ledger, detect_mode, load_or_create_key, refuse_old_names, seal_and_rotate
from proximo.secret_file import refuse_exposed_secret


def key_path_of(config: Any) -> str:
    """The path of the key of the ledger of `config`: `config.ledger_key_path`, else `audit.key` beside the log."""
    return os.path.expanduser(
        config.ledger_key_path or os.path.join(os.path.dirname(config.ledger_log_path) or ".", "audit.key"))


def refuse_exposed_key(config: Any) -> None:
    """Raise `RuntimeError` when the group or others can access the key file. A key that is not there yet passes.

    Each door calls this at its start (`start.refuse_surfaces`), so a door with such a key serves no call."""
    refuse_exposed_secret(key_path_of(config), "ledger key file")


def open_ledger(config: Any) -> Ledger:
    """Build the Ledger for `config`, keyed with the key at `config.ledger_key_path` if set, else
    `<logdir>/audit.key`. It first seals and rotates an unkeyed or mixed log (it archives, never deletes). If it
    cannot create the key, it raises, because there is no unkeyed fallback. It refuses a key file that the group
    or others can access, as each loader of a secret does.
    """
    refuse_old_names()
    log = config.ledger_log_path
    key_path = key_path_of(config)
    refuse_exposed_key(config)
    try:
        key = load_or_create_key(key_path)
    except (OSError, ValueError) as e:
        raise RuntimeError(
            f"cannot create the ledger key at {key_path}: {e}; the ledger is keyed, always: "
            "fix the key path (PROXIMO_LEDGER_KEY_PATH) or its directory's permissions"
        ) from e
    mode = detect_mode(log, key)
    if mode in ("unkeyed", "mixed"):
        archive_path, sealed_head = seal_and_rotate(log, key)
        ledger = Ledger(log, key=key)
        # Only the process that rotates the log warns. A process that starts at the same time gets ("", head), so it
        # must not warn "archived to <empty>".
        if archive_path:
            what = ("the prior mixed log (keyed rows with unkeyed rows appended by a writer that "
                    "bypassed open_ledger)" if mode == "mixed" else "the prior unkeyed log")
            warnings.warn(
                f"PROVE ledger upgraded to keyed mode: {what} "
                f"(head {sealed_head[:12]}...) was sealed and archived to {archive_path}, and a new "
                f"keyed log was started (head {ledger.head()}). Verify the archive with "
                f"proximo_ledger_verify(archive=<its name>); if you pin PROXIMO_LEDGER_EXPECTED_HEAD, "
                f"re-pin it to this new head.",
                stacklevel=2,
            )
        return _set_anchor(ledger)
    return _set_anchor(Ledger(log, key=key))


def _set_anchor(ledger: Ledger) -> Ledger:
    """Set the ledger to write its head to the off-box anchor after a write, if one is configured
    (core/anchor.py: at most one time in an interval). With none, the hook refuses an old name of a variable,
    reads the name of the sink and does nothing."""
    ledger.after_write = anchor.after_write
    return ledger
