"""What a read leaves on this machine, and the answer that Proximo makes from it (`since=`).

Two keepers each take a read: the store keeps a snapshot of a list, and the memory of the estate keeps where a
thing is and what uses it.
"""
from __future__ import annotations

from typing import Any

from proximo.core import arguments, envelope, gates, governance, ledger_row
from proximo.core.call import Call
from proximo.core.ledger import LedgerConfig
from proximo.errors import ProximoError
from proximo.estate import memory, store
from proximo.operator import settings
from proximo.vendor import arm


def served_id(call: Call) -> str | None:
    """The public id of the served token (`arm.served_id`: `user@realm!name`, never a secret byte), for a read
    that feeds a form of the memory where the rights of the token decide what is gone. For each other read, and
    for an id that cannot be read, it returns None and reads nothing more. It never raises."""
    row = call.row
    try:
        form = memory.shape(row.product)
        if form is None or not form.token_sight or row.path not in form.feeds or not memory.enabled():
            return None
        return arm.served_id(call.config)
    except Exception:  # noqa: BLE001 -- not known is an answer here
        return None


def keep(call: Call, data: Any, *, fields: str | None = None, evaluating: bool = False,
         who: str | None = None) -> None:
    """Give the answer of a read to the memory and to the store. A keeper that fails never fails the read and
    never stops the other keeper.

    The memory gets the answer with its secrets withheld, never the raw answer, and how the read was asked: a
    read of some fields (`fields`) or a read of the core for its verdict (`evaluating`) does not list each thing,
    so it retires none. `who` is the id of the token from before the read, and it reads the id again. If the two
    differ, a door was armed or disarmed between them, and the memory gets no id."""
    row = call.row
    try:
        if row.path in memory.feeds(row.product) and memory.enabled():
            shown, _ = envelope.withhold(data, row.secret)
            subset = None if fields is None or fields.strip().lower() == "all" else fields
            if who is not None and served_id(call) != who:
                who = None
            memory.feed(_ledger(call), row.product, ledger_row._remote_url(row, call.config), row.path,
                        arguments.bind(row, call.path), call.args, shown, source=row.key, untrusted=row.untrusted,
                        fields=subset, evaluating=evaluating, who=who)
    except Exception:  # noqa: BLE001, S110 -- see the docstring
        pass
    if not store.enabled() or not isinstance(data, list):
        return
    try:
        rows, _ = envelope.withhold(data, row.secret)
        records = [lean(r) for r in rows if isinstance(r, dict)]
        if rows and not records:
            return
        store.keep(settings.store_directory(_ledger(call)), row.product,
                   ledger_row._remote_url(row, call.config), call.path,
                   call.args, records)
    except Exception:  # noqa: BLE001, S110 -- see the docstring
        pass


def recall(call: Call, since: str, note: dict[str, Any] | None = None) -> dict[str, Any]:
    """What changed in a list since a time (`since=`), from the snapshots of the store. Proximo sends nothing to
    Proxmox."""
    row = call.row
    try:
        if not store.enabled():
            raise ProximoError("the store is off on this box (PROXIMO_STORE); since= needs it")
        answer = store.changes(settings.store_directory(_ledger(call)), row.product,
                               ledger_row._remote_url(row, call.config),
                               call.path, call.args, since)
    except ProximoError as exc:
        call.write("refuse", "refused", {"reason": str(exc), "needs": "store"})
        raise
    # A kept row of an untrusted read is the text that a guest wrote. So this answer marks the session and is
    # fenced, as the answer of the read is.
    governance._taint_before_the_wire(row, call.ledger_config, call.path, call.ran_on)
    landed = call.write("recall", "ok",
                        {"source": "store", **answer["counts"], **ledger_row._untrusted_detail(row)})
    answer = {**answer, **(note or {}), **envelope._read_lost(landed)}
    if row.untrusted and gates.fence_on():
        answer["changes"] = gates.fence(row.key, answer["changes"])
    return {"method": row.method, "product": row.product, "access": row.access,
            "derived": True,           # Proximo made this answer from what it kept
            "published_path": row.path, "path": call.path,
            "untrusted": row.untrusted, **answer}


def _ledger(call: Call) -> str:
    """The path of the ledger. The memory and the store sit beside it."""
    return (call.ledger_config or LedgerConfig.from_environment()).ledger_log_path


def lean(row: dict) -> dict:
    """A row of a list as the store keeps it: its names, states and ids. A number is a counter and drops, unless
    its key names an id. A row that keeps nothing stays whole."""
    kept = {k: v for k, v in row.items()
            if isinstance(v, (str, bool)) or v is None or k == "id" or k.endswith("id")}
    return kept or row
