"""Whether a call can run: the table of each published path and the verdict of the core on one call.

`table` holds each row. `govern` gives the verdict. The rest is what the plan and the call judge in the same
way: the arguments, the notes and the mark of an untrusted read.
"""
from __future__ import annotations

import os
from collections.abc import Mapping
from functools import cache
from types import MappingProxyType
from typing import Any

from proximo.core import arguments, gates, ledger_row, path_check
from proximo.core.ledger import LedgerConfig
from proximo.core.row import READ, Row, Verdict, row_of
from proximo.errors import ProximoError
from proximo.operator import settings
from proximo.vendor import api_tree, arm, pct, wire
from proximo.vendor.wire_error import wire_error


@cache
def table() -> Mapping[tuple[str, str, str], Row]:
    """The governance table, keyed by (product, method, path): each row of the one JSON file.
    `scripts/build_proximo_json.py` generates it from the schema of the vendor and the authored records
    (`records/`) and refuses there a line that would do nothing. Nobody edits it by hand."""
    rows = api_tree.published()["rows"]
    index = {(r["product"], r["method"], r["path"]): r for r in rows}
    out = {key: row_of(r) for key, r in index.items()}
    # A read-only view. `@cache` makes each door in the process share this object. With a plain dict, one caller
    # could change a row of the table and authorize a change for all of them.
    return MappingProxyType(out)


def _at(product: str, method_and_path: str) -> Row:
    """The row on `product` that an authored `METHOD /path` names (the `net` of a row)."""
    method, _, path = method_and_path.partition(" ")
    return table()[(product, method, path)]


def govern(row: Row, *, config: wire.Remote, path: str | None = None,
           args: dict[str, Any] | None = None, ledger_config: Any = None,
           consent_covered: bool = False) -> Verdict:
    """What the core says about a call to this path. It has no side effects: it reads state and changes
    nothing.

    HELD and ARM come first. Then these come, in this order:
    - CONTAIN
    - the retired SCOPE and LEASE switches: refused while set, because the ACL and token `expire` of the vendor
      do that job
    - the value of PROXIMO_CONSENT_SAME_USER
    - FORBID
    - TAINT: a wall after an untrusted read, which no consent lifts
    - CONSENT: a look at the grant, never a use of it; mandatory after taint if the operator set it

    `path` and `args` are what the call would send, and FORBID reads the arguments and CONSENT the id.
    Without them the verdict is about the path alone. `ledger_config` names the ledger whose directory holds the
    taint marker; if absent, the environment names it. `consent_covered` drops only the two CONSENT checks.
    `execute` sets it for the snapshot of a command that passed its own, and for a rollback on the API
    (`safety_net._has_api_net`).

    It judges the spelling of the path before each gate reads it, so a `%0A` in a value cannot reach FORBID as
    two values. A bad spelling raises, as in `resolve`, because a plan of a malformed path has no verdict.
    """
    if path is not None:
        path_check.reject_malformed(path, allow_placeholders=True)
    if row.excluded:
        return Verdict(False, f"{row.method_and_path} is a protocol tunnel, not a REST operation", None)
    if row.gate:
        # A gated row is served only through its lane, and each lane is opt-in. The core serves the agent subtree
        # if the operator opts in and allowlists the guest, and a byte stream if the download lane is on. It judges
        # the opt-in on the VMID that the concrete path binds, so a template path is refused and never matches `*`.
        # A row that passes goes on to arm and the gates, as any change does.
        lane = row.lane
        if lane is not None:
            concrete = path_check.canonical(path) if (path and "{" not in path) else None
            bound = arguments.bind(row, concrete) if concrete else {}
            # the id of the download lane is the concrete path: there is no guest to allowlist
            ident = concrete if lane == "download" else bound.get("node" if lane == "node" else "vmid")
            refusal = gates.opt_in_refusal(lane, ident)
            if refusal is not None:
                return Verdict(False, refusal.reason, refusal.needs, detail=refusal.detail)
            if lane == "download":
                return Verdict(True, "download: the bytes land on this host under the cap, never in an answer")
        else:
            return Verdict(False, f"{row.method_and_path} is gated: {row.gate}", None)
    if row.held:
        # A judged refusal, before arm. The sentence says why Proximo does not open this path. Examples are
        # a login ticket that gets past each gate, or a batch of calls that the engine does not see. To open it,
        # a person removes its line from [held].
        # It stands before the verdict of a read: Proxmox publishes a GET that destroys (PBS,
        # `/tape/media/destroy`), and a GET passes as a read with no plan, no arm and no capture.
        return Verdict(False, f"{row.method_and_path} is held: {row.held}", "held")
    if row.access == READ:
        return Verdict(True, "read")
    if getattr(config, "product", row.product) != row.product:
        # Arm is about the remote of this row. A pve remote must not arm a pbs change, for example
        # when its served token is its own arm source.
        return Verdict(False, f"{row.method_and_path} is {row.product}; the remote given is {config.product}",
                       None)
    state = arm.arm_state(config)
    if not state.armed:
        return Verdict(
            False,
            f"{row.method_and_path} mutates and the operator is not armed ({state.reason or 'disarmed'})",
            "arm",
        )
    called = path_check.canonical(path) if path else row.path
    args = dict(args or {})
    cid = gates.consent_id(row.product, row.method, row.path, called, args,
                           url=config.base_url or "")
    ledger_dir = _ledger_directory(ledger_config)
    for refusal in (
        gates.contain_refusal(),
        settings.retired_refusal(),
        gates.same_user_refusal(),
        gates.forbid_refusal(row.product, row.method, called, args,
                             extra=config.forbid),
        gates.taint_refusal(ledger_dir, row.product, row.method, called, args),
        None if consent_covered else gates.taint_consent_refusal(ledger_dir),
        None if consent_covered else gates.consent_refusal(cid, ledger_dir or "."),
    ):
        if refusal is not None:
            detail = dict(refusal.detail)
            if refusal.needs == "consent" and gates.taint_mandatory(ledger_dir):
                detail["taint_required"] = True   # the verdict is the same; this tells why consent is mandatory
            return Verdict(False, refusal.reason, refusal.needs, cid, detail)
    return Verdict(True, "mutate", consent_id=cid)


def _route_refusal(row: Row, path: str | None, config: wire.Remote, verdict: Verdict) -> Verdict | None:
    """A shell row on a named remote needs an ssh destination for the node of its path. It returns the
    refusal if there is none (needs=config), else None. A template path is a preview and has no node to
    route."""
    if row.wire != "ssh" or not path or "{" in path or not (verdict.allowed or verdict.needs in ("arm", "consent")):
        return None
    try:
        pct.resolve_destination(config, path_check.canonical(path))
    except ProximoError as exc:
        return Verdict(False, str(exc), "config", consent_id=verdict.consent_id)
    return None


def _argument_fault(row: Row, path: str | None, args: dict[str, Any], verdict: Verdict) -> ProximoError | None:
    """What is wrong in the arguments of a call, or None. The plan and the call both use it, so they say the
    same thing, armed or not. The caller can fix an argument without an operator, so it comes before arm and
    consent. A refusal that no argument can fix (a tunnel, a gate, a wall) keeps its words, and this judges
    nothing."""
    if not (verdict.allowed or verdict.needs in ("arm", "consent")):
        return None
    try:
        arguments._check_names(args)
        if path and "{" not in path:
            if (twice := arguments._given_twice(row, arguments.bind(row, path), args)) is not None:
                return ProximoError(twice)
        arguments.check_args(row, args)
    except ProximoError as exc:
        return exc
    return None


# ---- the notes of a plan (notes.toml) ------------------------------------------------------------------
#
# A note says an effect that Proxmox does not say (a restore without `unique` keeps the identity of the archive).
# Its condition reads only the arguments of the call, never a read. So less knowledge never gives a quieter plan,
# and `execute` judges it the same way for the receipt. It is advice and changes no verdict.


def notes_held(row: Row, args: Mapping[str, Any]) -> list[dict[str, str]]:
    """The notes of the row whose condition these arguments can meet, in authored order. Only a certain answer
    hides a note: a `given` name that is certainly absent, or a `not_given` name that is certainly given. An
    uncertain case shows the note, which is the safe direction for advice."""
    return [{"says": n["says"]} for n in row.notes
            if n.get("always") is True
            or (not any(arguments._given(row, k, args) is False for k in n["given"])
                and not any(arguments._given(row, k, args) is True for k in n["not_given"]))]


# ---- TAINT ----------------------------------------------------------------------------
# A row carries its classification (`taint.toml`), and the engine marks the session before the request, for a
# read and for a change. So a call that raises still marks it, because an error body can hold text of an attacker.
# A marker that cannot be written gives a refusal with a receipt. With each PROXIMO_TAINT_* unset, Proximo reads
# and writes no marker, and only the `untrusted` label of the envelope remains.

def _ledger_directory(ledger_config: Any) -> str:
    """The directory of the marker: that of the ledger, from the environment if no config is given."""
    return os.path.dirname((ledger_config or LedgerConfig.from_environment()).ledger_log_path or "")


def _taint_before_the_wire(row: Row, ledger_config: Any, called: str, ran_on: ledger_row.RanOn,
                           judging: bool = False, mutation: bool = False) -> None:
    """Mark the session tainted before Proximo can serve an untrusted answer. The answer is that of a read or of a
    change (the output of an exec, an answer of a guest agent). A `judging` read of the engine (see `execute`)
    marks nothing, because the caller does not get it. A change marks before anything is spent, so a marker that
    cannot be written refuses it and keeps its grant, rate slots and net."""
    if judging or not (row.untrusted and gates.taint_tracking_on()):
        return
    ledger_dir = _ledger_directory(ledger_config)
    try:
        if not ledger_dir:
            raise OSError("the ledger has no directory to hold the taint marker")
        gates.mark_tainted(ledger_dir, row.key)
    except Exception as exc:  # noqa: BLE001 -- any failure to mark is a refusal to serve
        what = "call was not run" if mutation else "read was not served"
        kind = "returns untrusted bytes" if mutation else "is an untrusted read"
        reason = (f"{row.key} {kind} and the taint marker could not be written ({type(exc).__name__}); "
                  f"the {what} (fail-closed)")
        ledger_row.write(ledger_config, "refuse", row, outcome="refused",
                detail={"reason": reason, "needs": "taint", **wire_error(exc)},
                called=called, ran_on=ran_on)
        raise ProximoError(reason) from exc
