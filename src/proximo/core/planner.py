"""The plan of a call: the verdict, the parameters that Proxmox publishes and the object as it is."""
from __future__ import annotations

import contextlib
from collections.abc import Mapping
from typing import Any

from proximo import echo
from proximo.core import (
    arguments,
    engine,
    gates,
    governance,
    ledger_row,
    published_rule,
    safety_net,
    target_state,
)
from proximo.core.row import READ, RULE_NOT_CARRIED, Row, Verdict
from proximo.errors import ProximoError
from proximo.vendor import download, wire


def plan(row: Row, args: dict[str, Any] | None = None, path: str | None = None, *,
         config: wire.Remote, ledger_config: Any = None, env: dict[str, Any] | None = None,
         detail: str | None = None, captured: bool = False) -> dict[str, Any]:
    """The verdict, the published schema and, for a change, the object as it is.

    The plan writes no receipt. The receipt of a change is the `executing` row that `execute` writes, which holds
    this preview. The before-state on the chain is the UNDO capture at execute time. The plan of a change
    reads the state of the object through `execute`: recorded, secrets hidden, marked as tainted and with a limit,
    if the box holds a credential. Without one, the plan gives the verdict and says why `current` is missing. If
    consent is set, the plan names the grant file that an operator creates. `env` is the envelope of the twin if
    the caller holds it, so the plan does not read twice. A restore holds it, because it reads the object to
    build its arguments.

    `published_parameters` holds the whole spec of the vendor for each parameter that the caller gave or lacks
    and needs. `parameters_more` counts the rest, and each door says how to ask for them. `detail` asks for the
    full schema of named parameters ('name,memory') or of each one ('all').
    """
    args = dict(args or {})
    # Check before anything is read, built or written. With `captured`, the arguments are from an undo capture,
    # so they are values of the vendor, not of a caller: the plan shows them as they are (a vendor can send a lone
    # surrogate), and `execute` refuses to send what it cannot encode.
    echo.check_encodable(path=path, args=None if captured else args, fields=detail)
    arguments._check_names(args)                            # check the names of the caller as execute does
    arguments._check_words(detail)
    verdict, path, node, view, live = _judge(row, args, path, config, ledger_config, env)
    out = {
        "method": row.method, "published_path": row.path, "product": row.product,
        "access": row.access,
        **_published(row, args, path), "untrusted": row.untrusted, "channel": row.channel,
        "allowed": verdict.allowed, "reason": verdict.reason, "needs": verdict.needs,
        **({"refusal": verdict.detail["refusal"]} if verdict.detail.get("refusal") else {}),
        # As the receipt holds them: a secret-named argument as a fingerprint, never raw, and each other value
        # whole. The consent id binds the arguments as sent, and the door escapes a hidden character.
        "arguments": ledger_row.ledgered(args, None, ledger_row._plan_rule(row)) if args else args,
        **_parameters_of(row, args, path, detail),
    }
    if node:
        out["default_node"] = {"node": node, "from": arguments.NODE_FROM, "path": path}
    if held := governance.notes_held(row, args):
        out["notes"] = held
    if verdict.consent_id:
        _say_consent(out, verdict.consent_id, ledger_config)
    if view is not None:
        out.update(safety_net._safety_net_plan(row, view))
    elif row.net and safety_net._snapshot_on(row, args):
        out["also"] = _snapshot_note(row.product, row.net["snapshot"])
    if live is not None:
        # the object as it is and the whole diff; the door escapes a hidden character
        out.update(live)
    if row.lane == "download" and verdict.allowed:
        out["download"] = _download_place()
    return out


def _judge(row: Row, args: dict[str, Any], path: str | None, config: wire.Remote, ledger_config: Any,
           env: dict[str, Any] | None) -> tuple[Verdict, str | None, str | None, Any, dict[str, Any] | None]:
    """Judge the call for its plan. Return the verdict and what the plan read to reach it.

    The other four values are the path, the default node, the view of the safety net and the object as it is."""
    unnamed: ProximoError | None = None
    try:
        path, node = arguments.default_node(row, path, args, config)
    except ProximoError as exc:
        path, node, unnamed = path, None, exc
    verdict = governance.govern(row, config=config, path=path, args=args, ledger_config=ledger_config,
                     consent_covered=safety_net._has_api_net(row))
    if unnamed is not None:
        verdict = Verdict(False, str(unnamed), "config")
    route_refused = False
    if (fault := governance._argument_fault(row, path, args, verdict)) is not None:
        kind = {"refusal": fault.kind} if isinstance(fault, arguments.ArgumentRefused) else {}
        verdict = Verdict(False, str(fault), "arguments", detail=kind)
    # Judge the route before the reads of the net and of the state: a call with no route reads nothing.
    if (unrouted := governance._route_refusal(row, path, config, verdict)) is not None:
        verdict, route_refused = unrouted, True
    # The net reads of a rollback come before the consent check, because the grant binds what the plan says
    # about the net. The reads can also taint the session.
    view = (safety_net._plan_net_view(row, args, path, config, ledger_config, verdict, engine.execute)
            if safety_net._has_api_net(row) else None)
    if view is not None:
        verdict = safety_net._net_verdict(row, path, args, config, ledger_config, verdict, view)
    elif not route_refused:
        verdict = safety_net._shell_net_verdict(row, args, path, config, ledger_config, verdict)
    # Never read the state of a held path: the plan answers with the sentence, and a read of its twin would
    # call the vendor for a call that does not run.
    live = (target_state._live_state(row, args, path, config, ledger_config, engine.execute, env)
            if row.access != READ and verdict.needs not in ("arguments", "held") and not route_refused else None)
    record = live.pop(target_state._LOCK_RECORD, None) if live is not None else None
    verdict = target_state._govern_under_the_vendors_lock(row, verdict, args, path, config, ledger_config, record)
    return verdict, path, node, view, live


def _say_consent(out: dict[str, Any], consent_id: str, ledger_config: Any) -> None:
    """Write the consent id, the state of its grant and the path of the grant file into `out`."""
    out["consent_id"] = consent_id
    out["consent"] = gates.consent_state(consent_id, governance._ledger_directory(ledger_config) or ".")
    if out["consent"] == "advisory":
        out["reason"] = (f"{out['reason']}; consent is advisory: a grant the agent's own user owns, "
                         "a speed bump, not a lock")
    gp = gates.grant_path(consent_id)
    if gp:
        out["grant_path"] = gp


def _snapshot_note(product: str, published_path: str) -> dict[str, Any]:
    """The `also` of the plan: the snapshot that this call takes first. One grant covers both changes, and the
    plan that the operator approves says so."""
    snap = governance._at(product, published_path)
    return {"method": snap.method, "published_path": snap.path,
            "consent": "covered by this plan's grant",
            "why": "snapshot=true takes the container's snapshot first; if it does not land, "
                   "the command is not run"}


def _download_place() -> dict[str, Any]:
    """The place where the bytes of a download go. Proximo sends no request, and a refused lane gets no path."""
    try:
        lands_under, cap = download.settings()
        return {"lands_under": lands_under, "cap_bytes": cap}
    except ProximoError as exc:
        return {"refused": str(exc)}


#: The words of the vendor in a plan, whole. `published_parameters` holds each parameter in play as the vendor
#: publishes it. `published` holds the sentence (`says`) and allowed values (`allowed`) of each one. On a POST it
#: also holds the published defaults of the parameters that the caller did not give (`defaults`). The keys are
#: those of the vendor, with no sentence of Proximo beside them. It is advice and changes no `allowed`, `reason`
#: or `needs`.
def _vendors_words(row: Row, in_play: set[str], given: set[str], bound: set[str]) -> dict[str, Any]:
    """The `published` section of the plan, whole (see above)."""
    says = {n: sp["description"] for n, sp in row.params.items() if n in in_play and sp.get("description")}
    allowed = {n: sp["enum"] for n, sp in row.params.items() if n in in_play and isinstance(sp.get("enum"), list)}
    defaults = ({n: sp["default"] for n, sp in row.params.items()
                 if "default" in sp and n not in given and n not in bound} if row.method == "POST" else {})
    out = {k: v for k, v in (("says", says), ("allowed", allowed), ("defaults", defaults)) if v}
    return {"published": out} if out else {}


def _parameters_of(row: Row, args: dict[str, Any], path: str | None, detail: str | None) -> dict[str, Any]:
    """The `published_parameters` of the plan (see `plan`). With `detail`, it is the full schema of the parameters
    asked for. Else it is the spec of each parameter that is given, or that is required and missing
    (`required_missing` names those)."""
    if detail is not None:
        want = [n.strip() for n in detail.split(",") if n.strip()]
        if detail.strip().lower() == "all":
            return {"published_parameters": {n: dict(s) for n, s in row.params.items()}}
        shown = {n: dict(row.params[n]) for n in want if n in row.params}
        out: dict[str, Any] = {"published_parameters": shown}
        if missing := [n for n in want if n not in row.params]:
            out["unknown_parameters"] = echo.said_names(missing)
        if len(row.params) > len(shown):
            out["parameters_more"] = len(row.params) - len(shown)
        return out
    given = {arguments.published_name(row, k) or k for k in args}
    bound = set(arguments.placeholders(row.path)) if path and "{" not in path else set()
    # A read goes with the published default of a required name (`engine._to_send`), so the plan does not call
    # that name missing: it shows its spec, with the default.
    in_path = set(arguments.placeholders(row.path))
    defaulted = {n for n, sp in row.params.items() if row.access == READ and not sp.get("optional")
                 and "default" in sp and n not in in_path and n not in given}
    lacking = [n for n, sp in row.params.items()
               if sp.get("optional") is False and n not in bound and n not in given and n not in defaulted]
    shown = {n: dict(sp) for n, sp in row.params.items() if n in given or n in lacking or n in defaulted}
    out = {"published_parameters": shown, **_vendors_words(row, set(shown), given, bound)}
    if lacking:
        out["required_missing"] = lacking
    if (more := len(row.params) - len(shown)) > 0:
        out["parameters_more"] = more        # each door says how to ask for them
    return out


def _published(row: Row, args: Mapping[str, Any], path: str | None) -> dict[str, Any]:
    """What Proxmox publishes for the call: its `description`, and its `permissions` as one text. A row of the
    shell lane is not a row of Proxmox, so it has no `permissions`. Proximo does not say that the rule is met."""
    out: dict[str, Any] = {"description": row.description}
    if row.wire == "http" and row.permissions is not RULE_NOT_CARRIED:
        with contextlib.suppress(Exception):
            fill = {**args, **(arguments.bind(row, path) if path and "{" not in path else {})}
            rule = published_rule.said(row.permissions, row.product, fill,
                                       frozenset(arguments.placeholders(row.path)))
            if rule is not None:
                out["permissions"] = rule
    return out
