"""The state of the object that a call changes: its state now, the diff and the record before the change.

A plan reads the object through its read twin (`_live_state`) and says what the change would do (`_diff`).
Before a change, `_read_back` captures the record that UNDO puts back. `whole_data` refuses an answer that the
size limit cut, because a judgment on part of a record is not a judgment. The engine gives `execute` to the
function that reads, and each read of a plan goes through it.
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from typing import Any, cast

from proximo import echo
from proximo.core import (
    arguments,
    gates,
    governance,
    ledger_row,
    path_check,
    published_rule,
    safety_net,
    unwritable,
)
from proximo.core.row import Row, Verdict
from proximo.errors import ProximoError
from proximo.secret_file import RECEIPT_TEXT, safe_text
from proximo.vendor import wire
from proximo.vendor.wire_error import wire_error

# ---- the state of the object, for a plan ---------------------------------------------------------------------
#
# The read is the `twin` of the row, which is the GET at the same path. For a PVE power or HA action it is the
# `state` of the row, which is the `/current` beside it. The build computes both. Without one, the plan says why,
# so `current` is never empty without a reason. The read goes through `execute`, which records, hides
# secrets, marks taint and applies the size limit. `change` holds the from and to of each argument. It compares
# them as strings, because the vendor answers 2048 and the operator sends "2048", and Proxmox booleans are
# 0 or 1. `noop` is true for a start of a running guest or for arguments that the object already holds.

_ID_KEYS = ("id", "storage")      # identities that the vendor enforces; a `name` is a display name


def _read_of(row: Row) -> tuple[Row | None, str | None, str | None, str | None]:
    """The read that shows this object: (its row, its published path, the action name if the read is the
    `/current` of the parent, the reason if there is none). It names a gated or tunneled twin and does not read
    it."""
    t = governance.table()
    twin = t[(row.product, "GET", row.twin)] if row.twin else None
    if twin is not None and not twin.excluded:
        if twin.held:                      # a held read is sent for no plan and no capture
            return None, None, None, f"the read of {row.path} is held: {twin.held}"
        if twin.gate:
            return None, None, None, f"the read of {row.path} is gated: {twin.gate}"
        return twin, row.twin, None, None
    if row.state:
        return t[(row.product, "GET", row.state)], row.state, row.path.rpartition("/")[2], None
    return None, None, None, f"{row.product} publishes no GET {row.path}"


def _vendor_lock(row: Row, args: Mapping[str, Any], record: Any) -> str | None:
    """The `digest` of the record of the vendor, if this write accepts one and the caller sent none.

    Proxmox publishes a `digest` on a config record. It refuses a write at that path with a different one
    ("detected modified configuration file"), so the vendor is the lock. Proximo only carries the value from the
    read to the write, and the digest of the caller always wins. A record that the receipt cannot hold whole
    (over gates.bound, fenced, a collection, no twin) gives no digest. A path without this parameter gets
    none."""
    if "digest" not in row.params or "digest" in args or not isinstance(record, dict):
        return None
    value = record.get("digest")
    return value if isinstance(value, str) and value else None


def _govern_under_the_vendors_lock(row: Row, verdict: Verdict, args: dict[str, Any], path: str | None,
                            config: wire.Remote, ledger_config: Any, record: Any) -> Verdict:
    """Add the lock of the vendor to the arguments and govern the call again.

    The call sends the digest of the record that the plan just read. The consent id is a hash over the arguments,
    so it binds the approval of the operator to this version of the record. `consent show` computes the same id
    from the same arguments. `args` is the copy of the plan and gets the key here. Then `govern` judges the call
    again, so that the reason and `consent_id` name the same grant. A row that reaches this point passed its
    argument, route and net checks, and no row with a net publishes a digest. So the answer of `govern` is that
    of the plan. `record` is what `_live_state` gives under `_LOCK_RECORD`: the data of the envelope of the
    twin, under `gates.bound`, the same limit as the read before the write (see `_live_state`)."""
    if (lock := _vendor_lock(row, args, record)) is None:
        return verdict
    args["digest"] = lock
    return governance.govern(row, config=config, path=path, args=args, ledger_config=ledger_config,
                         consent_covered=safety_net._has_api_net(row))


def read_query(twin: Row, change: Row, args: Mapping[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """What the read of a record needs that its path does not name: the query to send, and the names it cannot give.

    Proxmox publishes some reads with a required parameter that is not in the path (the `backup-id` of the notes
    of a PBS snapshot, the `folder` of the notes of a PDM folder). The change names the same record. So a value
    comes from the arguments of the change, when the change publishes the parameter with the same words as the
    read. That holds for an optional parameter also: the `ns` of a PBS snapshot, the `node` of a remote guest and
    the `pmail` of a PMG list say which record it is, and a read without them is the read of a different record.
    A parameter that the caller did not give is left to Proxmox if it is optional. A required one with a
    published default goes on the read with that default: PDM publishes `state` of the config of a remote guest
    with the default `pending` and still refuses a read without it (seen on PDM 1.2, 2026-12-31).
    Any other one is in the second list, and then no read is sent: a read without it would not be the read of
    this record."""
    query: dict[str, Any] = {}
    missing: list[str] = []
    for name, spec in twin.params.items():
        if name in arguments.placeholders(twin.path):
            continue
        if change.params.get(name) == spec and name in args:
            query[name] = args[name]
        elif not spec.get("optional") and "default" in spec:
            query[name] = spec["default"]
        elif not spec.get("optional"):
            missing.append(name)
    return query, missing


def _live_state(row: Row, args: dict[str, Any], path: str | None, config: wire.Remote,
                ledger_config: Any, execute: Callable[..., dict[str, Any]],
                env: dict[str, Any] | None = None) -> dict[str, Any]:
    twin, twin_path, action, why = _read_of(row)
    if twin is None:
        return {"current": {"why": why}}
    if not path or "{" in path:
        return {"current": {"why": "a template path names no target to read; give the concrete path"}}
    query, needed = read_query(twin, row, args)
    if needed:                             # a read the path alone cannot ask (pmg /quarantine/content needs id)
        return {"current": {"why": f"the read {twin.method_and_path} needs {', '.join(needed)}; not read"}}
    concrete = path if twin_path == row.path else arguments.fill(cast(str, twin_path), arguments.bind(row, path))
    read_here = False
    if env is None:
        product = config
        try:
            env = execute(twin, dict(query), config=product, path=concrete, ledger_config=ledger_config,
                          fields="all", evaluating=True)
            read_here = True
        except ProximoError as exc:        # the core refused it, and execute recorded it
            return {"current": {"why": str(exc)}}
        except Exception as exc:           # the vendor failed or is unreachable, and execute recorded it
            err = wire_error(exc)
            if err.get("status") == 404 and row.method == "DELETE":
                return {"current": {"exists": False, "why": "the record is not there: Proxmox answered 404",
                                    "read_back": err}, "change": {}, "noop": True}
            refused = _credential_refused(exc)
            # The verdict knows nothing about the credential (only arm and consent), and this read is where
            # a plan first reaches the vendor. So a refused credential is said here in words, not as a bare status
            # beside `allowed: true`.
            seen = (f"the plan did not see the target: {wire.login_words(exc) or _read_back_why(exc)}"
                    if refused else None)
            if row.creates:
                change = {"creates": path_check.canonical(path)}
                if refused:                    # a 401, 403 or refused login says nothing about the record
                    return {"current": {"creates": True, "exists": None, "read_back": err,
                                        "why": f"not known whether the record is there; {seen}"},
                            "change": change, "noop": False}
                # a create in undo.toml: the record is not there yet
                return {"current": {"creates": True, "exists": False, "read_back": err}, "change": change,
                        "noop": False}
            # Each other failure says the words of Proxmox also ("binary not installed", "no cluster defined"):
            # a bare status hides why the plan has no `current` (the sweep of 0.60.0). The facts for the ledger
            # stay under `read_back`.
            return {"current": {"why": seen or f"the plan did not see the target: {_read_back_why(exc)}",
                                "read_back": err}}
    data = gates.whole_data(env)
    held_beside = wire.beside(data) if read_here else None   # the digest that Proxmox gave beside one value
    # Text that an attacker can write keeps its label, or a plan gives a mail subject to the model as a
    # trusted fact. A fenced record is a wrapper, not the object, so there is no diff against it.
    untrusted = bool(env.get("untrusted"))
    if untrusted and gates.fence_on():
        return {"current": {"untrusted": True, "channel": twin.channel, "fenced": True,
                            "why": "the target's record is attacker-authored and fenced; no diff"}}
    # The keys that the path binds are not state: `execute` removes them before the request, so the diff does
    # not include them. Else `vmid` reads as a change on each config plan.
    # The same holds for a name that went on the read: it says which record, and the record does not echo it.
    compared = {k: v for k, v in args.items() if k not in arguments.bind(row, path) and k not in query}
    out = _diff(row, compared, path, data, action)
    # A plan answer is an answer: it fingerprints a secret-named field and the fields of the record
    # (`ledger_row.ledgered`), as the receipts do. So the old value under `from` and the new value under `to`
    # are never raw. The rules of this path and of its twin apply.
    rule = ledger_row._plan_rule(row)
    out = {**out, "current": ledger_row.ledgered(out["current"], None, rule),
           "change": {k: ledger_row.ledgered(v, k, rule) if isinstance(v, dict) and set(v) <= {"from", "to"}
                      else ledger_row.ledgered(v, None, rule) for k, v in out["change"].items()}}
    if untrusted and isinstance(out["current"], dict):
        out["current"] = {"untrusted": True, "channel": twin.channel, **out["current"]}
        out["change_untrusted"] = True     # `change.from` is from the same untrusted record, labeled like `current`
    # The lock comes from the record, not from the `current` shown: the data of the envelope, without the hidden
    # fields, under `gates.bound`, the limit that `_read_back` takes on the raw record. The two are the same bytes
    # if the twin hides and masks nothing. The plan and the write can differ in these cases:
    # - the twin hides a field
    # - the twin masks the userinfo of a URL
    # - PROXIMO_TAINT_FENCE is on (the plan returns above with no lock, but the write reads the record)
    # - PROXIMO_UNDO=off (the write reads no record)
    # `plan` removes this key before it answers.
    out[_LOCK_RECORD] = held_beside or ledger_row.ledgered(gates.bound(data), rule=twin.secret)
    return out


#: The key under which `_read_back` gives the digest that Proxmox put beside a value. `change.run` takes it out
#: before the capture is written: it is the lock of the write, not a part of the capture.
LOCK_BESIDE = "_lock_beside"

#: The key under which `_live_state` gives the record that the lock comes from. No answer has it.
_LOCK_RECORD = "_lock_record"


def _id_like(args: Mapping[str, Any]) -> list[str]:
    return [k for k in args if k == "id" or k.endswith("id") or k in _ID_KEYS]


def _identity_keys(args: Mapping[str, Any], data: list[Any]) -> list[str]:
    """The id-like arguments that the rows have under the same name. A create compares identity on these."""
    return [k for k in _id_like(args) if any(isinstance(r, dict) and k in r for r in data)]


def _same_identity(r: Any, args: Mapping[str, Any], keys: list[str]) -> bool:
    return isinstance(r, dict) and any(k in r and str(r[k]) == str(args[k]) for k in keys)


def _as_sent(row: Row, args: Mapping[str, Any]) -> dict[str, Any]:
    """The arguments as the call would send them, so that the plan compares what the call sends: `vmid="0101"`
    goes to the vendor as the integer 101. Text that is not a number stays as given."""
    return {**args, **arguments.coerce_args(row, {k: args[k] for k in _id_like(args)})}


def _diff(row: Row, args: dict[str, Any], path: str, data: Any, action: str | None) -> dict[str, Any]:
    """`current`, `change` and `noop` from the answer of the twin. `noop` is true only if a state is compared: a
    power action with the expected status already, or arguments that the record already holds. An action with no
    arguments is never a no-op. `current` is the whole answer of the twin if it is one record, and a summary if
    it is a list."""
    sent = _as_sent(row, args)             # compare identity on what the call sends; a diff shows the given value
    if action is not None:
        current = data if isinstance(data, dict) else {"data": data}
        expect = dict(row.expect or {})
        got = {k: (data.get(k) if isinstance(data, dict) else None) for k in expect}
        change = {k: {"from": got[k], "to": v} for k, v in expect.items()} if expect else {"action": action}
        return {"current": current, "change": change, "noop": bool(expect) and got == expect}
    if isinstance(data, list):
        if row.method != "POST":           # a PUT or DELETE whose read is the collection, not the object
            return {"current": {"collection": True, "total": len(data),
                                "why": "the read at this path is a collection, not the target; no diff"},
                    "change": {}, "noop": False}
        # A create is not a diff, because the twin is the collection. Say if an id that the vendor would
        # refuse as a duplicate is there, never the whole list. `exists` is set only if an identity was
        # compared: an id-like argument that the rows have under the same name.
        keys = _identity_keys(args, data)
        if not keys:
            return {"current": {"creates": True, "identity": "not compared: no argument the rows carry by name"},
                    "change": {}, "noop": False}
        existing = next((r for r in data if _same_identity(r, sent, keys)), None)
        current = {"creates": True, "exists": existing is not None, "compared": keys,
                   **({"existing": existing} if existing else {})}
        return {"current": current, "change": {}, "noop": False}
    if not isinstance(data, dict):
        return {"current": {"data": data}, "change": {}, "noop": False}
    if row.method == "DELETE":
        return {"current": data, "change": {"removes": path_check.canonical(path)}, "noop": False}
    change = {k: {"from": data.get(k), "to": v} for k, v in args.items()
              if k not in data or str(data[k]) != str(v)}
    return {"current": data, "change": change, "noop": bool(args) and not change}


def _read_back_twin(row: Row, view: Mapping[str, Any] | None, nested: bool) -> Row | None:
    """The GET twin from which a change reads its before-state, or None. A call reads none in these cases:
    - It is a safety snapshot.
    - It has a snapshot net (a rollback or a shell command).
    - It is an ssh command.
    - UNDO is off.
    - It has no served read."""
    if nested or row.wire == "ssh" or not gates.undo_enabled() or row.twin is None:
        return None
    if row.net and view is not None:
        return None
    twin = governance.table()[(row.product, "GET", row.twin)]
    return None if twin.excluded or twin.gate or twin.held else twin


def _read_back(row: Row, client: Any, called: str, ledger_config: Any, ran_on: ledger_row.RanOn,
               view: Mapping[str, Any] | None, nested: bool, args: Mapping[str, Any]) -> dict[str, Any] | None:
    """The read of the record for UNDO before a change, before anything is spent. A failed read refuses the call
    (no net, no risky change) and keeps the grant and the rate slots. None if the call takes no such read, or
    if the read needs a parameter that the change does not name (`read_query`). A read that sent a query has it
    under `query`.

    For a create in undo.toml, a failed read means that the record is not there, and the restore is its DELETE.
    But if the vendor refused the credential (401, 403, a refused login), the read says nothing about the record,
    so it refuses the call (`_credential_refused`). A failed read is no proof: the record can be there. So the
    restore sends the DELETE only if the ledger shows that this create succeeded. The vendor refuses a
    duplicate."""
    twin = _read_back_twin(row, view, nested)
    if twin is None:
        return None
    query, missing = read_query(twin, row, args)
    if omitted := [name for name in missing if row.params.get(name) == twin.params[name]]:
        # The change publishes the name and the caller did not give it. Proxmox requires it on the read and on
        # the change, so refuse here, before the approval is spent.
        reason = (f"undo unavailable: the read-back {twin.method_and_path} needs {', '.join(omitted)}, and the "
                  f"call does not give it; the mutation was not sent, and its approval is not spent")
        ledger_row.write(ledger_config, "refuse", row, outcome="refused", detail={"reason": reason, "needs": "undo"},
                called=called, ran_on=ran_on)
        raise ProximoError(reason)
    if missing:
        return None
    try:
        read = client.call("GET", called, dict(query))
        held_beside = wire.beside(read)
        before = ledger_row.ledgered(gates.bound(read), rule=twin.secret)
    except Exception as exc:
        # A refused login is said as each door says it (`wire.login_words`). No read and no call went out. The
        # error is raised as it came, so its class and exit code are those of a call with no twin. It never means
        # that the record of a create is absent.
        login = wire.login_words(exc)
        published_rule._add_the_published_rule(twin, called, dict(query), exc)
        if not row.creates or login or _credential_refused(exc):
            reason = login or (f"undo unavailable: the read-back {twin.method_and_path} the vendor publishes could "
                               f"not be taken ({_read_back_why(exc)}); the mutation was not run")
            said = wire.vendor_said(exc)
            # the reason of the vendor whole, as a row keeps its text; a reason in words of Proximo keeps its limit
            ledger_row.write(ledger_config, "refuse", row, outcome="refused",
                    detail={"reason": ledger_row._theirs(reason) if said is not None else
                            safe_text(echo.plain(reason), limit=RECEIPT_TEXT), "needs": "undo", **wire_error(exc)},
                    called=called, ran_on=ran_on)
            if login:
                raise
            raise (unwritable.VendorError(reason, said) if said is not None else ProximoError(reason)) from exc
        return {"absent": True, "read_back": wire_error(exc), **_said_query(row, twin, query)}     # beside the record
    if (where := unwritable.nonfinite_at(before)) is not None:
        # the undo row cannot hold it (the ledger writes no NaN or infinity), so refuse here, before the spend
        reason = (f"undo unavailable: the read-back {twin.method_and_path} holds a number the undo record cannot "
                  f"keep (NaN, or an infinity) at {where}; the mutation was not sent, and its approval is not spent")
        ledger_row.write(ledger_config, "refuse", row, outcome="refused", detail={"reason": reason, "needs": "undo"},
                called=called, ran_on=ran_on)
        raise ProximoError(reason)
    return {"before": before, **_said_query(row, twin, query), **({LOCK_BESIDE: held_beside} if held_beside else {})}


def _said_query(row: Row, twin: Row, query: Mapping[str, Any]) -> dict[str, Any]:
    """The query of a read-back as the undo row keeps it, or nothing when the read sent none. The values are
    arguments of the change, so the rule of its arguments hides them first, then the rule of the read."""
    if not query:
        return {}
    kept = ledger_row.ledgered(dict(query), rule=ledger_row.arg_rule(row))
    return {"query": ledger_row.ledgered(kept, rule=ledger_row.arg_rule(twin))}


def _credential_refused(exc: BaseException) -> bool:
    """Whether the vendor refused the credential for a read, not the record: a 401, 403 or refused ticket login.
    Such a read says nothing about the record, so a create in undo.toml never takes it as absence. Any other
    failure (a 404, or the 500 of PVE for "does not exist") is the word of the vendor about the record. A timeout
    or a connection error stays as it is."""
    return wire.login_words(exc) is not None or wire_error(exc).get("status") in (401, 403)


def _read_back_why(exc: BaseException) -> str:
    """Why the read failed, in words, with the status of the vendor if it answered. An armed write token whose
    expire passed gets 401 on each read."""
    status = wire_error(exc).get("status")
    said = wire.vendor_words(exc)                   # the reason of the vendor, if it answered an error status
    if status == 401:
        return ("401: the vendor did not accept the token (an expired lease, a wrong or revoked secret); "
                "a write token's lease is its expire, check that first" + (f"; {said}" if said else ""))
    if status == 403:
        return "403: the token lacks the privilege to read it" + (f"; {said}" if said else "")
    if status is not None:
        return said or f"the vendor answered {status}"
    return type(exc).__name__


# --- what `undo` can write back: one rule for the answer of a change and for `undo.restore` ---------------

#: The parameters of a write that are controls of the write, not fields of the record.
CONTROLS = frozenset({"delete", "digest"})


def one_value(product: str, published: str, before: Any) -> str | None:
    """The parameter of the write that takes a capture of one value (a text, a number, true or false), or None.

    Some reads answer the value and not a record: the notes of a PBS snapshot are one text. The write that
    Proxmox publishes at the same path then has one parameter that is the value. Each other parameter is in the
    path, is on the read too (it says which record), or is a write control. If the write has not exactly one such
    parameter, Proximo does not guess."""
    table = governance.table()
    put, twin = table.get((product, "PUT", published)), table.get((product, "GET", published))
    if not isinstance(before, str | bool | int | float) or put is None or twin is None:
        return None
    names = [name for name in put.params
             if name not in arguments.placeholders(put.path) and name not in twin.params and name not in CONTROLS]
    return names[0] if len(names) == 1 else None


def no_write_back(ref: str, when: Any, before: Any, product: str, method: str, published: str,
                  captured_path: str) -> str | None:
    """Why no write of Proxmox restores this capture, or None if `restore` can write it back.

    One rule for two places. The answer of a change gives this sentence beside its capture
    (`undo.cannot_restore`), and `undo.restore` refuses with it. So a change does not offer an undo that `restore`
    refuses later. `before` is the capture as `restore` uses it: a capture of one value is in a record."""
    if method == "DELETE":
        return (f"{product} publishes no write that restores a deleted record; the before-state of "
                f"{captured_path} is on receipt {ref} ({when})")
    if isinstance(before, dict) and before.get("truncated") is True and "sha256" in before:
        return (f"capture {ref} is {before.get('bytes')} bytes, over the receipt's bound; only its "
                f"hash is on the row, so nothing can be written back from it")
    if isinstance(before, list):
        return f"capture {ref} is a collection, not a record; no write restores it"
    if not isinstance(before, dict):
        return f"capture {ref} holds no record to write back"
    table = governance.table()
    put = table.get((product, "PUT", published))
    if put is None or put.excluded:
        return (f"{product} publishes no PUT {published}; nothing restores receipt {ref} by this door "
                f"(the before-state is on the row)")
    if put.gate:
        return f"the write of {published} is gated: {put.gate}; nothing restores receipt {ref}"
    if method != "PUT" and same_write(table[(product, method, published)]) is None:
        return (f"capture {ref} is of {method} {published}; the PUT at this path is a different "
                f"operation by the vendor's own schema, so nothing restores it")
    if not write_body(put):
        return (f"PUT {published} publishes no parameters in the table, so nothing can be written "
                f"back from capture {ref}")
    twin = table.get((product, "GET", published))
    if twin is None or twin.excluded or twin.gate:
        return f"{product} no longer serves GET {published}; the record now cannot be read"
    return None


def delete_shape(put: Row) -> str | None:
    """How this write takes the keys to remove: 'string' (a comma list), 'array', or None if it publishes no
    list. A boolean `delete` is a flag, not a list."""
    kind = (put.params.get("delete") or {}).get("type")
    return kind if kind in ("string", "array") else None


def cannot_remove(product: str, published: str, before: Any, args: Mapping[str, Any]) -> list[str]:
    """The names that this change sets and the record did not have, where `undo` cannot take one away if the
    change adds it: the PUT that restores the record publishes no delete list. Seen on PVE with the sweep of
    0.60.0: a description on a snapshot that had none; `undo` skipped it with that reason.

    Not each such name goes into the record. A name that says which record it is (`backup-id`, `folder`: the
    names that go on the read) is left out. A flag of the write itself (`append`, `handle`, a confirming
    `password`) can still be named: the table does not say which name is a flag, so the sentence of the answer
    says "if"."""
    put = governance.table().get((product, "PUT", published))
    if put is None or not isinstance(before, dict) or delete_shape(put) is not None:
        return []
    twin = governance.table().get((product, "GET", published))
    names_the_record = set(read_query(twin, put, args)[0]) if twin is not None else set()
    bound = arguments.placeholders(published)
    return sorted(k for k in args if k not in CONTROLS and k not in bound and k not in before
                  and k not in names_the_record
                  and arguments.published_name(put, k))


def in_a_record(product: str, published: str, before: Any) -> Any:
    """The capture as `restore` writes it back: a capture of one value goes in a record under the one name
    that the write has for it."""
    one = one_value(product, published, before)
    return {one: before} if one else before


def write_body(row: Row) -> set[str]:
    """The parameters that a write takes in its body: those that it publishes, without those of the path."""
    return set(row.params) - set(arguments.placeholders(row.path))


def same_write(post: Row) -> Row | None:
    """The PUT at the path of a POST if the schema of the vendor says that they are one write: the POST publishes
    each parameter of the PUT (the async config POST of QEMU has the whole body of the PUT plus
    `background_delay`). Else they are different operations, and nothing is restored through the PUT."""
    put = governance.table().get((post.product, "PUT", post.path))
    if put is None or put.excluded or put.gate:
        return None
    body = write_body(put)
    return put if body and body <= write_body(post) else None
