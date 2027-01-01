"""Resolve a path, govern it, execute it: the three steps of each call. A plan is the first two steps.

    engine.resolve(product, method, path) returns Row      the path exists and is published
    governance.govern(row)                returns Verdict  what the core says about a call to it
    planner.plan(row, args)               returns dict     what a change would do, read from the object first
    engine.execute(row, args)             returns dict     the data of the vendor in a labelled envelope

The other jobs of a call have their own files:
- `arguments.py`: the arguments
- `target_state.py`: the state of the object
- `task_wait.py`: the wait for a task
- `ledger_row.py`: what a row of the ledger holds
- `envelope.py`: what an answer holds

Governance is derived. `access` comes from the HTTP method, so it covers each published path. A person writes
the other columns in `records/` (the held, taint, secret, undo, shell and net judgements, each with its
reason).

An armed operator can run each published change that is not held, excluded or behind a gate. A held path is
refused with its sentence, also when the operator armed Proximo.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Mapping
from dataclasses import replace
from typing import Any, cast

from proximo import echo
from proximo.core import (
    arguments,
    change,
    envelope,
    governance,
    kept,
    ledger_row,
    path_check,
    published_rule,
    safety_net,
    search,
    task_wait,
)
from proximo.core.call import Call
from proximo.core.row import READ, Row, Verdict
from proximo.errors import ProximoError
from proximo.estate import memory
from proximo.secret_file import RECEIPT_TEXT, safe_exception_text
from proximo.vendor import api_tree, download, pct, wire
from proximo.vendor.wire_error import wire_error


def resolve(product: str, method: str, path: str, *, config: wire.Remote | None = None,
            ledger_config: Any = None) -> Row:
    """The Row for this path, or a refusal that names the nearest published paths.

    It refuses an unknown path before it sends a request or reads a credential, so a typing error costs nothing
    at Proxmox and reveals nothing.

    `config` is the remote of a call that a caller sent. With it, the refusal of a path that Proxmox does
    not publish gets a row in the ledger (`needs: path`). Each other refusal of the engine gets a row too.
    Without `config`, the core asks for itself, and the refusal gets no row.
    """
    if product not in api_tree.PRODUCTS:
        raise ProximoError(f"unknown product {echo.said(product)}; known products: {', '.join(api_tree.PRODUCTS)}")
    # The memory uses the same function for the input checks, the spelling and the match.
    published = path_check.published(product, method, path)
    method = method.upper()
    row = governance.table().get((product, method, published)) if published else None
    if row is None:
        nearest = api_tree.nearest(product, path, method)[:5]
        refusal = ProximoError(
            f"{product} publishes no {method} {echo.plain(path)}. "
            + _where_instead(product, method, path, nearest) + _split_value_hint(product, path, nearest)
        )
        if config is not None:
            # The path passed the checks of `path_check.published`: its length, its spelling and its encoding.
            ledger_row.write_unpublished(ledger_config, method, path_check.canonical(path), str(refusal),
                                         (config.site, config.name))
        raise refusal
    return row


def slashed(product: str, method: str, words: str) -> str | None:
    """`/` plus `words` if that is exactly one published path of a read of this product (a template counts:
    `nodes/pve1/status` is `/nodes/{node}/status`). Else None, and the words stay words to find. A model that
    omits the slash means the path. A write never gets this: a change names its exact path with the slash on
    each door, so this is None for any method but GET. Each door uses this function."""
    if method.upper() != "GET" or product not in api_tree.PRODUCTS or not words or words.startswith("/") \
            or any(c.isspace() for c in words) or len(words) > echo.MAX_INPUT["path"]:
        return None
    path = "/" + words
    try:
        echo.check_encodable(path=path)
        path_check.reject_malformed(path, allow_placeholders=True)
    except ProximoError:
        return None
    want = api_tree.normalized(path_check.canonical(path))
    hit = {api_tree.normalized(raw) for raw, m, w in api_tree._rows(product)
           if m == method.upper() and w in ("http", "ssh") and not api_tree.excluded(product, api_tree.normalized(raw))
           and api_tree.matches(want, api_tree.normalized(raw))}
    return path if len(hit) == 1 else None


def may_suggest(product: str, method: str, path: str) -> bool:
    """True if a path is worth naming to a caller: a published row of this method that is not gated, excluded or
    held (a console tunnel, a vnc proxy) and not an ssh row."""
    row = governance.table().get((product, method, path))
    return row is not None and not row.gate and not row.excluded and not row.held and row.wire != "ssh"


def _where_instead(product: str, method: str, path: str, nearest: list[str]) -> str:
    """The sentence after a refusal that says where to go. Paths that share leading segments come first. For a
    path that shares none (`/containers/105`), its alphabetic segments are words for the search of find, so
    `containers` reaches `lxc`. It names a found path only if a word or its synonym is a segment of the path.
    A match of a description only (a word such as `no`) is not enough. The sentence never says
    "none", because a model would stop."""
    nearest = [p for p in nearest if may_suggest(product, method, p)]
    if nearest:
        return f"Nearest published {method} paths: {', '.join(nearest)}."
    words = [w.lower() for seg in path.split("/") for w in re.split(r"[^A-Za-z]+", seg) if len(w) > 1]
    if words:
        try:
            found = search.find(" ".join(words), product=product, limit=20, method=method)["matches"]
        except ProximoError:
            found = []
        alts = {search.stem(w) for w in words}
        for w in words:
            for key in (w, search.stem(w)):
                alts |= {search.stem(m) for m in search.synonyms().get(key, ())}
        paths = [m["published_path"] for m in found]
        close = [p for p in paths if may_suggest(product, method, p) and alts & {
            t for seg in p.strip("/").split("/") if not seg.startswith("{") for t in search.tokens(seg)}]
        if close:
            return f"Nearest published {method} paths: {', '.join(close[:5])}."
    return (f"No published {method} path is close to it. Ask proximo_find with a verb and a noun "
            f"('list datastores') to see what {product} publishes.")


def _split_value_hint(product: str, path: str, nearest: list[str]) -> str:
    """A value with a slash (a CIDR, a volume id) splits into two segments. So the path matches a published path
    up to its last placeholder and has one segment more. The hint says how to send the value. Other shapes get
    no hint, for example a typing error after a literal tail. The router of the vendor accepts a raw slash on
    some paths. Proximo does not, because `{name}/{cidr}` would then read in two ways.

    A published path that has paths under it gets no hint. There, one segment more is a wrong name of a path
    under it (`/nodes/pve1/qemu/100/statuss`), and the hint would send the caller the wrong way.
    """
    got = api_tree.normalized(path).split("/")
    for cand in nearest:
        tmpl = api_tree.normalized(cand).split("/")
        if (len(got) == len(tmpl) + 1 and tmpl[-1] == "{}"
                and api_tree.matches("/".join(got[:len(tmpl)]), "/".join(tmpl))
                and not _has_paths_under(product, cand)):
            return (f" If the value for {{{arguments.placeholders(cand)[-1]}}} contains '/' "
                    f"(a CIDR, a volume id), it goes in its segment as %2F.")
    return ""


def _has_paths_under(product: str, published: str) -> bool:
    """True if the product publishes a path under `published`, with any method."""
    under = api_tree.normalized(published) + "/"
    return any(api_tree.normalized(raw).startswith(under) for raw, _method, _wire in api_tree._rows(product))


def _client(product: str, config: wire.Remote) -> wire.Client:
    """The only function that builds a client of the API. A test can put a recorder here, and then nothing else
    connects to the API. The ssh wire has its own client (`pct.client`)."""
    return wire.client(product, config)


def _built_client(call: Call) -> wire.Client | pct.ShellClient:
    """The client for this call. If the build fails, it is a refusal with a row that says what is wrong with the
    configuration, not what is in it."""
    row = call.row
    try:
        return pct.client(call.config, path=call.path) if row.wire == "ssh" else _client(row.product, call.config)
    except Exception as exc:
        said = f"{row.product} is not configured to be called: "
        call.write("refuse", "refused",
                   {"reason": said + safe_exception_text(exc, paths=True, limit=RECEIPT_TEXT), "needs": "config",
                    "path": call.path, **wire_error(exc)})
        raise ProximoError(said + safe_exception_text(exc, paths=True)) from exc


def execute(row: Row, args: dict[str, Any] | None = None, *, config: wire.Remote,
            path: str | None = None, ledger_config: Any = None, fields: str | None = None,
            since: str | None = None, wait: int | None = None, restores: str | None = None,
            net_of: tuple[Row, str, str | None] | None = None, asked: str | None = None,
            evaluating: bool = False, judging: Any = None, rate_prepaid: Any = None,
            note: dict[str, Any] | None = None) -> dict[str, Any]:
    """Send one call to Proxmox and give back its data in a labelled envelope.

    Each call of each door goes through this function, so no door can miss a gate. A refusal gets a row in the
    ledger, as a call does. The verdict comes before Proximo reads the configuration, so a box with no token can
    still ask if a call is allowed.

    What the caller can ask:
      `since`   (a read) what changed since a time, from the store. Nothing goes to Proxmox.
      `fields`  (a read) the fields to keep.
      `wait`    (0 to 600 seconds) wait for the end of the task that a change starts. 0 does not wait. A read
                takes it only on the path of the status of a task, and waits for that task.
      `asked`   the words that a door turned into this path. The row of a read holds them.
      `note`    what a door says beside the data of a read.

    What only the core passes:
      `restores`      the id of the capture that this change writes back (`undo.py`).
      `evaluating`    the core reads for its own verdict. The memory then removes nothing.
      `net_of`        the command, its path and its consent id, if this call is the safety snapshot before it.
                      The consent of the command covers the snapshot, on its own container only.
      `judging`       the core reads to decide on a safety snapshot. The read does not mark the session tainted,
                      because the caller gets only words of Proximo from it
                      (`tests/core/test_net_reads_taint_nothing.py` holds this).
      `rate_prepaid`  Proximo took the rate slot of this safety snapshot with the slot of its change."""
    args = dict(args or {})
    echo.check_encodable(path=path, args=args, fields=fields, since=since)   # before each row and each request
    arguments._check_words(fields)
    judging = arguments._fenced("judging", judging, safety_net.JUDGING)
    rate_prepaid = arguments._fenced("rate_prepaid", rate_prepaid, safety_net.PREPAID)
    path, node = arguments._default_node_receipted(row, path, args, config, ledger_config, (config.site, config.name))
    said = {"default_node": node} if node else {}
    submitted = dict(args)        # the consent id is made from the arguments as they were given
    if net_of is not None:
        safety_net._allow_net_of_own_container(row, path, *net_of[:2])
    asked_for = Call(row, path_check.canonical(path) if path else row.path, args, config, ledger_config)
    verdict = _allowed(asked_for, path, covered=net_of is not None or safety_net._has_api_net(row))
    call = _to_send(asked_for, path)
    if row.lane == "download":
        return _download(call, fields, since, wait)
    if since is not None:
        if row.access != READ:
            call.refuse(f"{row.method_and_path} mutates; since= is a question about what a read saw", "arguments")
        return kept.recall(call, since, note)
    if row.access == READ:
        return _read(call, node=node, said=said, fields=fields, wait=wait, asked=asked, evaluating=evaluating,
                     judging=judging, note=note)
    return change.run(call, _built_client(call), verdict, submitted, path=path, said=said, wait=wait,
                      restores=restores, net_of=net_of, rate_prepaid=rate_prepaid, execute=execute)


def _allowed(call: Call, path: str | None, *, covered: bool) -> Verdict:
    """The verdict of the core on this call, or its refusal, with a row for each refusal. The row holds the path
    that the caller sent. For a change it also holds what the caller proposed, for `proximo-shell consent show`."""
    row, args = call.row, call.args
    try:
        verdict = governance.govern(row, config=call.config, path=path, args=args, ledger_config=call.ledger_config,
                                    consent_covered=covered)
    except ProximoError as exc:            # a path that is not written as a path
        call.write("refuse", "refused", {"reason": str(exc), "needs": "path"})
        raise
    if (fault := governance._argument_fault(row, path, args, verdict)) is not None:
        call.write("refuse", "refused", {"reason": str(fault), "needs": "arguments"})
        raise fault
    if not verdict.allowed:
        proposed = ledger_row._proposed(row, verdict, call.path, call.config, args)
        call.refuse(verdict.reason, cast(str, verdict.needs), {**verdict.detail, **proposed})
    return verdict


def _to_send(asked_for: Call, path: str | None) -> Call:
    """The call as Proximo sends it: the arguments with the types of Proxmox, without those that the path holds,
    and a path with real values. It refuses a path that still holds a `{name}`, before it reads a
    credential."""
    row = asked_for.row
    bound = arguments.bind(row, path or row.path)
    args = arguments.coerce_args(row, {k: v for k, v in asked_for.args.items() if k not in bound})
    if row.access == READ:
        # A read that Proxmox publishes with a required parameter and its default goes with that default when the
        # caller gave none. PDM refuses the config of a remote guest without `state` (400), though it publishes
        # the default `pending`. The read of a plan did this since 0.60.0 (`target_state.read_query`); the read
        # that a caller asks does the same. A change gets no default from Proximo: its caller says each value.
        for name, spec in row.params.items():
            if name not in bound and name not in args and not spec.get("optional") and "default" in spec:
                args[name] = spec["default"]
    call = replace(asked_for, path=path_check.canonical(path or row.path), args=args)
    path_check.reject_malformed(call.path, allow_placeholders=True)
    if arguments.placeholders(call.path):
        call.refuse(f"{row.method_and_path} needs real values for {', '.join(arguments.placeholders(call.path))}; "
                    "call the concrete path, not the published template", "arguments")
    return call


def _read(call: Call, *, node: str | None, said: dict[str, Any], fields: str | None, wait: int | None,
          asked: str | None, evaluating: bool, judging: bool, note: dict[str, Any] | None) -> dict[str, Any]:
    """Send one read. A failed read gets a row too, because after a fault a person asks what the agent tried."""
    row, args = call.row, call.args
    upid = arguments.bind(row, call.path).get("upid") if wait is not None else None
    if wait is not None and (reason := task_wait.not_a_status_path(call.path, upid)) is not None:
        call.refuse(reason, "arguments")    # before the wire: a read that Proximo refuses sends nothing
    governance._taint_before_the_wire(row, call.ledger_config, call.path, call.ran_on, judging=judging)
    client = _built_client(call)
    who = kept.served_id(call)              # before the request: `kept.keep` reads it again after
    try:
        wire.ANSWER_TEXT.set(None)
        data = client.call(row.method, call.path, args)
        text = wire.ANSWER_TEXT.get()       # the text of Proxmox, when it holds a number that JSON cannot write
    except Exception as exc:
        call.write("error", "error", {"path": call.path, **wire_error(exc)})
        published_rule._add_the_published_rule(row, call.path, args, exc)
        raise
    task = None
    if wait is not None:
        first = [data]
        task = task_wait._wait_on_status(
            call.path, lambda: first.pop() if first else client.call("GET", call.path, args), upid, wait)
        if task["polls"]:
            data, text = {"status": task["status"], "exitstatus": task["exitstatus"]}, None
    landed = call.write("execute", "ok", {
        "params": sorted(args), **ledger_row._untrusted_detail(row), **said,
        **({"asked": asked[:120]} if asked else {}),
        **({"upid": task["upid"], "polls": task["polls"], "seconds": task["seconds"]} if task else {})})
    if not judging:
        kept.keep(call, data, fields=fields, evaluating=evaluating, who=who)
    return envelope._envelope(row, call.path, data, fields,
                              {**(note or {}), **envelope._read_lost(landed)},
                              task=task or None, node=node or None, evaluating=evaluating, text=text)


def _download(call: Call, fields: str | None, since: str | None, wait: int | None) -> dict[str, Any]:
    """Save a file of Proxmox on this machine, under the cap of bytes. The answer holds its path, its size and
    its SHA-256, never a byte of it. It refuses `fields`, `since` and `wait`, which do not apply to a file."""
    row, args = call.row, call.args
    if fields is not None or since is not None or wait is not None:
        call.refuse(f"{row.method_and_path} answers a byte stream that lands on disk; "
                    "fields, since and wait are not questions it answers", "arguments")
    governance._taint_before_the_wire(row, call.ledger_config, call.path, call.ran_on)
    client = _built_client(call)
    try:
        got, cap = download.pull(cast(wire.Client, client), call.path, args)
    except Exception as exc:
        call.write("error", "error", {"path": call.path, **wire_error(exc)})
        raise
    landed = call.write("execute", "ok",
                        {"params": sorted(args), **ledger_row._untrusted_detail(row),
                         "bytes": got["bytes"], "sha256": got["sha256"], "cap_bytes": cap})
    return {
        "method": row.method, "product": row.product, "access": row.access, "derived": False,
        "published_path": row.path, "path": call.path,
        "untrusted": row.untrusted, "download": got, "cap_bytes": cap,
        "note": "the bytes landed on the Proximo host, never in this answer; verify the sha256 before use",
        **envelope._read_lost(landed),
    }


def reader(product: str, config: Any, ledger_config: Any = None, *, evaluating: bool = False) -> Callable[..., Any]:
    """A function for one read of `product` through `execute`. It takes `(template, path, args, fields)` and
    returns the envelope. A module below the engine takes this function and does not import the engine."""
    def read(template: str, concrete: str, args: Mapping[str, Any], fields: str | None) -> Any:
        return execute(governance.table()[(product, "GET", template)], dict(args), config=config, path=concrete,
                       ledger_config=ledger_config, fields=fields, evaluating=evaluating)
    return read


def learn(product: str, *, config: Any, ledger_config: Any = None) -> dict[str, Any]:
    """The learn pass of the memory of the estate (`memory.learn`). Each read goes through `execute`: recorded,
    secrets hidden, marked as tainted, with a limit and kept (`kept.keep`). The memory takes its reads from here
    because the engine imports the memory, not the reverse."""
    return memory.learn(product, config=config, read_one=reader(product, config, ledger_config),
                        ledger_config=ledger_config)
