"""The six tools: what a caller can ask Proximo to do.

    find           search the published paths by plain words
    plan           give the verdict for one path and the state of the object; changes nothing
    read           run a published GET
    call           run a governed change: armed, or refused
    ledger_entries  read the ledger
    ledger_verify   walk the chain of the ledger and report the first break

These are plain functions on the engine (`resolve`, `govern`, `execute`). They belong to no door. `TOOLS`
defines each one once: its name, the sentence that a caller reads, its arguments and whether it can change
anything. `run` checks a call against that definition and runs it.

Plan, read and call run on one remote. The caller names it with `site` and `remote`
(`proximo.operator.sites`). The caller does not give the product, because the remote has one. A tool
does not offer an argument that has only one possible value, so its arguments depend on the sites file.
`Tool.arguments` gives them for an estate.

Each door is built from `TOOLS`, and each call through a door runs `run`. The doors that serve call it
through `proximo.doors.dispatch`.

For a `call`, `govern` checks HELD and ARM, then CONTAIN, FORBID and CONSENT (`proximo.core.gates`). So `plan`
reports the first that refuses, and the consent id with its grant path. Then `execute` does these steps:
- It reads the record for UNDO.
- It consumes the consent.
- It takes the RATE reservation.
- It writes an `executing` row before the request and an outcome row after it.

`records/held.toml` holds the paths that are held: each is refused with its sentence, also when Proximo is
armed. TAINT uses paths (`records/taint.toml`). Each row says who asked
(`proximo.core.principal`).

This module does not import the MCP SDK and does not read the words of the operator.
"""
from __future__ import annotations

import os
from collections.abc import Callable
from dataclasses import dataclass, replace
from typing import Any, Literal

import httpx

from proximo import echo
from proximo.core import anchor, arguments, change, engine, ledger_row, path_check, planner, search, unwritable
from proximo.core import diagnose as diagnose_mod
from proximo.core import undo as restore_mod
from proximo.core.ledger import (
    Ledger,
    LedgerConfig,
    ledger_key,
    looks_like_head,
    read_entries,
    read_log,
    verify_chain,
    verify_lines,
)
from proximo.core.row import READ, Row
from proximo.errors import ProximoError
from proximo.estate import memory
from proximo.operator import sites
from proximo.secret_file import safe_exception_text
from proximo.vendor import api_tree, wire

#: The four products, as the schema of a tool gives them. A caller picks one. Another word is refused.
Product = Literal["pve", "pbs", "pmg", "pdm"]


def _wire_words(e: httpx.HTTPError) -> str:
    """The failure of the vendor in the words of a door:
    - It answered an error, so it did not complete the call.
    - Nothing was sent (unreachable).
    - A read went out and no answer came.

    A confirmed call does not get here: the engine says that nobody knows if the vendor took it
    (`unwritable.unknown`)."""
    if (login := wire.login_words(e)) is not None:       # the vendor answered the login, so not "unreachable"
        return login
    delivery = change.delivery_of(e)
    if delivery == "answered":
        return f"the vendor did not complete the call: {wire.vendor_words(e) or safe_exception_text(e)}"
    if delivery == "never-sent":
        return f"the vendor is unreachable, nothing was sent: {safe_exception_text(e)}"
    return f"the vendor sent no answer to the read: {safe_exception_text(e)}"


class WireFailure(ProximoError):
    """A call that the vendor or the connection failed, in the words of a door. `shape` holds the reason of the
    vendor as facts if it answered an error status, else None. `unwritable.VendorError` has the same field, so
    each door writes it under one name. The cause is the httpx error. The shell door reads it and gives its own
    words and exit code."""

    def __init__(self, sentence: str, shape: dict[str, Any] | None) -> None:
        super().__init__(sentence)
        self.shape = shape


def _wire_error(e: httpx.HTTPError) -> ProximoError:
    """`_wire_words` as the error a tool raises."""
    return WireFailure(_wire_words(e), wire.vendor_said(e))


def _execute(row: Row, args: dict[str, Any], path: str,
             config: wire.Remote, fields: str | None = None,
             since: str | None = None, wait: int | None = None,
             asked: str | None = None, note: dict[str, Any] | None = None) -> dict[str, Any]:
    """Run one row on the remote `config`. Give an error of the vendor or of the remote in the words of
    a door. The engine governs first and then connects. So a change that is not armed is refused as "not armed"
    and recorded, also if the remote cannot connect."""
    try:
        return engine.execute(row, args, path=path, config=config, fields=fields, since=since, wait=wait, asked=asked,
                              note=note)
    except ProximoError:
        raise
    except (httpx.HTTPStatusError, httpx.TransportError) as e:
        # The httpx message has the request URL, so a 403 or a refused connection names the host, port and
        # path of the estate. The SDK would replace that text with a bare tool name. So remove the URL and keep
        # the reason, as the shell door does.
        raise _wire_error(e) from e
    except RuntimeError as e:
        if type(e) is not RuntimeError:   # a RecursionError is no configuration error, so do not call it one
            raise
        raise _unusable(config, e) from e


class UnusableRemote(ProximoError):
    """The remote cannot be used because its configuration failed (a secret file, for example). The cause
    is the RuntimeError. The shell door exits as for a configuration error."""


def _unusable(config: wire.Remote, e: RuntimeError) -> ProximoError:
    """A RuntimeError of the remote (its secret file, for example) as the error of a tool."""
    return UnusableRemote(f"remote {config.site}/{config.name} cannot be used ({e})")


def _offered(found: dict[str, Any]) -> dict[str, Any]:
    """A find answer with only the paths that this door serves: published and not gated, held or excluded. No
    one can use a held row or a console tunnel."""
    matches = [m for m in found.get("matches", [])
               if engine.may_suggest(m["product"], m["method"], m["published_path"])]
    return {**found, "matches": matches}


#: How a tool door says that a caller can ask for the other parameters of a plan (the shell uses `--fields`).
def _asked_for(out: dict[str, Any]) -> dict[str, Any]:
    more = out.get("parameters_more")
    return {**out, "next": f"{more} more: fields='a,b' or 'all'"} if isinstance(more, int) else out


def products(estate: sites.Estate | None) -> tuple[str, ...]:
    """The products of which this Proximo has a remote, in the order of `api_tree.PRODUCTS`. With no
    sites file, each product, so that `find` searches the whole published API."""
    have = {product for remotes in (estate or {}).values() for product in remotes.values()}
    return tuple(p for p in api_tree.PRODUCTS if p in have) if have else tuple(api_tree.PRODUCTS)


def find(query: str, product: Product | None = None, limit: int = 5, *,
         estate: sites.Estate | None = None) -> dict[str, Any]:
    """Turn the words of the operator into published paths. A verb picks the method. A word scores by where it
    is: a segment of the path, the description of the vendor or a parameter. The answer has at most `limit`
    matches (default 5), and `truncated` and `total` say if there are more (`proximo.core.search`).

    The answer has only paths of a product that the `estate` has, because no call here can run another."""
    if not query or not query.strip():
        raise ProximoError("give proximo_find one or more words to look for")
    echo.check_input("words", query)             # refuse too long words of the caller, and never quote them
    if limit < 0:
        raise ProximoError(f"limit must be 0 or more, not {limit}")
    here = products(estate)
    if product is not None and product not in here:
        raise ProximoError(f"unknown product {echo.said(product)}; the products here: {', '.join(here)}")
    out = _offered(search.find(query, product=product, limit=limit, products=here))
    recalled = _recall(query, product, here)
    return {**out, "memory": recalled} if recalled else out


def _recall(query: str, product: str | None, here: tuple[str, ...]) -> list[dict[str, Any]] | None:
    """What the memory of the estate knows for these words (`memory.resolve`): one block for each remote
    that found something. A block has `site`, `remote` and `product`, and each match in it has `product`
    too. It has the answer of `where`, its stamp (`source`, `as_of`, `age_seconds`) and its taint mark.
    `paths` is in rank order and has each path once.

    It asks each remote in the sites file whose product is `product` (or in `here` if none is named) and
    has a memory shape.

    None if no remote gives a block, so that find claims nothing about a thing that memory does not know.
    If the memory of one remote fails, only its block is dropped. This includes a failure to write the
    taint marker, so no caller sees guest text without a mark."""
    try:
        found = sites.load()
    except ProximoError:
        return None
    blocks = []
    for site, remotes in found.items():
        for name, fields in remotes.items():
            p = fields["product"]
            if p not in here or (product is not None and p != product) or memory.shape(p) is None:
                continue
            try:
                out = memory.resolve(query, product=p, url=str(fields.get("base_url") or ""), named=(site, name))
            except Exception:  # noqa: BLE001, S112 -- memory is a help and must not fail the find
                continue
            if not out.get("found") or not out.get("paths"):
                continue
            block = {"site": site, "remote": name, "product": p,
                     **{k: v for k, v in out.items() if k != "found"}}
            block["paths"] = list(dict.fromkeys(block["paths"]))
            if isinstance(block.get("matches"), list):
                block["matches"] = [{"product": p, **m} for m in block["matches"] if isinstance(m, dict)]
            blocks.append(block)
    return blocks or None


def words_to_path(product: str, method: str, words: list[str]) -> dict[str, Any]:
    """The search that plan uses on words. `method` filters and is never a word. Each word must be a segment of
    the path (the `strict` mode of search). It is one function, so that
    tests/core/test_find_takes_words_to_the_published_path.py tests exactly what plan uses."""
    return search.find(" ".join(words), product=product, strict=True, method=method)


def _tokens_of(path: str) -> set[str]:
    return {t for seg in path.strip("/").split("/") if not seg.startswith("{") for t in search.tokens(seg)}


def _resolve_words(tool: str, product: str, method: str, path: str) -> tuple[str, dict[str, Any] | None]:
    """Turn the argument of plan or read into a path. A path starts with a slash. Other text is words to find.
    One exception: if a slash in front makes exactly one published path of a read (`cluster/resources`,
    `engine.slashed`), that is the path. A write path without a slash is refused as malformed.

    It returns one of these:
    - (path, None) if the argument was a path.
    - (path, find answer) if the words named exactly one.
    - ("", find answer) if several matched, or the one match is only a choice.

    It refuses if none matched. The words never reach the spelling gate as a path.

    A read refuses a verb for a change: "delete cluster nextid" must not come back as a GET that worked. But a
    verb that is a segment of a published GET is part of its name ("show apt update" is
    `GET /nodes/{node}/apt/update`). So it refuses only if no ungated GET has each such verb in its path."""
    echo.check_input("path" if path.startswith("/") else "words", path)
    if path.startswith("/"):
        return path, None
    if (slashed := engine.slashed(product, method, path)) is not None:
        return slashed, None        # with a slash in front, the words are exactly one published path
    if method.upper() != "GET" and "/" in path and not any(c.isspace() for c in path):
        # A write names its exact path with the slash. Refuse a path without one as `call` does, in the same
        # words.
        path_check.reject_malformed(path, allow_placeholders=True)
    words = [w for w in path.split() if w and w.upper() != method]
    if not words:
        raise ProximoError(f"give {tool} a /path or words to find")
    asks = sorted(search.verb_methods(words) - {"GET"}) if method == "GET" and tool == "proximo_read" else []
    if asks:
        verbs = {search.stem(w.lower()) for w in words if search.verb_methods([w]) - {"GET"}}
        wide = search.find(" ".join(words), product=product, strict=True, method="GET", limit=100)["matches"]
        named = [m for m in wide if verbs <= _tokens_of(m["published_path"])
                 and engine.may_suggest(product, "GET", m["published_path"])]
        if not named:
            # "stop vm 100" must never come back as a read that worked.
            raise ProximoError(f"{repr(echo.plain(path))} asks to {asks[0]} something, and proximo_read only "
                               "reads: proximo_plan shows what it would do, proximo_call runs it")
        found = {"matches": named, "total": len(named), "truncated": False}
    else:
        found = words_to_path(product, method, words)
    hits = found["matches"]
    if not hits:
        raise ProximoError(f"no published path matched {repr(echo.plain(path))} (a path starts with '/'; "
                           f"anything else is words to find: try fewer or different words)")
    if len(hits) > 1 or found.get("total", 1) > 1 or "choose" in found:
        return "", _offered(found)
    return hits[0]["published_path"], _offered(found)


def plan(config: wire.Remote, method: str, path: str, args: dict[str, Any] | None = None,
         fields: str | None = None) -> dict[str, Any]:
    """The governed decision and the published schema, for the remote `config`. A path starts with a slash.
    Other text is words to find: one match is planned, several come back to pick from, and none gives the
    refusal that find gives. The words never reach the spelling gate as a path."""
    path, found = _resolve_words("proximo_plan", config.product, method, path)
    if not path:
        return found or {}
    row = engine.resolve(config.product, method, path, config=config)
    return _asked_for(planner.plan(row, args, path, config=config, detail=fields))


def read(config: wire.Remote, path: str, args: dict[str, Any] | None = None,
         fields: str | None = None, since: str | None = None, wait: int | None = None,
         diagnose: bool = False) -> dict[str, Any]:
    """Run a published GET on the remote `config`. `args` are the query parameters.

    A path starts with a slash. Other text is words to find, as in `proximo_plan`:
    - One match that can run is read.
    - Several matches come back to pick from.
    - A match that has placeholders (`{node}`, `{vmid}`) comes back with what to fill in. Nothing is sent."""
    product = config.product
    asked = path if not path.startswith("/") else None
    # Words with a verb for a change ("update summary remotes") can reach a published GET that has the verb in its
    # name. The answer says that it is a read, so a model does not report a delete that did not happen.
    said_read_only = asked is not None and bool(search.verb_methods(asked.split()) - {"GET"})
    note = {"read_only": "read only; nothing was changed"} if said_read_only else {}
    path, found = _resolve_words("proximo_read", product, "GET", path)
    if found is not None and (not path or "{" in path):
        holes = arguments.placeholders(path) if path else []
        return {**found, **note} if not holes else {**found, **note, "next": (
            f"{path} needs {', '.join('{' + h + '}' for h in holes)}: put real values in and call "
            f"proximo_read with that path")}
    if diagnose:
        # DIAGNOSE is a mode of read, as since= and wait= are. It takes only the path. Each probe is its own
        # governed read, so a vendor failure is a section of the answer. The only error left is one of the
        # remote, in the words of the door.
        if args or fields is not None or since is not None or wait is not None:
            raise ProximoError("diagnose takes the path alone: no args, fields, since or wait")
        try:
            return {**diagnose_mod.run(product, path, config=config), **note}
        except ProximoError:
            raise           # keep its words: a ProximoError is a RuntimeError
        except RuntimeError as e:
            if type(e) is not RuntimeError:   # a RecursionError is no configuration error, so do not call it one
                raise
            raise _unusable(config, e) from e
    row = engine.resolve(product, "GET", path, config=config)
    return _execute(row, dict(args or {}), path, config, fields=fields, since=since, wait=wait, asked=asked,
                    note=note or None)


def call(config: wire.Remote, method: str, path: str, args: dict[str, Any] | None = None,
         confirm: bool = False, wait: int | None = None) -> dict[str, Any]:
    """Plan by default. Without `confirm`, it returns the governed plan and changes nothing. With `confirm`,
    the engine runs the call. A one-shot confirm cannot skip the preview: `execute` writes the same preview
    into the `executing` row before the request, so the plan is on the chain."""
    if method.lower() == "undo":
        # The restore, in the form of the shell door: the id that a call returned is the path. Each door uses
        # this form, so there is no seventh tool. The capture is the argument, so refuse other args.
        if args:
            raise ProximoError("undo takes no arguments: the capture is the argument; drop args")
        return undo(config, path, confirm, wait=wait)
    row = engine.resolve(config.product, method, path, config=config)
    if row.access == READ:
        raise ProximoError(f"{row.method_and_path} is a read; use proximo_read")
    if not confirm:
        return {"status": "plan", **_asked_for(planner.plan(row, args, path, config=config))}
    return _execute(row, dict(args or {}), path, config, wait=wait)


def undo(config: wire.Remote, id: str, confirm: bool = False, wait: int | None = None) -> dict[str, Any]:
    """Plan by default, as `call` does: without `confirm`, the plan of the write that puts a capture back. With
    `confirm`, the write (`proximo.core.undo`). `config` must be the remote that the capture names. The
    errors of the vendor come out in the words of a door, as `_execute` gives them."""
    try:
        return _asked_for(restore_mod.restore(id, config=config, confirm=confirm, wait=wait))
    except ProximoError:
        raise
    except (httpx.HTTPStatusError, httpx.TransportError) as e:
        raise _wire_error(e) from e
    except RuntimeError as e:
        if type(e) is not RuntimeError:   # a RecursionError is no configuration error, so do not call it one
            raise
        raise _unusable(config, e) from e


def ledger_entries(limit: int = 20, path: str | None = None, part: str | None = None,
                   action: str | None = None, changes_only: bool = False) -> dict[str, Any]:
    if not 1 <= limit <= 1000:             # the limit of the shell: it reads the whole ledger and builds a slice
        raise ProximoError(f"limit is {limit}; proximo_ledger_entries takes a whole number from 1 to 1000")
    out = read_entries(limit=limit, path=path, part=part, action=action, changes_only=changes_only)
    out.pop("file", None)               # the place of the ledger is for the operator, not for the model
    out.pop("source", None)
    return out


def ledger_verify(expected_head: str | None = None, archive: str | None = None) -> dict[str, Any]:
    """A read. It opens the ledger and key that exist and creates neither. `open_ledger` would create the HMAC
    key, which signs each later row, and this tool says that it changes nothing.

    `archive` names a rotation archive beside the live log: a bare file name, never a path. The live chain has
    one algorithm. An archive is checked row by row, with the algorithm of each row, because a sealed archive
    can change the algorithm."""
    config = LedgerConfig.from_environment()
    key = ledger_key(config)
    if archive is not None:
        echo.check_input("name", archive)
        if os.path.basename(archive) != archive or archive in ("", ".", ".."):
            raise ProximoError("archive must be the bare name of an archive beside the ledger, "
                               f"not {repr(echo.plain(archive))}")
        archive_path = os.path.join(os.path.dirname(config.ledger_log_path) or ".", archive)
        if not os.path.isfile(archive_path):
            raise ProximoError(f"no archive named {repr(echo.plain(archive))} beside the ledger")
        v = verify_chain(archive_path, key)
        return {"ok": None if v.ok and not v.entries else v.ok,        # with no rows, nothing was verified
                "entries": v.entries, "broken_at": v.broken_at, "reason": v.reason,
                "head": v.head, "segments": [list(s) for s in v.segments], "archive": archive}
    pin, pinned = _pinned_head(expected_head)
    anchored = anchor.from_environment()
    exists = os.path.exists(config.ledger_log_path)
    # Do not answer `ok: true` if nothing was walked. A new box, a deleted ledger and an empty ledger (also
    # one that holds only a newline) look the same here. `null` means no answer. A pin or an anchor tells them
    # apart, and with either one this code does not run.
    nothing = {"ok": None, "entries": 0, "broken_at": None, "reason": None, "head": None, "keyed": None,
               "note": f"no ledger rows at {config.ledger_log_path}: nothing was verified. Either nothing has "
                       "been recorded here, PROXIMO_LEDGER_LOG points elsewhere, or the ledger was removed "
                       "or emptied; a pinned head (expected_head) tells those apart"}
    if not exists and pin is None and anchored is None:
        return nothing
    if exists:
        ledger = Ledger(config.ledger_log_path, key=key)
        v = ledger.verify(pin, None) if pinned == "argument" else ledger.verify(None, pin)
        if v.ok and v.entries == 0 and pin is None and anchored is None:
            return nothing
        head, keyed = ledger.head(), ledger.keyed
    else:   # a pin names a ledger that must exist, so an absent file is a wipe, not "nothing happened"
        v = verify_lines([], key, pin, None) if pinned == "argument" else verify_lines([], key, None, pin)
        head, keyed = None, None
    out = {"ok": v.ok, "entries": v.entries, "broken_at": v.broken_at, "reason": v.reason,
           "head": head, "keyed": keyed, "pinned": pinned,
           # Only an exact head can verify the tail. A held row or no pin cannot see a row forged after it.
           "tail_verified": v.ok and pinned == "argument"}
    if anchored is not None:
        # The chain must still hold the anchored head, as with the env pin, because the head moves on each row.
        # It verifies the tail only if it is the head. If the anchor cannot prove it (unreachable, empty, bad
        # config, diverged), the answer is a failure, never a pass.
        answer = anchored.check(read_log(config.ledger_log_path) if exists else [], key)
        out["anchor"] = {k: x for k, x in answer.items() if k not in ("ok", "reason")}
        if not answer["ok"]:
            out["ok"], out["tail_verified"] = False, False
            out["reason"] = out["reason"] or f"anchor {answer['state']}: {answer['reason']}"
        elif answer.get("head_is_chain_head") and v.ok:
            out["tail_verified"] = True
    return out


def _pinned_head(expected_head: str | None) -> tuple[str | None, str | None]:
    """(the pin, its source). The argument wins and is the exact head. Without it,
    PROXIMO_LEDGER_EXPECTED_HEAD is a row that the chain must still hold, because the head moves on each row.
    The function normalises the value, then checks its shape. So a typing error is an error of the caller and
    never reads as a cut tail. An archive takes no pin."""
    if expected_head is not None:
        pin, source, name = expected_head, "argument", "expected_head"
    elif os.environ.get("PROXIMO_LEDGER_EXPECTED_HEAD", "").strip():
        pin, source, name = os.environ["PROXIMO_LEDGER_EXPECTED_HEAD"], "env", "PROXIMO_LEDGER_EXPECTED_HEAD"
    else:
        return None, None
    pin = pin.strip().lower()
    if not looks_like_head(pin):
        raise ProximoError(f"{name} must be a 64-char hex head() value")   # do not echo the value
    return pin, source


# --- the definitions: each tool once, for each door

@dataclass(frozen=True)
class Argument:
    """One argument of a tool. `kind` is its JSON type. If `choices` is set, it holds the only strings that the
    argument takes. A caller can leave out an argument with no default and `required` False."""
    name: str
    kind: str                           # "string", "integer", "boolean" or "object"
    required: bool = False
    default: Any = None
    choices: tuple[str, ...] = ()


@dataclass(frozen=True)
class Tool:
    """One tool: its name, the sentence that a caller reads, its arguments and the function that runs it.
    `read_only` is True if the tool can change nothing. `on_remote` is True for a tool that runs on one
    remote, which the caller names with `site` and `remote`."""
    name: str
    description: str
    read_only: bool
    args: tuple[Argument, ...]
    fn: Callable[..., dict[str, Any]]
    on_remote: bool = False

    def arguments(self, estate: sites.Estate) -> tuple[Argument, ...]:
        """The arguments that this tool takes on a Proximo with the estate `estate`.

        A tool does not offer an argument that has only one possible value:

        - It offers `site` if the estate has more than one site. `site` is then required.
        - It offers `remote` if a site has more than one remote. It requires it if each site has
          more than one.
        - It offers `product` if the estate has remotes of more than one product.

        The definition has no names of sites or remotes, so a wrong name does not reveal the names."""
        if self.on_remote:
            sizes = [len(remotes) for remotes in estate.values()]
            lead = [Argument("site", "string", required=True)] if len(estate) > 1 else []
            if any(size > 1 for size in sizes):
                lead.append(Argument("remote", "string", required=all(size > 1 for size in sizes)))
            return (*lead, *self.args)
        here = products(estate)
        return tuple(replace(arg, choices=here) if arg.name == "product" else arg
                     for arg in self.args if arg.name != "product" or len(here) > 1)

    def schema(self, estate: sites.Estate) -> dict[str, Any]:
        """The arguments as the JSON Schema object that each door publishes."""
        props: dict[str, Any] = {}
        arguments = self.arguments(estate)
        for arg in arguments:
            prop: dict[str, Any] = {"enum": list(arg.choices)} if arg.choices else {}
            if arg.default is not None:
                prop["default"] = arg.default
            prop["type"] = arg.kind
            props[arg.name] = prop
        required = [arg.name for arg in arguments if arg.required]
        return {"properties": props, **({"required": required} if required else {}), "type": "object"}


TOOLS: tuple[Tool, ...] = (
    Tool("proximo_find", (
        "READ-ONLY: find API paths by plain words ('list datastores'). A verb picks the method. "
        "Returns access. 5 by default."), True,
        (Argument("query", "string", required=True), Argument("product", "string", choices=tuple(api_tree.PRODUCTS)),
         Argument("limit", "integer", default=5)), find),
    Tool("proximo_plan", (
        "READ-ONLY, mutates nothing: the governed verdict (armed, held, consent) for one path, with "
        "the parameters you gave and the required ones you lack; fields='name1,name2' or 'all' shows the "
        "vendor's full schema. A mutation's plan also reads the target: current, change, noop. Run before"
        " proximo_call. path may be words: one match is planned, several come back to pick from."), True,
        (Argument("method", "string", required=True), Argument("path", "string", required=True),
         Argument("args", "object"), Argument("fields", "string")), plan, on_remote=True),
    Tool("proximo_read", (
        "READ-ONLY: run a GET by /path, or by words with no slash. args = query parameters. "
        "The vendor's data comes whole; fields='name,status' keeps only those keys. since='24h': "
        "what changed, from the door's snapshots. wait=N on .../tasks/{upid}/status waits up to N s (max "
        "600). diagnose=true on a node or guest path: health and advisory flags. Credentials come back "
        "withheld."), True,
        (Argument("path", "string", required=True), Argument("args", "object"), Argument("fields", "string"),
         Argument("since", "string"), Argument("wait", "integer"), Argument("diagnose", "boolean", default=False)),
        read, on_remote=True),
    Tool("proximo_call", (
        "MUTATION: run a governed POST/PUT/DELETE. Without confirm=true it returns the plan (verdict, "
        "consent id, current, change) and mutates nothing. Refused unless the operator is armed; a "
        "held path is always refused. Each call that names a remote and a path, refused or executed, is "
        "receipted. "
        "Task-backed calls are waited on (wait=N s, default 60, max 600; 0 submits only). method=undo "
        "with path=<undo.id> puts a receipt's capture back, plan first; withheld or unpublished keys come"
        " back as skipped."), False,
        (Argument("method", "string", required=True), Argument("path", "string", required=True),
         Argument("args", "object"), Argument("confirm", "boolean", default=False), Argument("wait", "integer")),
        call, on_remote=True),
    Tool("proximo_ledger_entries", (
        "READ-ONLY: the PROVE ledger, newest first, bounded; says when it truncated."), True,
        (Argument("limit", "integer", default=20), Argument("path", "string"), Argument("part", "string"),
         Argument("action", "string"), Argument("changes_only", "boolean", default=False)), ledger_entries),
    Tool("proximo_ledger_verify", (
        "READ-ONLY: walk the chain, report the first break; expected_head catches a cut tail; "
        "archive=<name> checks a sealed archive."), True,
        (Argument("expected_head", "string"), Argument("archive", "string")), ledger_verify),
)


class ToolRefusal(ProximoError):
    """A call that Proximo refuses before its tool runs. `kind` is "unknown" if no tool has that name, and
    "invalid" if the arguments are wrong. A door maps the kind to the answer of its protocol."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind


_JSON_TYPE = {str: "a string", bool: "a boolean", int: "a number", float: "a decimal number", dict: "an object",
              list: "an array", type(None): "null"}
_WANTS = {"string": "a string", "integer": "a whole number", "boolean": "true or false", "object": "an object"}


def _is(kind: str, value: Any) -> bool:
    """True if `value` has the JSON type `kind`. It converts nothing: "5" is not a whole number, 1 is not true,
    and true is not 1."""
    if kind == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    return isinstance(value, {"string": str, "boolean": bool, "object": dict}[kind])


def _check_length(name: str, kind: str) -> None:
    """Refuse a name that is too long with a `ToolRefusal` of `kind`. The refusal gives the length, not the
    name, so a 60 KB name does not come back as a 60 KB refusal."""
    try:
        echo.check_input("name", name)
    except ProximoError as e:
        raise ToolRefusal(kind, str(e)) from None


def _checked(tool: Tool, arguments: Any, estate: sites.Estate) -> dict[str, Any]:
    """The arguments that a tool runs with, or a `ToolRefusal`. The rules are these, in order:

    1. The arguments are one JSON object.
    2. The tool declares each name. Refuse another name and never drop it, because a dropped name of an
       remote would run the call on the wrong remote.
    3. An optional argument with the value null counts as left out.
    4. Each required argument is present.
    5. Each value has the JSON type that the tool publishes. A refusal names the argument and its type. It does
       not repeat the value.
    """
    if not isinstance(arguments, dict):
        raise ToolRefusal("invalid", f"{tool.name}: the arguments must be a JSON object")
    declared = {arg.name: arg for arg in tool.arguments(estate)}
    for name in arguments:
        if name not in declared:
            _check_length(str(name), "invalid")
            raise ToolRefusal("invalid", f"{tool.name} takes no argument named {echo.plain(str(name))!r}; "
                                         f"it takes: {', '.join(declared)}")
    given = {name: value for name, value in arguments.items() if value is not None}
    missing = [arg.name for arg in declared.values() if arg.required and arg.name not in given]
    if missing:
        raise ToolRefusal("invalid", f"{tool.name} needs: {', '.join(missing)}")
    for name, value in given.items():
        arg = declared[name]
        if not _is(arg.kind, value):
            raise ToolRefusal("invalid", f"{tool.name}: {name} must be {_WANTS[arg.kind]}, not "
                                         f"{_JSON_TYPE.get(type(value), 'that')}")
        if arg.choices and value not in arg.choices:
            raise ToolRefusal("invalid", f"{tool.name}: {name} must be one of: {', '.join(arg.choices)}")
    return given


def run(name: Any, arguments: Any, *, estate: sites.Estate) -> dict[str, Any]:
    """Run one tool by name and return its answer. Each door calls this.

    `estate` is the estate that the door read at its start (`sites.at_start`), and the arguments of each tool
    come from it. Plan, read and call run on the remote that `site` and `remote` name
    (`sites.remote`). Proximo never chooses a name that the caller left out.

    If the sites in the file changed after the door started, the call is refused. The door published arguments
    for an estate that is gone. Start the door again.

    If a row of the call could not be written to the ledger, the answer has `rows_not_written`, a count. An
    error says it in its sentence.

    It raises these:
    - `ToolRefusal` if no tool has that name or the arguments are wrong.
    - The `ProximoError` of the tool if the tool refuses.
    - `unwritable.AnswerUnwritable` if the tool ran and no door can write its answer.
    """
    tool = next((t for t in TOOLS if isinstance(name, str) and t.name == name), None)
    if tool is None:
        if not isinstance(name, str):
            raise ToolRefusal("invalid", "the tool name must be a string")
        _check_length(name, "unknown")
        raise ToolRefusal("unknown", f"unknown tool {echo.plain(name)!r}; the tools are: "
                                     f"{', '.join(t.name for t in TOOLS)}")
    given = _checked(tool, arguments, estate)
    if tool.on_remote:
        if sites.estate() != estate:
            raise ProximoError("the sites file changed after this door started: start the door again")
        given["config"] = sites.remote(given.pop("site", None), given.pop("remote", None))
    elif tool.fn is find:
        given["estate"] = estate
    with ledger_row.counting() as absent:
        try:
            answer = tool.fn(**given)
            if said := unwritable.why(answer, frames=False):
                raise said
        except ProximoError as exc:
            _say_the_absent_rows(exc, len(absent))
            raise
    return {**answer, "rows_not_written": len(absent)} if absent else answer


def _say_the_absent_rows(exc: ProximoError, count: int) -> None:
    """Add to the error of a tool the count of rows of its call that are not in the ledger. The error keeps its
    type and facts, so each door gives it the same status and exit code. `rows_not_written` is for the shell,
    which has its own words for an error of the vendor."""
    if count:
        exc.args = (f"{exc}; {ledger_row.absent_words(count)}", *exc.args[1:])
        exc.rows_not_written = count
