"""The estate memory keeps what the reads of Proximo saw. It answers "where is 105" and "who uses this storage"
with no new read and no model. For "what changed", a read takes `since=` (`estate.store`).

    a read that the engine served  :  `feed` puts it in the file (`memory_file`)
    `learn`, one pass of reads     :  `feed` puts them in the file
    the file                       :  `where`, `uses` and `resolve` read it

What it keeps:
- each thing (a guest, a node, a storage, a backup, a user...) with its id, name, node and status
- the time when the memory first saw the thing, and the last time
- the disks and NICs of a guest

`Shape` holds what differs between products: each `vendor/<product>/memory.py` gives one. The memory
compares the words of a caller with the words of Proxmox exactly. The model or the person finds a thing
from other words.

What makes a thing gone. An absent row is not proof. Each read adds things. Only a whole read of a list
can say that a thing is gone: `_owner` says whether a read is whole.

More than one list can name a thing (`/storage` and `/cluster/resources`). The thing is gone only when a
whole read of each of those lists does not name it (`sighting`). A read that is not whole can bring a gone
thing back. Then each of those lists decides again at its next whole read.

What an answer says. An answer is data, with the age of the data, and never the words of the caller. A
miss says `not_in_memory` and names the live read to make. `uses` is complete only after a read of each
guest. An answer with text from an untrusted read marks the session, as the read did. Each answer writes
a `recall` row in the ledger.

The memory is a copy: it can be wrong, and you can delete it. Only `learn` makes reads of its own. The
memory has limits (TEXT, MAX_ROWS, MAX_ENTITIES, LEARN_MAX_READS). `PROXIMO_MEMORY=0` sets it off.
`PROXIMO_MEMORY_PATH` moves the file.
"""
from __future__ import annotations

import contextlib
import datetime
import hashlib
import importlib
import json
import os
import re
import sqlite3
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from functools import cache, lru_cache
from typing import Any

from proximo.core import gates, ledger, ledger_open, ledger_row, path_check
from proximo.core.ledger import LedgerConfig
from proximo.core.principal import ledger_principal
from proximo.errors import ProximoError
from proximo.estate import model
from proximo.estate.memory_file import Unusable, add_meta, meta, opened, put_meta
from proximo.secret_file import safe_text
from proximo.vendor import api_tree, arm
from proximo.vendor.wire_error import wire_error

#: The maximum length of a name, a node or a status. The memory drops a longer id: two cut ids can be equal.
TEXT = 120
#: The memory does not keep a read with more rows.
MAX_ROWS = 20_000
#: The maximum number of things for one remote. Past it, the things with the oldest `last_seen` leave.
MAX_ENTITIES = 50_000
#: The maximum number of reads of one learn.
LEARN_MAX_READS = 256

_ON, _OFF = frozenset({"", "1", "true", "yes", "on"}), frozenset({"0", "false", "no", "off"})
#: An id that a path can carry, and the id of a guest.
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
VMID = re.compile(r"[0-9]{1,10}")
#: The public id of a token (`user@realm!name`) or of a user (`user@realm`).
_WHO = re.compile(r"[^\s!=:@]+@[^\s!=:@]+(?:![^\s!=:@]+)?")


# ---- what each product gives ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Read:
    """One answer of Proxmox that goes into the file: the published path, the values in the path, the
    arguments, the rows, and the public id of the token that asked (`who`)."""

    db: sqlite3.Connection
    product: str
    url: str
    template: str
    bound: Mapping[str, str]
    args: Mapping[str, Any]
    data: Any
    who: str | None
    owner: str | None = None        # the list that this read answers whole

    def rows(self) -> list[dict[str, Any]]:
        return [r for r in self.data if isinstance(r, dict)] if isinstance(self.data, list) else []


@dataclass(frozen=True)
class Thing:
    """One thing that an answer names. `key` is its id in the memory, `ident` its id at Proxmox. Only the
    config of a guest sets `uses`: each storage or bridge, and the slots on it."""

    kind: str
    key: str
    ident: str | None = None
    name: str | None = None
    node: str | None = None
    status: str | None = None
    detail: Mapping[str, Any] | None = None
    uses: Mapping[str, list[str]] | None = None


@dataclass(frozen=True)
class Shape:
    """What the memory knows of one product."""

    product: str
    #: The published reads that go into the memory.
    feeds: frozenset[str]
    #: The kinds, in the order of an answer. Each is a word that a caller can put before a name.
    kinds: tuple[str, ...]
    #: `next_live` is the read that a miss names.
    next_live: str
    #: The name of the list that a read answers. None when its arguments filter the list.
    list_name: Callable[[str, Mapping[str, str], Mapping[str, Any]], str | None]
    #: The id of a row, or None for a row that the memory cannot name.
    row_id: Callable[[str, Any], str | None]
    things: Callable[[Read], Iterable[Thing]]
    #: The paths that read a thing live, and the id that an answer shows.
    paths: Callable[[Mapping[str, Any]], list[str]]
    learn: Callable[[Pass], tuple[str, int, bool | None]]
    show: Callable[[Mapping[str, Any]], dict[str, Any]] = lambda r: {"id": r["ident"]}
    #: The lists whose empty answer proves nothing.
    never_empty: frozenset[str] = frozenset()
    #: For each list that Proxmox shortens for a token with fewer rights: the `sight` keys. A learn must
    #: set them for the token of the read.
    sights: Mapping[str, tuple[str, ...]] = field(default_factory=dict)
    #: One more condition for a read to be a whole read of a list.
    whole: Callable[[Read], bool] = lambda read: True
    #: The memory calls this after a whole read of a list removes what the list does not name.
    removed: Callable[[Read, float], None] = lambda read, t: None
    #: The list of the guests, for a product where `uses` answers: `uses` is complete only after a whole read of it.
    uses_list: str | None = None
    #: The kinds:
    #: - `id_names`: the name is an id too
    #: - `global_ids`: the key is the id at Proxmox
    #: - `no_ident_kinds`, `no_name_kinds`: the id, or the name, is not a word of Proxmox
    #: - `own_words`: the kind word is not a word of Proxmox
    id_names: frozenset[str] = frozenset()
    global_ids: frozenset[str] = frozenset()
    no_ident_kinds: frozenset[str] = frozenset()
    no_name_kinds: frozenset[str] = frozenset()
    own_words: frozenset[str] = frozenset()

    @property
    def token_sight(self) -> bool:
        return bool(self.sights)


#: The shapes that `shape` loaded.
SHAPES: dict[str, Shape] = {}


def shape(product: str) -> Shape | None:
    """The shape of a product of this install, or None. The import is late, because the module of a shape
    uses the classes above."""
    if product not in SHAPES and product in api_tree.PRODUCTS:
        SHAPES[product] = importlib.import_module(f"proximo.vendor.{product}.memory").SHAPE
    return SHAPES.get(product)


def feeds(product: str) -> frozenset[str]:
    s = shape(product)
    return s.feeds if s is not None else frozenset()


def text(v: Any) -> str | None:
    """An id from Proxmox as text: a string that is not blank, or a whole number."""
    if isinstance(v, int) and not isinstance(v, bool):
        return str(v)
    return v if isinstance(v, str) and v.strip() else None


def string(v: Any) -> str | None:
    """An id that Proxmox gives only as a string."""
    return v if isinstance(v, str) and v.strip() else None


def in_path(*ids: Any) -> bool:
    """Whether a path can carry each of these ids."""
    return all(isinstance(i, str) and _ID.fullmatch(i) for i in ids)


def _now() -> float:
    return time.time()


def setting() -> str:
    """`on`, `off`, or `unrecognised` for any other word. For `unrecognised`, the memory is off and the doctor
    says so."""
    word = os.environ.get("PROXIMO_MEMORY", "").strip().lower()
    return "on" if word in _ON else "off" if word in _OFF else "unrecognised"


def enabled() -> bool:
    return setting() == "on"


# ---- one answer into the file --------------------------------------------------------------------------

def _vendor_row(product: str, template: str) -> tuple[str, ...] | None:
    """The fields that the vendor publishes for each row of this list read, or None when the vendor names
    none. They come from the `row` column of the one JSON (the `returns` of the api-viewer). The result
    leaves out the fields that Proximo withholds from the memory, as the `token` of a remote."""
    r = _map_row(product, template)
    if r is None or r["row"] is None:
        return None
    drop = r["secret"]["drop"] if r["secret"] else ()     # no secret rule: withhold nothing (`row_of`)
    return tuple(f for f in r["row"] if f not in drop)


@cache
def _map_rows() -> dict[tuple[str, str, str], dict[str, Any]]:
    return {(r["product"], r["method"], r["path"]): r for r in api_tree.published()["rows"]}


def _map_row(product: str, template: str) -> dict[str, Any] | None:
    """The map's row of `GET template` on `product`. The engine builds its table from the same row. This
    function reads the map, because the engine imports this module, so this module cannot import the engine."""
    return _map_rows().get((product, "GET", template))


def _rows_as_published(product: str, template: str, data: Any) -> bool:
    """Whether each row of the answer has each field that the vendor publishes for each row. The field must
    be present and not null. An empty string is a value: PBS names the root namespace `""`. The vendor
    gives this rule, and Proximo adds none. An answer passes when the vendor publishes no row for the list."""
    need = _vendor_row(product, template)
    if need is None or not isinstance(data, list):
        return True
    return all(isinstance(r, dict) and all(r.get(f) is not None for f in need) for r in data)


def _sighted(who: str | None) -> str | None:
    """The value of a `sight` key for this token, or None when `who` is not an id of a token or a user. An
    unknown token does not count as one that sees."""
    return f"whole:{who}" if isinstance(who, str) and len(who) <= TEXT and _WHO.fullmatch(who) else None


def _sees(s: Shape, db: sqlite3.Connection, url: str, template: str, seen: str | None) -> bool:
    """Whether the last learn found that the token of `seen` sees all of this list."""
    need = s.sights.get(template, ())
    return not need or (seen is not None and all(meta(db, s.product, url, k) == seen for k in need))


def _owner(s: Shape, read: Read, name: str | None) -> str | None:
    """The list that this read answers whole, or None for a read that only adds. A row can lack an id, or a
    field that Proxmox publishes for each row. Such a row can be a thing that a whole read calls gone, so
    the answer is not whole."""
    rows = read.data
    if name is None or not read.url or not isinstance(rows, list) or (not rows and read.template in s.never_empty):
        return None
    if any(s.row_id(read.template, r) is None for r in rows) or not _rows_as_published(s.product, read.template, rows):
        return None
    return name if _sees(s, read.db, read.url, read.template, _sighted(read.who)) and s.whole(read) else None


def feed(ledger_path: str, product: str, url: str, template: str, bound: Mapping[str, str],
         args: Mapping[str, Any], data: Any, *, source: str, untrusted: bool, fields: str | None = None,
         evaluating: bool = False, now: float | None = None, who: str | None = None) -> None:
    """Keep what one read answered. `template` is its published path and `bound` the values in the path.
    A read with `fields` (a part of each row) or `evaluating` (a read of Proximo for a verdict) can only add.
    This function raises its errors, and the engine drops them: the memory never fails a read."""
    s = shape(product)
    if s is None or template not in s.feeds or not enabled():
        return
    t = _now() if now is None else now
    with opened(ledger_path, create=True) as db:
        assert db is not None                               # noqa: S101 -- `create` never gives None
        if isinstance(data, list) and len(data) > MAX_ROWS:
            add_meta(db, product, url, "skipped")
            return
        name = s.list_name(template, bound, args)
        read = Read(db, product, url, template, bound, args, data, who)
        read = replace(read, owner=None if evaluating or fields is not None else _owner(s, read, name))
        for thing in s.things(read):
            if len(thing.key) > TEXT:
                add_meta(db, product, url, "skipped_ids")
            else:
                _put(read, thing, t, source, untrusted)
        if read.owner is not None:
            _remove_unlisted(read, t)
            s.removed(read, t)
            put_meta(db, product, url, f"whole:{read.owner}", t)
        put_meta(db, product, url, "last_fed", t)
        put_meta(db, product, url, f"read:{name or template}", t)
        _keep_the_limit(db, product, url, t)


def _cut(v: str | None) -> str | None:
    return None if v is None else v[:TEXT]


def _put(read: Read, x: Thing, t: float, source: str, untrusted: bool) -> None:
    """Write one thing. A field that Proxmox does not give keeps its old value. A thing that a read names is
    not gone. The mark of untrusted text stays, with its source."""
    db, at, nid = read.db, (read.product, read.url), f"{x.kind}/{x.key}"
    old = db.execute("SELECT id, untrusted, source, detail, gone_at FROM entity WHERE product=? AND url=? "
                     "AND nid=?", (*at, nid)).fetchone()
    if old is None:
        eid = db.execute("INSERT INTO entity (product, url, kind, key, nid, last_seen) VALUES "
                         "(?,?,?,?,?,?)", (*at, x.kind, x.key, nid, t)).lastrowid
        old = (eid, 0, None, None, None)
    eid, marked, had, detail, gone_at = old
    status = _cut(x.status)
    merged = {**json.loads(detail or "{}"), **(x.detail or {})}
    db.execute("UPDATE entity SET ident=COALESCE(?, ident), name=COALESCE(?, name), node=COALESCE(?, node), "
               "status=COALESCE(?, status), detail=?, uses=COALESCE(?, uses), config_as_of=COALESCE(?, config_as_of), "
               "last_seen=?, gone_at=NULL, untrusted=?, source=? WHERE id=?",
               (_cut(x.ident), _cut(x.name), _cut(x.node), status, json.dumps(merged, default=str),
                None if x.uses is None else json.dumps(x.uses), None if x.uses is None else t, t,
                int(marked or untrusted), had if marked and not untrusted else source, eid))
    if read.owner is None:
        if gone_at is not None:         # the thing is back: each list that dropped it decides again
            db.execute("UPDATE sighting SET dropped=NULL WHERE product=? AND url=? AND nid=?", (*at, nid))
        return
    db.execute("INSERT INTO sighting VALUES (?,?,?,?,?,NULL) ON CONFLICT (product, url, nid, owner) "
               "DO UPDATE SET seen=excluded.seen, dropped=NULL", (*at, nid, read.owner, t))


def _remove_unlisted(read: Read, t: float) -> None:
    """The list drops each thing that it named before and does not name now. A thing that each of its lists
    dropped is gone, from the time of this read."""
    at, mine = (read.product, read.url), (read.product, read.url, read.owner)
    read.db.execute("UPDATE sighting SET dropped=? WHERE product=? AND url=? AND owner=? AND dropped IS NULL "
                    "AND seen < ?", (t, *mine, t))
    read.db.execute("UPDATE entity SET gone_at=? WHERE product=? AND url=? AND gone_at IS NULL AND nid IN "
                    "(SELECT nid FROM sighting WHERE product=? AND url=? AND owner=? AND dropped=?) "
                    "AND NOT EXISTS (SELECT 1 FROM sighting s WHERE s.product=entity.product "
                    "AND s.url=entity.url AND s.nid=entity.nid "
                    "AND s.dropped IS NULL)", (t, *at, *mine, t))


def _keep_the_limit(db: sqlite3.Connection, product: str, url: str, t: float) -> None:
    """Past MAX_ENTITIES, remove the things with the oldest `last_seen`."""
    at = (product, url)
    (n,) = db.execute("SELECT count(*) FROM entity WHERE product=? AND url=?", at).fetchone()
    if n <= MAX_ENTITIES:
        return
    left = [(*at, nid) for (nid,) in db.execute("SELECT nid FROM entity WHERE product=? AND url=? ORDER BY last_seen, "
                                                "id LIMIT ?", (*at, n - MAX_ENTITIES))]
    for table in ("entity", "sighting"):
        db.executemany(f"DELETE FROM {table} WHERE product=? AND url=? AND nid=?", left)      # noqa: S608
    add_meta(db, product, url, "evicted", len(left))
    put_meta(db, product, url, "evicted_at", t)


# ---- the answers ---------------------------------------------------------------------------------------

def _iso(ts: float | None) -> str | None:
    return None if ts is None else datetime.datetime.fromtimestamp(ts, datetime.UTC).isoformat(timespec="seconds")


def _age(ts: float | None, now: float) -> int | None:
    return None if ts is None else int(round(now - ts))


def _stamp(ts: float | None, now: float) -> dict[str, Any]:
    return {"as_of": _iso(ts), "age_seconds": _age(ts, now)}


def _time(db: sqlite3.Connection, product: str, url: str, k: str) -> float | None:
    v = meta(db, product, url, k)
    return None if v is None else float(v)


def _next_live(product: str) -> list[str]:
    s = shape(product)
    return [f"GET {s.next_live}"] if s is not None else []


def _rows(db: sqlite3.Connection, product: str, url: str, where: str = "1",
          args: Sequence[Any] = ()) -> list[dict[str, Any]]:
    """The things of one remote, each as a dict, with `detail` and `uses` as data."""
    cur = db.execute(f"SELECT * FROM entity WHERE product=? AND url=? AND {where}", (product, url, *args))   # noqa: S608
    names = [c[0] for c in cur.description]
    out = [dict(zip(names, r, strict=True)) for r in cur]
    for r in out:
        r["detail"], r["uses"] = json.loads(r["detail"] or "{}"), json.loads(r["uses"] or "{}")
    return out


@lru_cache(maxsize=4096)
def _published(product: str, p: str) -> bool:
    """Whether Proximo serves `GET <p>` as a read. So the memory never gives a path that a door refuses."""
    if "{" in p or product not in api_tree.PRODUCTS:
        return False
    try:
        template = path_check.published(product, "GET", p)
    except ProximoError:
        return False
    r = _map_row(product, template) if template else None
    return r is not None and r["access"] == "read"


def _paths(product: str, r: Mapping[str, Any]) -> list[str]:
    """The paths that read this thing live. A gone thing has none."""
    s = shape(product)
    if s is None or r["gone_at"] is not None:
        return []
    return [f"GET {p}" for p in s.paths(r) if _published(product, p)]


def _mark(rows: Iterable[Mapping[str, Any]], ledger_path: str) -> bool:
    """The taint stays with the stored data. For rows from an untrusted path, mark the session with that
    path, as the read did. Refuse the answer when the mark cannot be written. True: the rows are untrusted."""
    sources = sorted({r["source"] or f"{r['product']}:memory" for r in rows if r["untrusted"]})
    if sources and gates.taint_tracking_on():
        ledger_dir = os.path.dirname(ledger_path)
        for s in sources:
            try:
                if not ledger_dir:
                    raise OSError("the ledger has no directory to hold the taint marker")
                gates.mark_tainted(ledger_dir, s)
            except Exception as exc:  # noqa: BLE001 -- any failure to mark is a refusal to serve
                raise ProximoError(f"memory holds text an untrusted read ({s}) wrote and the taint marker could "
                                   f"not be written ({type(exc).__name__}); the answer was not served "
                                   "(fail-closed)") from exc
    return bool(sources)


def _answer(ledger_path: str, product: str, url: str, verb: str, asked: str, now: float | None, receipt: bool,
            named: tuple[str, str] | None, lists: tuple[str, ...],
            build: Callable[[Shape, sqlite3.Connection, float], tuple[dict[str, Any], list[dict[str, Any]]]],
            ) -> dict[str, Any]:
    """The common part of `where` and `uses`. `build` gives the answer and the rows that it comes
    from. When the memory holds nothing, the answer has no count: "nothing was seen" is not "nothing is
    there". An untrusted row marks the answer. When the fence is on, it wraps each key in `lists`."""
    if not enabled():
        raise Unusable("the estate memory is off on this box (PROXIMO_MEMORY); unset it to keep one")
    asked.encode()                      # raises on words that are not valid text: a caller error, not "not found"
    now = _now() if now is None else now
    s = shape(product)
    with opened(ledger_path, create=False) as db:
        if db is None or s is None or meta(db, product, url, "last_fed") is None:
            out, rows = {"source": "memory", "verdict": "not_in_memory", "next": _next_live(product),
                         "codes": ["memory_empty", "absent_is_not_proof"], **_stamp(None, now)}, []
        else:
            out, rows = build(s, db, now)
    if _mark(rows, ledger_path):
        out["untrusted"] = True
        if gates.fence_on():
            out.update({k: gates.fence(f"{product}:memory", out[k]) for k in lists if k in out})
    if receipt:
        _receipt(ledger_path, verb, asked, out, named)
    return out


def _receipt(ledger_path: str, verb: str, asked: str, out: Mapping[str, Any],
             named: tuple[str, str] | None = None) -> None:
    """Write a `recall` row, as `since=` does. The row says what the memory told the caller: the verdict,
    the counts and the untrusted mark. It never holds the text of a guest. It carries `named`, the site and
    the remote that the caller asked for, as the row of a call does. A failed write does not fail the
    answer."""

    detail = {"source": "memory", "verb": verb, "asked": _echo(asked), "verdict": out.get("verdict"),
              "untrusted": bool(out.get("untrusted")),
              **{k: out[k] for k in ("total", "counts", "complete", "why") if k in out}}
    try:
        key_path = os.environ.get("PROXIMO_LEDGER_KEY_PATH") or None
        ledger_open.open_ledger(ledger.LedgerConfig(ledger_log_path=ledger_path, ledger_key_path=key_path)).record(
            "recall", part="memory", detail=detail, principal=ledger_principal(),
            site=named[0] if named else None, remote=named[1] if named else None,
            wait=ledger.BEST_EFFORT_WAIT_SECONDS)
    except Exception:  # noqa: BLE001 -- the receipt of a read never fails the answer
        ledger_row.count_absent("recall")


def _echo(asked: str, n: int = 40) -> str:
    """The words of the caller for a row. Short words stay whole. Long words become their start, the length
    and a hash."""
    if len(asked) <= n:
        return asked
    return f"{asked[:n]}... ({len(asked)} chars, sha256:{hashlib.sha256(asked.encode()).hexdigest()[:12]})"


def _found(s: Shape, db: sqlite3.Connection, url: str, words: str) -> list[dict[str, Any]]:
    """The things with exactly this id or name, alone or after a kind word (`lxc 105`). An id comes before a
    name, and a present thing before a gone thing. Digits are an id and never a name, except for a kind
    whose name is an id too."""
    kind, _, word = words.rpartition(" ")
    if " " in kind or (" " in words and (kind not in s.kinds or kind in s.own_words)):
        return []

    def rank(r: Mapping[str, Any]) -> int | None:
        if r["key"] == word and r["kind"] in s.global_ids:
            return 0
        if r["ident"] == word and r["kind"] not in s.no_ident_kinds:
            return 1
        if r["name"] == word and r["kind"] not in s.no_name_kinds and (
                not VMID.fullmatch(word) or r["kind"] in s.id_names):
            return 2
        return None

    def order(r: Mapping[str, Any]) -> tuple[Any, ...]:
        place = s.kinds.index(r["kind"]) if r["kind"] in s.kinds else len(s.kinds)
        return rank(r), r["gone_at"] is not None, place, r["kind"], r["key"]
    rows = _rows(db, s.product, url, "(key=? OR ident=? OR name=?)", (word,) * 3)
    return sorted((r for r in rows if (not kind or r["kind"] == kind) and rank(r) is not None), key=order)


def where(ledger_path: str, product: str, url: str, words: str, *, now: float | None = None,
          receipt: bool = True, need_paths: bool = False, named: tuple[str, str] | None = None) -> dict[str, Any]:
    """Find the things with this id or name. Give the kind, node and status (or `gone`) of each, and the paths
    that read it live. `need_paths` leaves out each thing with no path, for `resolve`."""
    def build(s: Shape, db: sqlite3.Connection, now: float) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        rows = _found(s, db, url, words)
        matches = [_match(s, r, now) for r in rows]
        if need_paths:
            rows = [r for r, m in zip(rows, matches, strict=True) if m["paths"]]
            matches = [m for m in matches if m["paths"]]
        if rows:
            return {"source": "memory", "verdict": "found", "found": True,
                    **_stamp(min(r["last_seen"] for r in rows), now), "matches": matches,
                    "paths": [p for m in matches for p in m["paths"]]}, rows
        learned = _time(db, product, url, "learned_at")
        return {"source": "memory", "verdict": "not_in_memory", "found": False,
                "codes": ["absent_is_not_proof"] + ([] if learned else ["never_learned"]),
                "learned_age_seconds": _age(learned, now), "next": _next_live(product),
                **_stamp(_time(db, product, url, "last_fed"), now)}, []
    out = _answer(ledger_path, product, url, "where", words, now, False, named, ("matches",), build)
    out.setdefault("found", False)
    if receipt:
        _receipt(ledger_path, "where", words, out, named)
    return out


def _match(s: Shape, r: Mapping[str, Any], now: float) -> dict[str, Any]:
    out = {"kind": r["kind"], **s.show(r), "name": r["name"], "node": r["node"], "status": r["status"],
           "paths": _paths(s.product, r), "age_seconds": _age(r["last_seen"], now)}
    if r["gone_at"] is not None:
        out.update(status="gone", last_status=r["status"], gone_at=_iso(r["gone_at"]))
    return out


def resolve(words: str, *, product: str, url: str, ledger_path: str | None = None,
            now: float | None = None, named: tuple[str, str] | None = None) -> dict[str, Any]:
    """The answer of `where` for `proximo_find`, with only the things that have a path (`paths`). It writes a
    row only when it gives a path: with no path, find says nothing from the memory."""
    if shape(product) is None:
        return {"source": "memory", "verdict": "not_in_memory", "found": False, "paths": []}
    ledger_path = ledger_path or LedgerConfig.from_environment().ledger_log_path
    out = where(ledger_path, product, url, words, now=now, receipt=False, need_paths=True)
    if out.setdefault("paths", []):
        _receipt(ledger_path, "find", words, out, named)
    return out


def uses(ledger_path: str, product: str, url: str, thing: str, *, now: float | None = None,
         receipt: bool = True, named: tuple[str, str] | None = None) -> dict[str, Any]:
    """The guests with a disk on this storage or a NIC on this bridge, and the slots. The answer is `complete`
    only when:
    - a whole read listed the guests
    - a read gave the config of each guest
    - nothing left the memory after the oldest of those config reads
    - the last learn did not end with partial sight
    Else `why` says what is missing."""
    s = shape(product)
    if s is None or s.uses_list is None:
        raise Unusable(f"the estate memory relates nothing on {product}: uses is PVE's (disks and NICs)")

    def build(s: Shape, db: sqlite3.Connection, now: float) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        guests = sorted(_rows(db, product, url, "kind IN ('qemu','lxc') AND gone_at IS NULL"), key=lambda r: r["nid"])
        on = {r["nid"]: sorted({slot for at in ("storage", "bridge") for slot in r["uses"].get(f"{at}/{thing}", ())})
              for r in guests if f"storage/{thing}" in r["uses"] or f"bridge/{thing}" in r["uses"]}
        shown = [{"guest": r["nid"], "name": r["name"], "node": r["node"], "status": r["status"], "via": on[r["nid"]]}
                 for r in guests if r["nid"] in on]
        unread = [r for r in guests if r["config_as_of"] is None]
        oldest = min((r["config_as_of"] for r in guests if r["config_as_of"] is not None), default=None)
        evicted = _time(db, product, url, "evicted_at")
        why = [code for code, bad in (
            ("no_whole_read", meta(db, product, url, f"whole:{s.uses_list}") is None),
            ("configs_unread", bool(unread)),
            ("edges_evicted", evicted is not None and (oldest is None or evicted > oldest)),
            ("partial_sight", meta(db, product, url, "learn_sight") == "partial")) if bad]
        live = [f"/nodes/{r['node']}/{r['kind']}/{r['key']}/pending" for r in unread if in_path(r["node"])]
        nxt = ((_next_live(product) if "no_whole_read" in why else [])
               + [f"GET {p}" for p in live if _published(product, p)])
        return {"source": "memory", "verdict": "incomplete" if why else "complete", "complete": not why,
                **({"why": why} if why else {}),
                **_stamp(_time(db, product, url, "last_fed") if oldest is None else oldest, now),
                "guests": shown, "total": len(shown), "unread": [r["nid"] for r in unread],
                **({"next": nxt} if nxt else {})}, [r for r in guests if r["nid"] in on]
    return _answer(ledger_path, product, url, "uses", thing, now, receipt, named, ("guests", "unread"), build)


# ---- for the doctor ------------------------------------------------------------------------------------

def station(ledger_config: Any, flags: list[str]) -> dict[str, Any]:
    """Doctor's memory section: `status`, and its flags. An unknown word in PROXIMO_MEMORY, or a file that the
    memory refuses or cannot read, makes the report incomplete. Neither the section nor a flag holds a path."""

    section = status(ledger_config.ledger_log_path)
    if section["setting"] == "unrecognised":
        flags.append("PROXIMO_MEMORY is set to a word memory does not read, so memory is off: unset it or 1 for on, "
                     "0 for off")
    if section.get("file") in ("refused", "unreadable"):
        flags.append(f"the estate memory file is {section['file']}: {safe_text(section.get('why', ''), paths=True)}")
    return section


def status(ledger_path: str) -> dict[str, Any]:
    """The state of the file and its counts, for the doctor. It holds no path, and it never raises."""
    out: dict[str, Any] = {"on": enabled(), "setting": setting()}
    if not out["on"]:
        return out
    try:
        with opened(ledger_path, create=False) as db:
            if db is None:
                return {**out, "file": "absent"}
            (n,) = db.execute("SELECT count(*) FROM entity").fetchone()
            totals = dict(db.execute("SELECT k, sum(CAST(v AS INTEGER)) FROM meta GROUP BY k"))
    except (Unusable, OSError, sqlite3.Error) as exc:
        return {**out, "file": "refused", "why": str(exc) if isinstance(exc, Unusable) else type(exc).__name__}
    return {**out, "file": "present", "entities": n,
            **{k: totals.get(k, 0) for k in ("evicted", "skipped", "skipped_ids")}}


def of_remote(ledger_path: str, product: str, url: str) -> dict[str, Any] | None:
    """What the memory holds of one remote, for the doctor: the result of its last learn and the number
    of things. None when the memory cannot say. It never raises."""
    if not enabled() or shape(product) is None:
        return None
    try:
        with opened(ledger_path, create=False) as db:
            if db is None:
                return {"learned": "never", "entities": 0}
            (n,) = db.execute("SELECT count(*) FROM entity WHERE product=? AND url=?", (product, url)).fetchone()
            return {"learned": meta(db, product, url, "learned") or "never", "entities": n}
    except (Unusable, OSError, sqlite3.Error):
        return None


# ---- learn ---------------------------------------------------------------------------------------------

class Spent(Exception):
    """This learn has no more reads. The shape stops reading and still counts what it has."""


#: One read of a learn. It takes (template, path, args, fields) and returns the answer of the engine.
Reader = Callable[[str, str, Mapping[str, Any], str | None], Any]


class Pass:
    """One learn. A shape reads through it. `gaps` holds what the pass did not see."""

    def __init__(self, s: Shape, ledger_path: str, url: str, read_one: Reader, who: Callable[[], str | None]) -> None:
        self.shape, self.ledger_path, self.url, self.read_one, self.who = s, ledger_path, url, read_one, who
        self.start, self.reads = _now(), 0
        self.gaps: list[str] = []
        self.seen: str | None = None            # the token that the rights of this pass are for
        self.wanted: dict[str, tuple[str, str]] = {}        # the name of a list: (its path, its template)
        self.long_before = int(self.meta("skipped_ids") or 0)
        for k in {k for need in s.sights.values() for k in need}:      # only this pass can set a sight key again
            self.put("partial", k)
        self.put("partial", "learn_sight")

    def meta(self, k: str) -> str | None:
        with opened(self.ledger_path, create=True) as db:
            assert db is not None               # noqa: S101 -- `create` never gives None
            return meta(db, self.shape.product, self.url, k)

    def put(self, v: Any, *keys: str) -> None:
        with opened(self.ledger_path, create=True) as db:
            assert db is not None               # noqa: S101 -- `create` never gives None
            for k in keys:
                put_meta(db, self.shape.product, self.url, k, v)

    def this_pass(self, k: str) -> bool:
        return float(self.meta(k) or 0) >= self.start

    def want(self, template: str, bound: Mapping[str, str] | None = None,
             args: Mapping[str, Any] | None = None) -> None:
        """This learn is complete only when the memory keeps this list."""
        name = self.shape.list_name(template, bound or {}, args or {})
        if name is not None:
            ns = f" (ns {args['ns']})" if args and args.get("ns") else ""
            self.wanted[name] = (template.format(**(bound or {})) + ns, template)

    def read(self, template: str, bound: Mapping[str, str] | None = None, args: Mapping[str, Any] | None = None,
             fields: str | None = None) -> Any:
        """The data of one read, or None with a gap. The engine also keeps the answer in the memory."""
        self.want(template, bound, args)
        path = template.format(**(bound or {}))
        if self.reads >= LEARN_MAX_READS:
            self.gaps.insert(0, f"the read budget ({LEARN_MAX_READS}) ran out; the estate was not read whole")
            raise Spent
        self.reads += 1
        try:
            env = self.read_one(template, path, dict(args or {}), fields)
        except ProximoError as exc:
            self.gaps.append(f"GET {path} was refused: {exc}")
            return None
        except Exception as exc:  # noqa: BLE001 -- the read failed, and its row says how
            self.gaps.append(f"GET {path} failed ({wire_error(exc).get('status') or type(exc).__name__})")
            return None
        with contextlib.suppress(ProximoError):         # the memory has all the data: only this answer is cut
            return gates.unfenced(gates.whole_data(env))
        return None

    def read_rights(self, sights: Iterable[tuple[str, str, str, str]]) -> bool:
        """Whether the token sees all. Each entry of `sights` is: the key to set, the right, the path, the gap.
        The token can change during the read of its rights, so this method reads the id before and after. With
        two ids, or none, nothing is known."""
        before = self.who()
        perms = model.permission_map(self.read("/access/permissions", fields="all"))
        self.seen = _sighted(before) if self.who() == before else None
        if self.seen is None:
            self.gaps.append("the served token names no id this pass could hold steady (it is not a token, or it "
                             "changed while the permission map was read): no list owns what it lists")
        missing = [(key, gap) for key, right, where, gap in sights
                   if self.seen is None or model.Estate(permissions=perms).sees_every(right, where) is not True]
        self.gaps += [gap for _, gap in missing]
        self.put(self.seen, *(key for key, *_ in sights if key not in dict(missing)))
        return not missing

    def sighted(self, who: str | None) -> str | None:
        return _sighted(who)

    def sees(self, template: str) -> bool:
        """Whether the token whose rights this pass read sees all of this list."""
        with opened(self.ledger_path, create=True) as db:
            assert db is not None               # noqa: S101 -- `create` never gives None
            return _sees(self.shape, db, self.url, template, self.seen)

    def present(self) -> list[dict[str, Any]]:
        """Each thing that the memory holds and that is not gone, in the order of the keys."""
        with opened(self.ledger_path, create=False) as db:
            if db is None:
                raise Unusable("the memory file went away during learn")
            return _rows(db, self.shape.product, self.url, "gone_at IS NULL ORDER BY key")

    def listed(self, *kinds: str) -> list[dict[str, Any]]:
        """The things of these kinds that this pass saw."""
        return [r for r in self.present() if r["kind"] in kinds and r["last_seen"] >= self.start]

    def say_not_whole(self, only: Callable[[str], bool] = lambda template: True) -> list[str]:
        """Add a gap for each list that this pass read and that was not whole. Such a read removes nothing."""
        out = [name for name, (_, template) in self.wanted.items() if only(template)
               and self.this_pass(f"read:{name}") and not self.this_pass(f"whole:{name}")]
        self.gaps += [f"GET {self.wanted[n][0]} was read but could not own its list: nothing it no longer lists was "
                      "retired" for n in out]
        return out

    def say_long_ids(self) -> None:
        if (n := int(self.meta("skipped_ids") or 0) - self.long_before) > 0:
            self.gaps.append(f"{n} thing(s) not kept on this pass: an id longer than memory keeps ({TEXT} characters)")


def learn(product: str, *, config: Any, read_one: Reader, ledger_config: Any = None) -> dict[str, Any]:
    """Read the estate one time, when the operator asks. The shape says what to read. Each read goes through
    `read_one` (`engine.learn` makes it a call of the engine) and into the memory. The answer is
    `complete: false`, with the reasons in `why`, for:
    - a read that failed
    - no more reads
    - a list that the memory did not keep
    - a token that does not see all"""
    if not enabled():
        raise Unusable("the estate memory is off on this box (PROXIMO_MEMORY): learn has nowhere to keep what it reads")
    s = shape(product)
    if s is None:
        raise Unusable(f"the estate memory has no shape for {product}")

    def who() -> str | None:
        try:
            return arm.served_id(config)
        except Exception:  # noqa: BLE001 -- an id that cannot be read is not known
            return None
    p = Pass(s, (ledger_config or LedgerConfig.from_environment()).ledger_log_path, config.base_url or "", read_one,
             who)
    what, count, sees = s.learn(p)
    p.say_long_ids()
    p.gaps += [f"memory did not keep GET {path} on this pass" for name, (path, _) in p.wanted.items()
               if not p.this_pass(f"read:{name}")]
    done = _now()
    p.put(done, "learned_at")
    p.put("incomplete" if p.gaps else "complete", "learned")
    p.put("whole" if sees is True else "partial", "learn_sight")
    return {"source": "live", "complete": not p.gaps, "reads": p.reads, what: count, **_stamp(done, done),
            **({"why": "; ".join(p.gaps)} if p.gaps else {})}

