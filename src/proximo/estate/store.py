"""The store keeps what the door saw last time, so that Proximo answers "what changed" from disk.

Proxmox keeps no past state, so no live call answers "what changed since yesterday". Each list read that
the engine serves leaves a snapshot here. The store makes no call of its own. `changes` compares two
snapshots of the same read (product, called path, arguments). So a row that is not in the later one is gone
from the answer of that read.

The store keeps the lean rows (names, states, ids), after the withhold of credentials. Counters change at
each read and make each row "changed", so the caller reads them live. The store also keeps a path that the
taint record marks untrusted. Cluster resources is one: each row holds a guest name. The engine answers
from the store as it serves the read: it marks the session and fences the rows. So the store never makes
text of a guest or of an outside author trusted.

Each read has one directory:
- `latest.json.gz`
- the first snapshot of each UTC day, as `YYYY-MM-DD.json.gz`, for the last `KEEP_DAYS` days

Only the owner reads it (0700 / 0600), because it holds the estate inventory as plain text. Each write
goes to a temp file of the process and then a rename. So a reader never sees half a file, and two writers
never share a temp name.

`PROXIMO_STORE=off` keeps nothing. `PROXIMO_STORE_DIR` moves the store. The default is `store/` beside the
ledger. Limit: when the agent can write the store, the agent can edit it, as it can edit the ledger. So
each answer says that it comes from the store, and when.
"""
from __future__ import annotations

import datetime
import gzip
import hashlib
import json
import os
import re
import stat
import tempfile
import time
from typing import Any

from proximo import echo
from proximo.errors import ProximoError

KEEP_DAYS = 8
_LATEST = "latest.json.gz"
_MAX_BYTES = 4 * 1024 * 1024        # the store drops a bigger snapshot, and the door says nothing
_IDENTITY = ("id", "vmid", "volid", "name")


def _now() -> float:
    return time.time()


def enabled() -> bool:
    return os.environ.get("PROXIMO_STORE", "").strip().lower() not in {"0", "false", "no", "off"}


def key(product: str, url: str, called: str, args: dict[str, Any]) -> str:
    """The key of one read on one remote (`url`). `url` is part of the key, so that Proximo never compares
    two remotes that share one ledger."""
    spelled = json.dumps([product, url, called, sorted((k, str(v)) for k, v in args.items())])
    return hashlib.sha256(spelled.encode()).hexdigest()[:24]


def _write(path: str, blob: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".keep-", suffix=f".{os.getpid()}")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(blob)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


def keep(base: str, product: str, url: str, called: str, args: dict[str, Any], rows: list[dict]) -> None:
    """Keep a snapshot of one read. It raises on a filesystem failure. The engine drops the error, because the
    store must never fail the read."""
    now = _now()
    blob = gzip.compress(json.dumps({"product": product, "called": called, "args": args, "ts": now,
                                     "rows": rows}, default=str).encode())
    if len(blob) > _MAX_BYTES:
        return
    d = os.path.join(base, key(product, url, called, args))
    for path in (base, d):
        os.makedirs(path, mode=0o700, exist_ok=True)
        _own(path)
    _write(os.path.join(d, _LATEST), blob)
    day = datetime.datetime.fromtimestamp(now, datetime.UTC).strftime("%Y-%m-%d") + ".json.gz"
    if not os.path.exists(os.path.join(d, day)):
        _write(os.path.join(d, day), blob)
    days = (f for f in os.listdir(d) if re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}\.json\.gz", f))
    for old in sorted(days)[:-KEEP_DAYS]:
        os.unlink(os.path.join(d, old))


def _own(path: str) -> None:
    """Require a real directory that this process owns, and make it owner-only. Anyone can compute the key
    from public facts. A symlink at that path sends the estate inventory wherever it points. `makedirs`
    accepts a symlink, and `mode=` applies only at creation. So this function refuses it, and the engine
    skips the snapshot."""
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
        raise PermissionError(f"{path} is not a directory this process owns")
    os.chmod(path, 0o700)


class _Unreadable(Exception):
    pass


def _load(path: str) -> dict[str, Any] | None:
    """None when the file is absent. `_Unreadable` when it is not a snapshot (a torn write, a disk fault, an
    edit). So a caller can skip one bad day and still answer."""
    try:
        with gzip.open(path, "rb") as f:
            snap = json.loads(f.read())
    except FileNotFoundError:
        return None
    except (OSError, EOFError, ValueError) as e:
        raise _Unreadable(type(e).__name__) from e
    if not (isinstance(snap, dict) and isinstance(snap.get("ts"), (int, float))
            and isinstance(snap.get("rows"), list)):
        raise _Unreadable("not a snapshot")
    return snap


def _load_or_skip(path: str) -> dict[str, Any] | None:
    try:
        return _load(path)
    except _Unreadable:
        return None


def latest(base: str, product: str, url: str, called: str, args: dict[str, Any]) -> dict[str, Any] | None:
    return _load_or_skip(os.path.join(base, key(product, url, called, args), _LATEST))


#: The longest window of a recall: ten years. The store keeps far less. A longer number is not a window: it
#: can make the note exceed its size limit, or overflow a float.
MAX_WINDOW_S = 3650 * 86400
_UNIT_S = {"m": 60, "h": 3600, "d": 86400}


def _window(since: str) -> tuple[int, str]:
    echo.check_input("words", since)          # text of the caller: refuse it by its length, never quote it
    m = re.fullmatch(r"\s*0*([0-9]{1,7})\s*([mhd])\s*", since or "", re.ASCII)
    if not m or int(m.group(1)) == 0 or int(m.group(1)) * _UNIT_S[m.group(2)] > MAX_WINDOW_S:
        raise ProximoError(f"since={since!r} is not a window: say 30m, 24h or 7d (at most 3650d)")
    return int(m.group(1)), m.group(2)


def parse_since(since: str) -> int:
    n, unit = _window(since)
    return n * _UNIT_S[unit]


def said_since(since: str) -> str:
    """The window as Proximo reads it (`24h`), never as the caller typed it. Padding, zeros and whitespace are
    bytes of the caller. A note that repeats them has no size limit in the header of a recall."""
    n, unit = _window(since)
    return f"{n}{unit}"


def _identity(rows: list[dict]) -> str | None:
    for k in _IDENTITY:
        if rows and all(k in r for r in rows):
            return k
    return None


def changes(base: str, product: str, url: str, called: str, args: dict[str, Any], since: str) -> dict[str, Any]:
    """What is added, gone and changed between the newest snapshot and the newest one that is at least `since`
    old. With no snapshot that old, it uses the oldest one and says so. The answer lists the changes and
    their counts."""
    window = parse_since(since)
    d = os.path.join(base, key(product, url, called, args))
    try:
        if os.path.lexists(d):
            _own(d)
        now_snap = _load(os.path.join(d, _LATEST))
    except (_Unreadable, OSError) as e:
        raise ProximoError(f"the snapshot kept for {product} GET {called} is unreadable "
                           f"({e}); read it live once and the next one replaces it") from e
    if now_snap is None:
        raise ProximoError(f"nothing is kept for {product} GET {called} yet: read it once (a cron job "
                           f"on the shell door keeps it current) and ask again")
    snaps = [s for s in (_load_or_skip(os.path.join(d, f)) for f in sorted(os.listdir(d))
                         if f.endswith(".json.gz")) if s is not None]
    cutoff = _now() - window
    older = [s for s in snaps if s["ts"] <= cutoff]
    then = max(older, key=lambda s: s["ts"]) if older else min(snaps, key=lambda s: s["ts"])
    ident = _identity(then["rows"] + now_snap["rows"])

    def by_id(rows: list[dict]) -> dict[str, dict]:
        return {str(r[ident]) if ident else json.dumps(r, sort_keys=True): r for r in rows}

    def same(x: Any, y: Any) -> bool:
        # PVE returns a comma list in any order, as in storage `content` ("rootdir,images" or "images,rootdir").
        # The same set is not a change.
        if isinstance(x, str) and isinstance(y, str) and "," in x:
            return sorted(x.split(",")) == sorted(y.split(","))
        return x == y

    a, b = by_id(then["rows"]), by_id(now_snap["rows"])
    out: list[dict] = [{"change": "added", **b[k]} for k in b if k not in a]
    out += [{"change": "gone", **a[k]} for k in a if k not in b]
    for k in (k for k in b if k in a):
        diff = {f: [a[k].get(f), b[k].get(f)] for f in sorted(set(a[k]) | set(b[k]))
                if not same(a[k].get(f), b[k].get(f))}
        if diff:
            out.append({"change": "changed", **({ident: b[k][ident]} if ident else {}), **diff})
    counts = {c: sum(1 for x in out if x["change"] == c) for c in ("added", "gone", "changed")}
    span = int(now_snap["ts"] - then["ts"])
    answer: dict[str, Any] = {
        "source": "store", "counts": counts, "changes": out,
        "from": _iso(then["ts"]), "to": _iso(now_snap["ts"]),
        "window_s": span, "to_age_s": int(_now() - now_snap["ts"]),
    }
    notes = []
    if not older:
        notes.append(f"asked for {said_since(since)}; the oldest snapshot kept is only {span}s before the "
                     f"newest, so this is the change over that span")
    if answer["to_age_s"] >= STALE_S:
        # Only a read of the path keeps a snapshot, so Proximo knows nothing after the newest one. Without a
        # note, an old snapshot can read as "0 changes".
        notes.append(f"the newest snapshot is {answer['to_age_s'] / 3600:.1f} h old and nothing after it is "
                     f"known: read it live to keep a fresh one")
    if notes:
        answer["note"] = "; ".join(notes)
    return answer


#: The age at which a `since=` answer says that its newest snapshot is old.
STALE_S = 3600


def _iso(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, datetime.UTC).isoformat(timespec="seconds")
