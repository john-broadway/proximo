"""The file of the estate memory: who can read it, how it opens, and its tables.

The file holds the names of an estate as plain text, so only its owner can read it. `_guard` checks the
file before SQLite opens it, and `opened` checks that SQLite opened the same file. Proximo refuses a file
that fails a check, and never repairs it. The data is a copy of what Proxmox said. Proximo empties a file
of an older format and makes it again. If you delete the file, you lose only time.
"""
from __future__ import annotations

import contextlib
import os
import sqlite3
import stat
from collections.abc import Iterator
from typing import Any
from urllib.parse import quote

from proximo.errors import ProximoError
from proximo.operator import settings

SCHEMA_VERSION = 6                  # the format of the tables below

#: The tables:
#: - `entity`: each thing, one time for each remote (`product`, and `url` of the remote). `uses` holds
#:   the storages and bridges of a guest, with the slots.
#: - `sighting`: the list that names a thing, and when the list stopped.
#: - `meta`: the time of each read, and what the last learn found.
SCHEMA = """
CREATE TABLE entity (
    id INTEGER PRIMARY KEY,
    product TEXT NOT NULL, url TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL, nid TEXT NOT NULL,
    ident TEXT, name TEXT, node TEXT, status TEXT, detail TEXT, uses TEXT,
    last_seen REAL NOT NULL, gone_at REAL, config_as_of REAL, untrusted INTEGER NOT NULL DEFAULT 0, source TEXT,
    UNIQUE (product, url, nid));
CREATE TABLE sighting (
    product TEXT NOT NULL, url TEXT NOT NULL, nid TEXT NOT NULL, owner TEXT NOT NULL, seen REAL NOT NULL,
    dropped REAL, PRIMARY KEY (product, url, nid, owner)) WITHOUT ROWID;
CREATE INDEX sighting_owner ON sighting (product, url, owner, dropped);
CREATE TABLE meta (
    product TEXT NOT NULL, url TEXT NOT NULL, k TEXT NOT NULL, v TEXT, PRIMARY KEY (product, url, k)) WITHOUT ROWID
"""


class Unusable(ProximoError):
    """Proximo cannot use the memory: it is off, or its file is refused. The operator can change that."""


def _euid() -> int:
    return os.geteuid()


def _is_link(p: str) -> bool:
    return os.path.islink(p)


def _guard(p: str, create: bool) -> os.stat_result | None:
    """The stat of the file, or None when it is absent and `create` is false. It refuses:
    - a link, at the file or at a file that SQLite puts beside it
    - a file that is not a regular file, or has a second name
    - a file of a different user, or one that others can read
    - an empty file that this call did not make, because a wrong path would make it a database"""
    for f in (p, p + "-journal", p + "-wal", p + "-shm"):
        if _is_link(f):
            raise Unusable("the memory file (or its journal) is a symlink: refusing to open estate state through it")
    made = False
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        if not create:
            return None
        os.makedirs(os.path.dirname(p) or ".", mode=0o700, exist_ok=True)
        try:
            os.close(os.open(p, os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_NOFOLLOW, 0o600))
            made = True
        except FileExistsError:       # a different process made it, or it is a link: the checks below apply
            pass
        st = os.lstat(p)
    if not stat.S_ISREG(st.st_mode):
        raise Unusable("the memory file is not a regular file")
    if st.st_nlink > 1:
        raise Unusable("the memory file has a second name (a hard link): refusing; remove the other name")
    if st.st_uid != _euid():
        raise Unusable("the memory file is owned by another user: refusing to read or write it")
    if st.st_mode & 0o077:
        raise Unusable(f"the memory file is group/other-accessible (mode {stat.S_IMODE(st.st_mode):03o}): "
                       "refusing; chmod 600 it, or delete it (it is derived)")
    if st.st_size == 0 and not made:
        raise Unusable("the memory file is an empty file memory did not create: refusing to write a database "
                       "into it; delete it if it is meant to be the memory (it is derived)")
    return st


@contextlib.contextmanager
def opened(ledger_path: str, *, create: bool) -> Iterator[sqlite3.Connection | None]:
    """Open the file, in one transaction that commits when the block ends with no error. None when the file is
    absent and `create` is false."""
    p = settings.memory_path(ledger_path)
    st = _guard(p, create)
    if st is None:
        yield None
        return
    try:    # `mode=rw` never makes a file: a path that becomes a link after the check makes nothing
        db = sqlite3.connect(f"file:{quote(p, safe='/')}?mode=rw&nofollow=1", uri=True, timeout=0.5)
    except sqlite3.Error as exc:
        raise Unusable(f"the memory file could not be opened ({type(exc).__name__}): refusing") from exc
    with contextlib.closing(db):
        after = os.lstat(p)
        if stat.S_ISLNK(after.st_mode) or (after.st_dev, after.st_ino) != (st.st_dev, st.st_ino):
            raise Unusable("the memory file changed between its check and its open: refusing")
        _make_current(db)
        db.execute("PRAGMA synchronous=NORMAL")
        with db:
            yield db


def _version(db: sqlite3.Connection) -> int:
    return db.execute("PRAGMA user_version").fetchone()[0]


def _make_current(db: sqlite3.Connection) -> None:
    """Empty a file of an older format and make its tables again. A file of a newer format is refused."""
    if _version(db) == SCHEMA_VERSION:
        return
    if _version(db) > SCHEMA_VERSION:
        raise Unusable(f"the memory file is schema {_version(db)}, newer than this Proximo's {SCHEMA_VERSION}: "
                       "upgrade this Proximo, or move the file")
    db.execute("BEGIN IMMEDIATE")
    with db:
        if _version(db) == SCHEMA_VERSION:              # a different process made the tables during the wait
            return
        tables = [n for (n,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'")]
        if tables and "entity" not in tables:
            raise Unusable("the memory file is a database that the memory did not make: refusing to empty it")
        for name in tables:
            db.execute(f'DROP TABLE IF EXISTS "{name}"')
        for statement in SCHEMA.split(";"):
            db.execute(statement)
        db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
    with contextlib.suppress(sqlite3.Error):            # the free pages still hold the names: clear them
        db.execute("PRAGMA journal_mode=WAL").fetchone()
        db.execute("VACUUM")
        db.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()


def meta(db: sqlite3.Connection, product: str, url: str, k: str) -> str | None:
    row = db.execute("SELECT v FROM meta WHERE product=? AND url=? AND k=?", (product, url, k)).fetchone()
    return row[0] if row else None


def put_meta(db: sqlite3.Connection, product: str, url: str, k: str, v: Any) -> None:
    db.execute("INSERT INTO meta VALUES (?,?,?,?) ON CONFLICT (product, url, k) DO UPDATE SET v=excluded.v",
               (product, url, k, str(v)))


def add_meta(db: sqlite3.Connection, product: str, url: str, k: str, n: int = 1) -> None:
    put_meta(db, product, url, k, int(meta(db, product, url, k) or 0) + n)
