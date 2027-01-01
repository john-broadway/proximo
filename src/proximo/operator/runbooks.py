"""The operator's runbooks: a folder of markdown files. Proximo has no runbook of its own in its code.

`PROXIMO_RUNBOOKS_DIR` names a folder. Each file in it named like `drain_node.md` is one runbook:
a title line (`# Drain a node`), a product line (`product: pve`), then the operator's own procedure
as fixed text. Proximo writes none of them and reads none of them to decide anything. A runbook
is words for the caller, and every step that it names still goes through `engine.execute`.

A runbook is served as the operator wrote it. Proximo asks two things of the file, because a door
needs them: a title, and the product, so that an install without that product does not serve it.

Proximo also reads each call that a runbook names in the spelling of the vendor (`GET /nodes`,
`POST /nodes/{node}/qemu/{vmid}/status/stop`). A call that the product does not publish, or that
Proximo holds or excludes, is advice of doctor and of `proximo-shell runbook list`: the engine would
refuse that step. The runbook is still served. The check reads only an upper-case method, one space
and a path, so it does not see a call that is written in a different form.

A broken file or folder does not stop a door: only the callers lose the guidance. `operator.text_file`
reads each file, so it refuses a link to a credential, as for the instructions file. A message about
a file says only its name, which matches `NAME`, and a method and path.
"""
from __future__ import annotations

import os
import re
import sys
from collections.abc import Callable
from typing import Any, NamedTuple

from proximo.core import engine, governance
from proximo.errors import ProximoError
from proximo.operator import text_file
from proximo.vendor import api_tree

ENV = "PROXIMO_RUNBOOKS_DIR"
#: The limit for each file, in bytes. A session carries the text of a runbook when it asks for it.
CAP = 8192
#: Proximo refuses a whole folder with more entries than this, so the listing has a limit.
FOLDER_MAX = 4096
#: Over this many characters, doctor gives advice only: shorter is better.
SOFT = 1800

#: The file name of a runbook. A message says only this name about a file, so it holds no odd byte.
NAME = re.compile(r"[a-z][a-z0-9_]{0,39}\.md")
#: A method and a path as a runbook writes them: an upper-case method, one space, a path with no dot.
METHOD_AND_PATH = re.compile(r"\b(GET|POST|PUT|DELETE) (/[A-Za-z0-9_{}/-]+)")
_TITLE_MAX = 80
#: The start of doctor's flag for a served runbook over `SOFT`. The flag is advice, not incompleteness.
LONG = "an operator runbook is over"
#: The start of doctor's flag for a served runbook that names a call the engine would refuse. It is advice.
DOUBT = "an operator runbook names a call that would be refused"
#: The description of each runbook in each list that a caller reads. It says whose the runbook is.
DESCRIPTION = "Operator runbook (not Proximo's)."


class Runbook(NamedTuple):
    name: str
    title: str
    product: str
    text: str                     # the served text: one fixed line, a blank line, the file


class RefusedRunbook(NamedTuple):
    name: str
    reason: str


class Doubt(NamedTuple):
    name: str                     # the runbook, which is served
    reason: str                   # why the engine would refuse one call that it names


class Folder(NamedTuple):
    served: tuple[Runbook, ...]   # in name order
    refused: tuple[RefusedRunbook, ...]
    ignored: int                  # entries that are not runbook files by name
    doubts: tuple[Doubt, ...] = ()


def _unread(refused: text_file.Refused) -> str:
    kind, other = refused.kind, refused.collides
    if kind == text_file.SECRET:
        return f"it is a file that {other} names: a credential is never served"
    if kind == text_file.UNPROVEN and other == "this platform":
        return "this platform cannot say where an opened file really is, so nothing proves it is not a credential"
    if kind == text_file.UNPROVEN:
        return f"{other} could not be read, so nothing proves it is not a credential"
    return {text_file.UNREADABLE: "this process cannot read it",
            text_file.NOT_REGULAR: "it is not a regular file",
            text_file.LINKED: "it has a second name (a hard link): a words file has one",
            text_file.OVER: f"it is over {CAP} bytes",
            text_file.NOT_UTF8: "it is not UTF-8 text",
            text_file.EMPTY: "it is empty"}[kind]


def _judge(product: str, method: str, path: str) -> str | None:
    """Why the engine would refuse this method and path, or None when Proximo calls them."""
    said = f"{method} {path}"
    try:
        row = engine.resolve(product, method, path)
    except ProximoError:
        # `resolve` gives the same error for an excluded path and for an unpublished one. The vendor
        # publishes an excluded path, so look in the table by the written spelling to say which.
        if governance.table().get((product, method, path)) is None:
            return f"{product} does not publish {said}"
        return f"Proximo does not call {said}"
    if row.excluded or row.held:
        return f"Proximo does not call {said}"
    if "{" in path and row.path != path:
        # `resolve` reads any `{x}` as a value, so it judges `/nodes/{node}/{execute}` as a sibling
        # path. Say a template that is not in the spelling of the vendor.
        return f"{product} does not publish a template in that spelling: {said}"
    return None


def check(name: str, text: str) -> Runbook:
    """Make a runbook from this text, or raise `ProximoError` with the one reason not to serve it: its title or
    its product line."""
    lines = [line.rstrip("\r") for line in text.split("\n")]
    title = lines[0][2:].strip() if lines[0].startswith("# ") else ""
    if not 1 <= len(title) <= _TITLE_MAX or not title.isprintable():
        raise ProximoError(f"its first line is not a title (`# ` and 1 to {_TITLE_MAX} printable characters)")
    second = next((line.strip() for line in lines[1:] if line.strip()), "")
    if second.startswith("plane:"):
        raise ProximoError("the line after its title starts with `plane: `, and that line is now `product: `")
    product = second.removeprefix("product: ")
    if second != f"product: {product}" or product not in api_tree.PRODUCTS:
        raise ProximoError("the line after its title is not `product: ` and one of " + ", ".join(api_tree.PRODUCTS))
    return Runbook(name, title, product, f"Operator runbook (not Proximo's): {name}.\n\n{text}")


def doubts(book: Runbook, judged: dict[tuple[str, str, str], str | None] | None = None) -> list[str]:
    """Each call that the runbook names and the engine would refuse, one sentence for each, in the order written.
    `judged` holds the answer for each method and path, so one load of a folder judges each one time."""
    judged = {} if judged is None else judged
    out: list[str] = []
    for m in METHOD_AND_PATH.finditer(book.text):
        key = (book.product, m.group(1), m.group(2))
        if key not in judged:
            judged[key] = _judge(*key)
        reason = judged[key]
        if reason is not None and reason not in out:
            out.append(reason)
    return out


def load() -> Folder | None:
    """Read the folder, or return None when the variable is unset.
    Raise `ProximoError` when the folder is unusable. A bad file gives a `RefusedRunbook`, and the others pass."""
    where = os.environ.get(ENV, "").strip()
    if not where:
        return None
    names: list[str] = []
    ignored = 0
    try:
        with os.scandir(os.path.expanduser(where)) as entries:
            for seen, entry in enumerate(entries, start=1):
                if seen > FOLDER_MAX:
                    raise ProximoError(f"{ENV} names a folder of more than {FOLDER_MAX} entries: "
                                       "a runbooks folder holds runbooks")
                if NAME.fullmatch(entry.name):
                    names.append(entry.name)
                else:
                    ignored += 1
    except (OSError, ValueError):
        raise ProximoError(f"{ENV} does not name a folder this process can read") from None
    names.sort()
    served: list[Runbook] = []
    refused: list[RefusedRunbook] = []
    doubted: list[Doubt] = []
    judged: dict[tuple[str, str, str], str | None] = {}     # judge each path one time, for all the files
    for file in names:
        name = file.removesuffix(".md")
        try:
            try:
                text = text_file.read(os.path.join(os.path.expanduser(where), file), CAP)
            except text_file.Refused as e:
                raise ProximoError(_unread(e)) from None
            book = check(name, text)
            served.append(book)
            doubted += [Doubt(name, reason) for reason in doubts(book, judged)]
        except ProximoError as e:
            refused.append(RefusedRunbook(name, str(e)))
    return Folder(tuple(served), tuple(refused), ignored, tuple(doubted))


def read_at_start() -> tuple[Runbook, ...]:
    """Read the folder one time when a door starts, and say each refusal one time on stderr.
    Return the runbooks that pass, in name order. A refused folder stops no door."""
    try:
        folder = load()
    except ProximoError as e:
        print(f"proximo: {e}; no caller receives the operator's runbooks until it is fixed", file=sys.stderr)
        return ()
    if folder is None:
        return ()
    for line in said(folder):
        print(f"proximo: {line}", file=sys.stderr)
    return folder.served


def station(flags: list[str], scrub: Callable[[ProximoError], str]) -> dict[str, Any]:
    """Make the runbooks section of doctor.
    It reads the folder now, so it does not describe a running door. `scrub` cleans a repeated error."""
    if not os.environ.get(ENV, "").strip():
        return {"configured": False}
    section: dict[str, Any] = {"configured": True, "cap": CAP}
    try:
        folder = load()
    except ProximoError as e:
        flags.append("the runbooks folder is set and unusable, so no caller receives the operator's "
                     f"runbooks: {(reason := scrub(e))}")
        section["error"] = reason
        return section
    assert folder is not None  # noqa: S101 -- the variable is set, so load() read a folder
    section.update(served=len(folder.served), refused=len(folder.refused), ignored=folder.ignored)
    flags.extend([*said(folder), *advice(folder)])
    return section


def advice(folder: Folder) -> list[str]:
    """Advice from doctor, never a refusal: one sentence for each served runbook over `SOFT`, and one for each
    call that a served runbook names and the engine would refuse."""
    return [f"{LONG} {SOFT} characters ({len(book.text)}): {book.name}: "
            "shorter is better" for book in folder.served if len(book.text) > SOFT] + doubted(folder)


def doubted(folder: Folder) -> list[str]:
    """One sentence for each call that a served runbook names and the engine would refuse."""
    return [f"{DOUBT}: {d.name}: {d.reason}" for d in folder.doubts]


def said(folder: Folder) -> list[str]:
    """One sentence for each refused runbook. A door says it at start, and doctor flags it."""
    return [f"an operator runbook is not served: {r.name}: {r.reason}" for r in folder.refused]
