"""What an answer holds: its envelope, the fields that the caller asked for and what Proximo withholds.

`execute` builds each answer here. The envelope holds the data of the vendor and what Proximo knows about the
call. `project` keeps only the fields that the caller named. `withhold` removes each value that the record names
a secret before the answer leaves. It takes the mask of the user part of a URL from `ledger_row`.
"""
from __future__ import annotations

import re
from typing import Any

from proximo import echo
from proximo.core import arguments, gates, ledger_row, unwritable
from proximo.core.row import NO_RULE, READ, Row, Rule
from proximo.errors import ProximoError
from proximo.secret_file import redact


def _lost(landed: Any) -> dict[str, str]:
    """The words of the answer if Proximo could not write the outcome row of a call that ran (`landed` is
    None)."""
    lost = {} if landed is not None else {
        "receipt": "outcome not recorded: the ledger could not be written after the vendor answered; "
                   "the plan row written before the call is on the chain"}
    return lost


def _read_lost(landed: Any, what: str = "read") -> dict[str, str]:
    """The words of the answer if Proximo could not write the row of a read that ran, or of a diagnosis
    (`what`). A read does not stop for its row and has no row before it, so only the caller can know."""
    return {} if landed is not None else {"receipt": f"not recorded: the ledger could not be written; this {what} "
                                                     "has no row"}


def _built(row: Row, called: str, data: Any, text: str | bool | None = None) -> dict[str, Any]:
    """The envelope of a call that ran, even if the build of it fails. The build (with the withhold, at any depth)
    is work of Proximo, and its failure must not read as "not configured". The answer then says why it holds no
    data, and each door says so (`unwritable`)."""
    try:
        return _envelope(row, called, data, text=text)
    except Exception as exc:
        return {"method": row.method, "published_path": row.path, "product": row.product, "access": row.access,
                unwritable.UNBUILT: f"the answer could not be built ({type(exc).__name__})"}


def _envelope(row: Row, called: str, data: Any, fields: str | None = None,
              beside: dict[str, Any] | None = None, task: dict[str, Any] | None = None,
              node: str | None = None, evaluating: bool = False, text: str | bool | None = None) -> dict[str, Any]:
    # The rule is the line of the path if it has one, else that of the read, for each method. A change that echoes
    # its resource (a PBS PUT of an OpenID realm returns the config with the client key) holds what the read holds.
    # A token mint answers a secret that its read never shows, so its line says bearer (served whole, labeled)
    # or drops the echo.
    # Withhold first, then project (only with `fields=`), then fence, so the withheld list names each credential
    # that the vendor sent, even one that projection drops.
    data, withheld = withhold(data, row.secret)
    total = len(data) if isinstance(data, list) else None
    missing: list[str] = []
    if row.access == READ:
        missing = absent(data, fields, record=not evaluating)
        data = project(data, fields, record=not evaluating, named=not row.untrusted)
    fenced = row.untrusted and gates.fence_on()
    # The text of the vendor goes beside data that no door can write (a number written `inf` or `nan`). It is not
    # shown if the answer had a withheld value (None) or repeats a key (False). It is also not shown if projection
    # or the fence leaves no such number. It stays as sent, but `redact` withholds a literal that the
    # operator registered and the password of a URL.
    shown = redact(text) if isinstance(text, str) else text
    spelled = {unwritable.TEXT: None if withheld else shown} if text is not None and not echo.finite(data) else {}
    return {
        "method": row.method,
        "product": row.product,
        "access": row.access,
        "derived": False,          # the bytes of the vendor, not text that Proximo made
        "published_path": row.path,  # the form of the path in the API document of Proxmox
        "path": called,                # the path that ran
        "untrusted": row.untrusted,   # a fact about the path; the environment sets the behavior
        **({"total": total} if total is not None else {}),   # counted from the raw rows
        **({"withheld": withheld} if withheld else {}),   # the fields of the record that this answer held
        # The names in `fields=` that no row has, because Proxmox omits an unset key. They are the words of the
        # caller, escaped as in a refusal, never a key of the vendor.
        **({"fields_absent": [_said(n) for n in missing]} if missing else {}),
        # An answer that is a credential is served whole, because the caller asked for it, and says so. The ledger
        # holds no bytes of a read and the store keeps only lists, so it goes no further.
        **({"bearer_credential": b} if (b := row.secret[4]) else {}),
        **(beside or {}),
        **({"task": task} if task is not None else {}),
        **({"default_node": {"node": node, "from": arguments.NODE_FROM}} if node is not None else {}),
        **({} if fenced else spelled),
        "data": gates.fence(row.key, data) if fenced else data,
    }


def _carries(names: set[str], named: bool) -> str:
    """The keys that a `fields=` refusal lists. A refusal is the words of the door, so on an untrusted path (keys
    that a guest wrote) it gives only their count. On a trusted path it quotes each name (`_said`)."""
    if not named:
        return f"{len(names)} keys (the vendor's words on an untrusted path, not echoed; fields='all' shows them)"
    return ", ".join(_said(name) for name in sorted(names))


def _said(name: str) -> str:
    """A name in a `fields=` refusal (the asked name or a key): escaped, then quoted."""
    # Escape the backslash, the quote and the line breaks first, so that the result has no bare quote and no raw
    # newline. Else a key `a', 'b` reads as two names, and a newline makes a false second refusal line.
    return "'" + echo.plain(name.translate(_SAID_ESCAPES)) + "'"


_SAID_ESCAPES = str.maketrans({"\\": "\\\\", "'": "\\'", "\n": "\\n", "\r": "\\r", "\t": "\\t"})


class NoSuchField(ProximoError):
    """`fields=` named a key that the answer does not have. For a caller it is a refusal as any other."""


def absent(data: Any, fields: str | None, *, record: bool = True) -> list[str]:
    """The names in `fields=` that the answer does not have, in the order of the caller. Proxmox omits an unset
    key (`lock` on a guest that is not locked, `cpulimit` if there is none). So a correct answer can lack a name.
    `project` keeps the names that are there and the envelope lists the others, so "is anything locked?" gets an
    answer. `project` refuses only if the answer has none of the names, which means a typing error or a wrong
    path."""
    if fields is None or fields.strip().lower() == "all":
        return []
    want = [f.strip() for f in fields.split(",") if f.strip()]
    if isinstance(data, dict) and record:
        have = set(data)
    elif isinstance(data, list):
        have = {k for r in data if isinstance(r, dict) for k in r}
    else:
        return []
    return [name for name in dict.fromkeys(want) if name not in have]


def project(data: Any, fields: str | None, *, record: bool = True, named: bool = True) -> Any:
    """Keep the fields that the caller asked for. With no `fields=` (or 'all') the data is whole, as the vendor
    sent it. In a list, it projects each record (a dict) and keeps other items as they are. It also projects one
    record (a node status) by the named keys. It leaves out a name that the answer does not have (`absent` lists
    it) and refuses only if the answer has none of the names. `record=False` is a read of the door for a verdict
    (diagnose), where a single record passes to the shape check. `named=False` marks an untrusted path, whose keys
    are counted, never named."""
    if fields is None or fields.strip().lower() == "all":
        return data
    if isinstance(data, dict) and record:
        want = [f.strip() for f in fields.split(",") if f.strip()]
        if not want:
            raise ProximoError("fields: give names ('a,b'), 'all', or leave it out for the whole record")
        if not any(name in data for name in want):
            name = next(n for n in want if n not in data)
            raise NoSuchField(f"fields: no key {_said(name)} in this record (Proxmox leaves out a key that is "
                              f"not set); it carries: {_carries(set(data), named)}")
        return {k: data[k] for k in want if k in data}
    if not isinstance(data, list):
        return data
    records = [r for r in data if isinstance(r, dict)]
    want = [f.strip() for f in fields.split(",") if f.strip()]
    if not want:
        raise ProximoError("fields: give names ('a,b'), 'all', or leave it out for the whole rows")
    if not data:
        return data         # no rows is an answer: the empty list, not a refusal
    if not records:
        raise ProximoError("fields: the rows are not records, there is nothing to project")
    have = {k for r in records for k in r}
    if not any(name in have for name in want):
        name = next(n for n in want if n not in have)
        raise NoSuchField(f"fields: no row carries {_said(name)} (Proxmox leaves out a key that is not set); "
                          f"the rows carry: {_carries(have, named)}")
    return [{k: r[k] for k in want if k in r} if isinstance(r, dict) else r for r in data]


# ---- what an answer can hold -----------------------------------------------------------------
#
# One record (secrets.toml) and one function, `withhold`, remove credentials from an answer before the envelope
# exists. `core/kept.py` calls `withhold` too, for what a read leaves for the memory and the store. Examples of a
# credential are these:
# - a PBS remote password
# - a fetchmail pass
# - an SDN lock token
#
# A cloud-config `password:` or `passwd:` line (also `hashed_passwd` and `plain_text_passwd`), with any indent.
_PASSWORD_LINE = re.compile(r"(?im)^(?P<head>[ \t-]*(?:plain_text_|hashed_)?passw(?:or)?d[ \t]*:[ \t]*)\S.*$")


def withhold(data: Any, rule: Rule) -> tuple[Any, list[str]]:
    """(`data` without its credentials, the sorted names that it withheld, for the envelope). It removes the
    credential fields of the rule at any depth and masks the userinfo of the URL fields.

    A field name does not reach two shapes. The pending and cloud-init reads of PVE give `{key, value, pending}`
    rows, with the option in `key` and the secret in `value`. Such a row has its values withheld if `key` is in
    the `rows` of the line. A text body (the cloud-init user data) has its `password:` lines masked if the line
    says `text`. A row that the record does not name (`NO_RULE`) stays as it is."""
    if rule == NO_RULE:
        return data, []
    drop, urls, rows, text, _bearer = rule
    seen: set[str] = set()
    # A loop, not a call for each level, so that an answer with thousands of levels works. It builds each node
    # into the slot of its parent, and a dict keeps the order of its keys.
    top: list[Any] = [None]
    stack: list[tuple[Any, Any, Any]] = [(data, top, 0)]
    while stack:
        v, parent, at = stack.pop()
        if isinstance(v, dict) and v.get("key") in rows:
            seen.add(v["key"])
            parent[at] = {k: ("[withheld]" if k in ("value", "pending") and x is not None else x)
                          for k, x in v.items()}
        elif isinstance(v, str) and text:
            masked = _PASSWORD_LINE.sub(r"\g<head>[withheld]", v)
            if masked != v:
                seen.add("password")
            parent[at] = masked
        elif isinstance(v, dict):
            out: dict[Any, Any] = {}
            parent[at] = out
            for k, x in v.items():
                if k in drop:
                    seen.add(k)
                    continue
                if k in urls and isinstance(x, str) and (masked := ledger_row._mask_userinfo(x, url=True)) != x:
                    seen.add(k)
                    out[k] = masked
                    continue
                out[k] = None
                stack.append((x, out, k))
        elif isinstance(v, list):
            items: list[Any] = [None] * len(v)
            parent[at] = items
            stack.extend((x, items, n) for n, x in enumerate(v))
        else:
            parent[at] = v
    return top[0], sorted(seen)
