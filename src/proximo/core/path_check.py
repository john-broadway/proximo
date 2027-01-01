"""How a path is written and checked: each path of a call is one that Proxmox publishes.

Three rules:

  1. A path must name a path that the vendor publishes. `published` matches it against the tree of the vendor
     (`proximo.vendor.api_tree`) before Proximo sends a request.
  2. The spelling that Proximo governs is the spelling that Proximo sends. `reject_malformed` refuses a path
     that a URL library can read in a different way.
  3. The ledger has one spelling for each resource (`canonical`).

This file holds no client and no ledger. `engine.resolve` and the estate memory call it.
"""

from __future__ import annotations

import re
from urllib.parse import unquote

from proximo import echo
from proximo.errors import ProximoError
from proximo.vendor import api_tree

_BAD_SEGMENT = re.compile(r"[\s?#]|[\x00-\x1f\x7f]")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# A placeholder is a whole segment (`{node}`). With a brace anywhere else (`{/x}`, `a{b}`), the normalizer of
# the table can join it across a `/`. Then the governed path has a different segment count from the path sent.
_PLACEHOLDER = re.compile(r"\{[A-Za-z0-9_-]+\}")



def _gated(published: str, prefix: str) -> bool:
    """True if `prefix` names the published path or a subtree of it: equal, or a child by whole segment."""
    return published == prefix or published.startswith(prefix + "/")


def reject_malformed(path: str, *, allow_placeholders: bool = False) -> None:
    """Refuse a path whose spelling could make the governed string differ from the sent one.

    The engine governs a normalized path and sends an unnormalized one. Without this check, `//nodes/backup` on
    pbs is governed as `GET /nodes/{node}` while httpx joins it to `/backup`, an excluded protocol tunnel. So,
    before Proximo matches the path or reads a credential, it refuses all that a URL library can read differently:
    - `//` and `..`
    - `?` and `#`
    - whitespace and control characters

    `allow_placeholders` lets a lookup accept the published template (`/nodes/{node}/status`), which a plan can
    ask about. `execute` never sends a path with placeholders.

    A value with a slash (a CIDR, a volume id) is one segment with `%2F`. So this also refuses a path whose
    decoded spelling has one of these:
    - a control character (a `%0A` becomes the newline that separates the fields that FORBID reads)
    - an empty, `.` or `..` segment
    - a `%` that stays after one decode (`%252F`, `%zz`)

    It allows an encoded space, `#` or `?` inside a value. The request gets the encoded bytes, and a file name
    such as `Windows 11 Pro.iso` can have them.

    It refuses a lone `.` segment (raw or `%2e`) as it refuses `..`, because httpx removes a dot segment:
    `PUT /nodes/localhost/network/.` is governed as a change of one interface but sent to
    `/nodes/localhost/network`. A dot inside a value (`.vmbr0`, `a..b.iso`) is a name, not a segment.
    """
    decoded = unquote(path)
    bad = (
        not path.startswith("/")
        or "//" in path
        or "//" in decoded
        or _BAD_SEGMENT.search(path)
        or _CONTROL.search(decoded)
        or not {".", ".."}.isdisjoint(decoded.split("/"))
        or "%" in decoded
        or (not allow_placeholders and ("{" in path or "}" in path))
        or any(("{" in seg or "}" in seg) and not _PLACEHOLDER.fullmatch(seg) for seg in path.split("/"))
    )
    if bad:
        raise ProximoError(
            f"malformed path {repr(echo.plain(path))}: an absolute API path"
            + ("" if allow_placeholders else " with real values in it (no `{placeholders}`)")
            + ", no query string, no empty, '.' or '..' segments and no whitespace; inside a value "
              "a '/' is %2F, a control character is refused however it is spelled, and a '%' "
              "must not survive one decode (query parameters go in `args`)"
        )


def validate(product: str, path: str) -> str:
    """Return the published form of `path` when it is a GET that the product publishes and no lane gates.

    If not, raise a ProximoError that says why. No file of the package calls this function: the tests and the
    fuzzer use it as a second opinion on the table."""
    if product not in api_tree.PRODUCTS:
        raise ProximoError(f"unknown product {product!r}: one of {', '.join(api_tree.PRODUCTS)}")
    reject_malformed(path)
    published = api_tree.find(product, path, "GET")
    if published is None:
        near = api_tree.nearest(product, path, "GET")
        hint = f" Published GET paths nearby: {', '.join(near)}." if near else ""
        raise ProximoError(f"{product} publishes no GET at {repr(echo.plain(path))} "
                           f"(a write-only path, a tunnel, or nothing).{hint}")
    for prefix, gate in api_tree.GATED[product]:
        if _gated(published, prefix):
            raise ProximoError(f"{path!r} is gated: {gate}")
    return published


def canonical(path: str) -> str:
    """One spelling for each resource in the ledger: no trailing slash."""
    return path.rstrip("/") or "/"


def published(product: str, method: str, path: str) -> str | None:
    """The published spelling (with named placeholders) that `method path` reaches on `product`, else None. It
    refuses input over its limit without echoing it, and refuses text that cannot reach the vendor and a
    malformed path before it matches. A concrete path ("/nodes/pve1/status") and a template
    ("/nodes/{node}/status") reach the same row. `engine.resolve` and the memory of the estate both use it, so the
    engine serves a path that the memory gives."""
    echo.check_input("method", method)
    echo.check_input("path", path)
    echo.check_encodable(path=path)
    # Check the spelling before the match: `//nodes/backup` on pbs matches `GET /nodes/{node}`, but httpx
    # joins it to `/backup`, an excluded protocol tunnel.
    reject_malformed(path, allow_placeholders=True)
    return api_tree.find(product, canonical(path), method.upper(), wires=("http", "ssh"))
