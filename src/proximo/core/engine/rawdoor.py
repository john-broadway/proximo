"""The raw GET door — every published read on every plane, reachable by path.

The 2026-08-12 ruling: the estate layer computes with provenance, and the raw API stays
reachable underneath it. The curated tools are the thin hops; this is the floor under them.
Three laws keep it a door and not a hole:

  1. A path must name a read the vendor publishes. It is matched against the vendored tree
     (`proximo.apitree`) with GET as the only method BEFORE the wire is touched; a write-only
     path, a console or migration tunnel, or a path nobody publishes is refused with the
     nearest published reads named.
  2. It never launders a gate. Where a curated tool already stands guard over a read (the
     qemu-agent family behind PROXIMO_ENABLE_AGENT and its allowlist; the byte streams that
     the file-restore tools land on disk under a cap), the door refuses and names the tool.
     Where a curated read stripped a credential (a remote's password, an ACME plugin's DNS
     keys), `records/secrets.toml` withholds the same field here and the envelope says so.
  3. It never invents. The result is the vendor's `data` in a labelled envelope
     (`derived: false`, the published path it matched), whole.

Pure: no backend, no ledger. `proximo.tools.raw_door` supplies both.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from collections.abc import Iterable, Iterator, Mapping
from typing import Any
from urllib.parse import unquote, urlencode

from proximo.core.engine.errors import ProximoError
from proximo.core.vendor import apitree

_KEY = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_BAD_SEGMENT = re.compile(r"[\s?#]|[\x00-\x1f\x7f]")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
# A placeholder is a WHOLE segment (`{node}`). A brace anywhere else (`{/x}`, `a{b}`) let the
# table's normalizer collapse it across a `/` and govern a path with a different segment count
# from the one it would send (execute's bind refused it, the plan
# did not).
_PLACEHOLDER = re.compile(r"\{[A-Za-z0-9_-]+\}")

# The guest-agent subtree: ONE definition, referenced by _GATED here and by the opt-in gate in
# `proximo.core.engine.spine` (spine imports this constant, so the prefix is not retyped). Unlike the
# download/quarantine gates below, this is an OPT-IN gate: the engine serves these addresses when
# PROXIMO_ENABLE_AGENT is set and the VMID is on PROXIMO_AGENT_ALLOWLIST (spine.agent_refusal);
# the gate string is the raw door's pointer and the table's "this row is governed by the opt-in".
AGENT_PREFIX = "/nodes/{node}/qemu/{vmid}/agent"

# Published prefixes a curated tool gates; the door points at the tool instead of opening them.
# Keyed by plane; the value is the tool family and the gate it enforces.
_GATED: dict[str, tuple[tuple[str, str], ...]] = {
    "pve": (
        (
            # The raw GET door still points here; the engine serves this subtree through the
            # opt-in (spine.agent_refusal), so the operator sees the opt-in sentence, not this.
            # The string is unchanged from the committed vendor stage, which stays byte-built.
            AGENT_PREFIX,
            "pve_agent_* (PROXIMO_ENABLE_AGENT and PROXIMO_AGENT_ALLOWLIST gate every guest-agent read)",
        ),
        (
            "/nodes/{node}/storage/{storage}/file-restore/download",
            "pve_file_restore_download (bytes land on disk under a cap, never in a response)",
        ),
    ),
    "pbs": (
        ("/admin/datastore/{store}/pxar-file-download", "pbs_file_download (bytes land on disk under a cap)"),
        (
            "/admin/datastore/{store}/download",
            "a byte stream no curated tool serves yet; pbs_file_download lands pxar-file-download on disk",
        ),
        (
            "/admin/datastore/{store}/download-decoded",
            "a byte stream no curated tool serves yet; pbs_file_download lands pxar-file-download on disk",
        ),
    ),
    "pmg": (("/quarantine/download", "pmg_quarantine_* (a mail body is a stream, not a JSON read)"),),
    "pdm": (),
}
#: THE DOWNLOAD LANE: the gated paths that answer bytes, not JSON. The raw GET door still refuses
#: them (it answers JSON); the engine serves them through `proximo.core.vendor.download` once the
#: operator opens the lane (PROXIMO_ENABLE_DOWNLOAD), landing the bytes on disk under a cap.
STREAMS: frozenset[tuple[str, str]] = frozenset(
    (product, path) for product, entries in _GATED.items() for path, _tool in entries if path != AGENT_PREFIX)


def is_stream(product: str, path: str) -> bool:
    return (product, path) in STREAMS


MAX_PARAM_CHARS = 4096


def _gated(published: str, prefix: str) -> bool:
    """`prefix` names a published path or a subtree of it: equal, or a child by whole segment."""
    return published == prefix or published.startswith(prefix + "/")


def reject_malformed(path: str, *, allow_placeholders: bool = False) -> None:
    """Refuse a path whose spelling could make the governed string differ from the sent one.

    EXTRACTED so there is exactly ONE copy. `proximo.core.engine.engine` governs a normalized path and
    sends an unnormalized one; without this check an adversarial review showed `//nodes/backup` on
    pbs governed as `GET /nodes/{node}` while httpx collapses it to `/backup` -- an EXCLUDED
    protocol tunnel. Anything that a URL library may re-interpret (`//`, `..`, `?`, `#`,
    whitespace, control characters) must die here, at the spelling, before the address is
    matched and long before a credential is read.

    `allow_placeholders` lets a governance LOOKUP accept the published template spelling
    (`/nodes/{node}/status`), which a plan may legitimately ask about. It never permits one at
    the wire: `execute` refuses a path that still carries placeholders.

    A value that carries a slash (a CIDR, a volume id) rides its segment as `%2F`, so the gate
    judges the DECODED spelling too, for what breaks the door's invariants: a control character
    (a review sent `192.0.2.0%0A%2F24`, whose `%0A` decoded into the newline that separates the
    forbid haystack's fields and split the operator's entry in two; THIS check is what kills it),
    an empty, `.` or `..` segment, and any `%` that survives one decode (`%252F`, `%zz`: what the
    vendor would make of a second decode is not ours to guess). Not a space, `#` or `?` inside a
    value: the wire gets the encoded bytes, a file name may carry them, and a review found the
    wider rule refusing `Windows 11 Pro.iso`.

    A lone `.` segment (raw or `%2e`) dies with `..`: GHSA-pm7c-9g59-j62g showed
    `PUT /nodes/localhost/network/.` on pbs governed as `PUT /nodes/{node}/network/{iface}`
    while httpx removes the dot segment and sends `PUT /nodes/localhost/network`, a different
    address. A dot inside a value (`.vmbr0`, `a..b.iso`) is a name, not a segment, and passes.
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
            f"malformed path {repr(plain(path))}: an absolute API path"
            + ("" if allow_placeholders else " with real values in it (no `{placeholders}`)")
            + ", no query string, no empty, '.' or '..' segments and no whitespace; inside a value "
              "a '/' is %2F, a control character is refused however it is spelled, and a '%' "
              "must not survive one decode (query parameters go in `args`)"
        )


def validate(plane: str, path: str) -> str:
    """The published form of `path` if it is a GET the plane publishes and no curated tool
    gates; a ProximoError that says why otherwise. Runs before any backend is built."""
    if plane not in apitree.PRODUCTS:
        raise ProximoError(f"unknown plane {plane!r}: one of {', '.join(apitree.PRODUCTS)}")
    reject_malformed(path)
    published = apitree.find(plane, path, "GET")
    if published is None:
        near = apitree.nearest(plane, path, "GET")
        hint = f" Published GET paths nearby: {', '.join(near)}." if near else ""
        raise ProximoError(f"{plane} publishes no GET at {repr(plain(path))} "
                           f"(a write-only path, a tunnel, or nothing).{hint}")
    for prefix, tool in _GATED[plane]:
        if _gated(published, prefix):
            raise ProximoError(f"{path!r} is gated by a curated tool; use {tool}. The raw door does not open a gate.")
    return published


def check_params(params: dict | None) -> dict:
    """Flat string/number/bool query parameters, bools in the 1/0 form Proxmox accepts."""
    out: dict = {}
    for key, value in (params or {}).items():
        if not isinstance(key, str) or not _KEY.match(key):
            raise ProximoError(f"args: key {key!r} is not a plain query name")
        if isinstance(value, bool):
            out[key] = 1 if value else 0
        elif isinstance(value, str) and len(value) > MAX_PARAM_CHARS:
            raise ProximoError(f"args: {key!r} is longer than {MAX_PARAM_CHARS} characters")
        elif isinstance(value, (str, int, float)):
            out[key] = value
        else:
            raise ProximoError(f"args: {key!r} must be a string, number or bool, not {type(value).__name__}")
    return out


def canonical(path: str) -> str:
    """One spelling per resource for the ledger target: no trailing slash."""
    return path.rstrip("/") or "/"


def with_query(path: str, params: dict) -> str:
    """For a backend whose `_get` takes no params argument: the query rides the path."""
    return f"{path}?{urlencode(params)}" if params else path


# ---- WHAT IS SAID BACK -------------------------------------------------------------------------------
# Input a caller sent (a path, a method, an id, the arguments of a call) and live state the door read
# back come back in refusals, headers, plans and diffs WHOLE, with every character a person cannot see
# shown as its escape (`plain`). A caller's own bytes are never said back past their input bound: a name
# of an absurd length is refused up front by `check_input`, by its length, and a value past its bound
# is said by its length and fingerprint (`said`).

#: `value`: the longest caller value a refusal quotes; past it, its length and fingerprint (`said`).
MAX_INPUT = {"path": 512, "method": 16, "id": 128, "name": 128, "words": 512, "value": 128}


#: characters shown as escapes in anything said back: by Unicode CATEGORY, not a hand list. Cf (format: bidi
#: marks and overrides, zero-width joiners and spaces, the soft hyphen, the word joiner, the BOM, the tag
#: block U+E0000-E007F that hides text from a person), Zl and Zp (line and paragraph separators), Cs (a lone
#: surrogate) and Cc (control characters, an ANSI escape among them) except the newline and the tab.
_ESCAPED = frozenset({"Cf", "Zl", "Zp", "Cs", "Cc"})


def fingerprint(text: str) -> str:
    """The first 12 hex of the SHA-256 of `text`. A lone surrogate (which `str.encode` refuses) is
    hashed as its backslash escape, so the fingerprint never raises on what a caller typed."""
    return hashlib.sha256(text.encode("utf-8", "backslashreplace")).hexdigest()[:12]


def _hidden(ch: str) -> bool:
    return ch not in "\n\t" and unicodedata.category(ch) in _ESCAPED


def plain(text: str) -> str:
    """`text` whole, with every character a person cannot see, or that can reorder what they see, shown
    as its escape (`\\u202e`, `\\x1b`). A lone surrogate cannot raise."""
    if text.isascii() and text.isprintable():
        return text
    return "".join(_escape(ch) if _hidden(ch) else ch for ch in text)


def _escape(ch: str) -> str:
    n = ord(ch)
    return f"\\x{n:02x}" if n <= 0xFF else f"\\u{n:04x}" if n <= 0xFFFF else f"\\U{n:08x}"


#: what `dumps` looks at: every character outside printable ASCII; `_hidden` decides which of them it escapes
_NOT_PRINTABLE_ASCII = re.compile(r"[^ -~]")


def _json_escape(ch: str) -> str:
    """`ch` as JSON writes it escaped: `\\uXXXX`, and a character above U+FFFF as its surrogate pair."""
    n = ord(ch)
    if n <= 0xFFFF:
        return f"\\u{n:04x}"
    n -= 0x10000
    return f"\\u{0xD800 + (n >> 10):04x}\\u{0xDC00 + (n & 0x3FF):04x}"


def escape_hidden(text: str) -> str:
    """Finished JSON (or SSE carrying JSON) text with every character `_hidden` names written as its JSON escape,
    nothing else touched: inside a JSON string the escape parses back to the same character. A raw carriage return
    is left alone: JSON never lets one stand inside a string (a serialiser writes `\\r`), so where one is raw in
    these bodies it is framing (SSE ends its lines with CR LF) or whitespace, and escaping it would break the frame.
    `_hidden` stays the one definition of hidden; this is the one escaper, `dumps` and the network exit use it."""
    return _NOT_PRINTABLE_ASCII.sub(
        lambda m: _json_escape(m[0]) if m[0] != "\r" and _hidden(m[0]) else m[0], text)


def dumps(value: Any, **kwargs: Any) -> str:
    """THE ONE SERIALISER AT A DOOR'S EXIT: `value` as JSON text (`json.dumps` with `ensure_ascii=False`
    and the caller's other arguments), with every character `_hidden` names written as its JSON escape.
    A JSON parser gives back `value` exactly; visible non-ASCII stays as it is. Keys too, at any depth.
    A lone surrogate is escaped like any hidden character, so the text always encodes to UTF-8."""
    # outside a string JSON text is ASCII, so every character replaced here is inside one
    return escape_hidden(json.dumps(value, ensure_ascii=False, **kwargs))


def nodes(value: Any) -> Iterator[tuple[Any, Any, Any]]:
    """Every node of `value` (a dict's keys and values, a list's or tuple's items, at any depth), as
    `(where, key, node)`: `node` is the value; `key` is its dict key, list index, or None at the top; `where` is
    an opaque handle for the place, which `path_of` writes as a path. ITERATIVE: an answer nested thousands deep
    is walked without Python's recursion limit, so every walk of an answer goes through here."""
    stack: list[tuple[Any, Any, Any]] = [(None, None, value)]
    while stack:
        parent, key, node = stack.pop()
        where = (parent, key)
        yield where, key, node
        if isinstance(node, dict):
            stack.extend((where, k, v) for k, v in reversed(list(node.items())))
        elif isinstance(node, (list, tuple)):
            stack.extend((where, n, node[n]) for n in range(len(node) - 1, -1, -1))


def path_of(where: Any, limit: int = 200) -> str:
    """The path `nodes` handed as `where`, as text (`data.rows[17].v`): keys escaped (`plain`), never a value;
    past `limit` characters its head is cut and said with `...`."""
    parts: list[str] = []
    while where is not None and where[0] is not None:
        parent, key = where
        parts.append(f"[{key}]" if isinstance(key, int) else "." + plain(str(key)))
        where = parent
    text = "".join(reversed(parts)).lstrip(".") or "the answer itself"
    return text if len(text) <= limit else "..." + text[-limit:]


def holds_lone_surrogate(value: Any) -> bool:
    """True when a string anywhere in `value` (a key or a value, at any depth) holds a surrogate code point: a
    vendor may send one (`"a\\ud800b"` is valid JSON), and UTF-8 has no bytes for it, so only JSON text Proximo
    writes itself (`dumps`, which writes it as its escape) can carry it. Walked iteratively (`nodes`)."""
    for _, key, node in nodes(value):
        if (isinstance(node, str) and _SURROGATE.search(node)) or (isinstance(key, str) and _SURROGATE.search(key)):
            return True
    return False


_SURROGATE = re.compile("[\ud800-\udfff]")


def plain_deep(value: Any) -> Any:
    """`plain` through every string (keys too) of a list or a dict, at any depth, built iteratively."""
    if not isinstance(value, (list, dict)):
        return plain(value) if isinstance(value, str) else value
    root: Any = [] if isinstance(value, list) else {}
    stack: list[tuple[Any, Any]] = [(value, root)]
    while stack:
        src, dst = stack.pop()
        items = enumerate(src) if isinstance(src, list) else src.items()
        for k, x in items:
            if isinstance(x, (list, dict)):
                made: Any = [] if isinstance(x, list) else {}
                stack.append((x, made))
            else:
                made = plain(x) if isinstance(x, str) else x
            if isinstance(dst, list):
                dst.append(made)
            else:
                dst[plain(k) if isinstance(k, str) else k] = made
    return root


def said(text: str, kind: str = "value", *, quoted: bool = True) -> str:
    """A caller's text as a refusal may say it: escaped (and quoted, unless `quoted` is False) within the
    input bound of `kind`, and past it by its length and fingerprint, never its bytes."""
    if len(text) <= MAX_INPUT[kind]:
        # quoted: `repr` of the text itself, which writes a hidden character as the one escape `plain` writes
        # and a literal backslash as two, so an override and the six characters that spell it differ
        return repr(text) if quoted else plain(text)
    return f"[{len(text)} chars sha256:{fingerprint(text)}]"


def said_names(names: Iterable[Any]) -> list[str]:
    """A list of the caller's names as one refusal or one answer field may say them: each escaped, at most
    MAX_INPUT["value"] characters of them IN ALL, and past that one last entry with the count of the rest
    and one fingerprint of the whole list (`_list_fingerprint`), never their bytes."""
    every = [str(n) for n in names]
    shown: list[str] = []
    used = 0
    for name in every:
        if used + len(name) > MAX_INPUT["value"]:
            break
        shown.append(plain(name))
        used += len(name)
    if len(shown) < len(every):
        shown.append(f"and {len(every) - len(shown)} more, sha256:{_list_fingerprint(every)}")
    return shown


def _list_fingerprint(names: list[str]) -> str:
    """The first 12 hex of the SHA-256 over the names in sorted order, each as its UTF-8 bytes (a lone
    surrogate passed through, so two names never encode alike) after its byte length as eight big-endian
    bytes: no name can forge where another ends, and the order a caller gave them in changes nothing."""
    digest = hashlib.sha256()
    for name in sorted(names):
        data = name.encode("utf-8", "surrogatepass")
        digest.update(len(data).to_bytes(8, "big") + data)
    return digest.hexdigest()[:12]


def finite(value: Any) -> bool:
    """No number in `value` (at any depth) is NaN or an infinity. Python's JSON reader takes the bare tokens `NaN`
    and `Infinity`, and reads a number past the range of a double as an infinity; none of them is a JSON number."""
    return not any(isinstance(node, float) and not math.isfinite(node) for _, _, node in nodes(value))


def _encodes(value: Any) -> bool:
    """Every string in `value` (keys too, at any depth) encodes as UTF-8."""
    for _, key, node in nodes(value):
        for text in (node, key):
            if isinstance(text, str):
                try:
                    text.encode("utf-8")
                except UnicodeEncodeError:
                    return False
    return True


def check_encodable(*, path: Any = None, args: Mapping[str, Any] | None = None, fields: Any = None,
                    since: Any = None) -> None:
    """Refuse a call whose path, `fields`, `since`, or any argument's name or value (at any depth) cannot be
    encoded as UTF-8 (a lone surrogate), or an argument holding NaN or an infinity: neither can reach the vendor
    as written, so `resolve`, `plan` and `execute` refuse it before anything is built, ledgered or sent. One
    sentence naming what holds it, an argument by its name (`said`), never the value. The shell checks its argv
    first and keeps its own sentence (`cli._unencodable`)."""
    for what, text in (("path", path), ("fields", fields), ("since", since)):
        if not _encodes(text):
            raise ProximoError(f"the {what} cannot be encoded as UTF-8")
    for name, value in (args or {}).items():
        if not (_encodes(name) and _encodes(value)):
            raise ProximoError(f"the argument {said(str(name), 'name')} cannot be encoded as UTF-8")
        if not finite(value):
            raise ProximoError(f"the argument {said(str(name), 'name')} holds NaN or an infinity, a number JSON cannot "
                               "write: Proximo cannot send it as written")


def check_input(kind: str, text: str) -> None:
    """Refuse an input of an absurd length, in a short sentence that names the length and never the
    text: a 60 KB method must not come back as a 60 KB refusal."""
    limit = MAX_INPUT[kind]
    if isinstance(text, str) and len(text) > limit:
        raise ProximoError(f"the {kind} is {len(text)} characters; the longest this door takes is {limit}")
