"""How Proximo shows a text that it did not write.

Refusals, headers, plans and diffs show the input of a caller and live state of the vendor in full.
They show each character that a person cannot see as its escape (`plain`). They do not repeat the text of
a caller beyond its input limit (`said`, `check_input`). `dumps` is the one serialiser at the exit of a door.
Each folder can use this file. It imports only `errors.py` (docs/NAMES.md, section 2).
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import unicodedata
from collections.abc import Iterable, Iterator, Mapping
from typing import Any

from proximo.errors import ProximoError

# ---- what Proximo says back --------------------------------------------------------------------------
#
# Refusals, headers, plans and diffs show the input of a caller and the live state that the door reads, in full.
# The input of a caller is a path, a method, an id or the arguments of a call. The texts show each character that
# a person cannot see as its escape (`plain`). They do not repeat the text of a caller beyond its limit:
# - `check_input` refuses a name of a very large length before any work, and gives its length;
# - `said` gives a value beyond its limit by its length and fingerprint.

#: `value` is the longest caller value that a refusal quotes. Beyond it, `said` gives the length and fingerprint.
MAX_INPUT = {"path": 512, "method": 16, "id": 128, "name": 128, "words": 512, "value": 128}


#: Proximo shows these characters as escapes, by Unicode category and not by a list of characters:
#: - Cf, format characters: bidi marks and overrides, zero-width joiners and spaces, the soft hyphen, the word
#:   joiner and the BOM. The tag characters of the block U+E0000-E007F, which hide text from a person, are Cf too;
#: - Zl and Zp, line and paragraph separators;
#: - Cs, a lone surrogate;
#: - Cc, control characters, such as an ANSI escape, but not the newline and the tab.
_ESCAPED = frozenset({"Cf", "Zl", "Zp", "Cs", "Cc"})


def fingerprint(text: str) -> str:
    """Return the first 12 hex digits of the SHA-256 of `text`.

    `str.encode` refuses a lone surrogate, so this hashes its backslash escape and never raises on caller text."""
    return hashlib.sha256(text.encode("utf-8", "backslashreplace")).hexdigest()[:12]


def _hidden(ch: str) -> bool:
    return ch not in "\n\t" and unicodedata.category(ch) in _ESCAPED


def plain(text: str) -> str:
    """Return all of `text`, with each character that a person cannot see as its escape (`\\u202e`, `\\x1b`).

    This includes a character that can change the order of what the person sees. A lone surrogate raises nothing."""
    if text.isascii() and text.isprintable():
        return text
    return "".join(_escape(ch) if _hidden(ch) else ch for ch in text)


def _escape(ch: str) -> str:
    n = ord(ch)
    return f"\\x{n:02x}" if n <= 0xFF else f"\\u{n:04x}" if n <= 0xFFFF else f"\\U{n:08x}"


#: `dumps` checks each character outside printable ASCII, and `_hidden` decides which ones it escapes.
_NOT_PRINTABLE_ASCII = re.compile(r"[^ -~]")


def _json_escape(ch: str) -> str:
    """Return `ch` as a JSON escape: `\\uXXXX`, or a surrogate pair for a character above U+FFFF."""
    n = ord(ch)
    if n <= 0xFFFF:
        return f"\\u{n:04x}"
    n -= 0x10000
    return f"\\u{0xD800 + (n >> 10):04x}\\u{0xDC00 + (n & 0x3FF):04x}"


def escape_hidden(text: str) -> str:
    """Return finished JSON text, or SSE text with JSON, with each hidden character as its JSON escape.

    `_hidden` alone defines a hidden character. Nothing else changes: inside a JSON string, the escape parses back to
    the same character. A raw carriage return stays. JSON does not permit one inside a string (a serialiser writes
    `\\r`). So a raw one is framing (SSE ends a line with CR LF) or whitespace. An escape there breaks the frame.
    `dumps` and the network exit use this one escaper."""
    return _NOT_PRINTABLE_ASCII.sub(
        lambda m: _json_escape(m[0]) if m[0] != "\r" and _hidden(m[0]) else m[0], text)


def dumps(value: Any, **kwargs: Any) -> str:
    """Return `value` as JSON text, with each hidden character as its JSON escape.

    This is the one serialiser at the exit of a door. It calls `json.dumps` with `ensure_ascii=False` and the
    other arguments of the caller. A JSON parser returns `value` exactly. Visible non-ASCII stays as it is, in
    keys too, at any depth. It also escapes a lone surrogate, so the text always encodes to UTF-8."""
    # outside a string, JSON text is ASCII, so each character that this replaces is inside a string
    return escape_hidden(json.dumps(value, ensure_ascii=False, **kwargs))


def nodes(value: Any) -> Iterator[tuple[Any, Any, Any]]:
    """Yield each node of `value`, at any depth, as `(where, key, node)`.

    The nodes are the values of a dict and the items of a list or tuple. `node` is the value. `key` is its dict key,
    its list index, or None at the top. `where` identifies the place, and `path_of` writes it as a path.
    The walk uses a stack and no recursion, so an answer nested thousands deep does not hit the limit of Python.
    So each walk of an answer uses this function."""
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
    """Return the `where` of `nodes` as a path, such as `data.rows[17].v`.

    The path holds keys, escaped (`plain`), and never a value. Beyond `limit` characters, `...` replaces its start."""
    parts: list[str] = []
    while where is not None and where[0] is not None:
        parent, key = where
        parts.append(f"[{key}]" if isinstance(key, int) else "." + plain(str(key)))
        where = parent
    text = "".join(reversed(parts)).lstrip(".") or "the answer itself"
    return text if len(text) <= limit else "..." + text[-limit:]


def holds_lone_surrogate(value: Any) -> bool:
    """Return True when a key or a value in `value`, at any depth, holds a surrogate code point.

    The vendor can send one: `"a\\ud800b"` is valid JSON. UTF-8 has no bytes for it. So only JSON text that
    Proximo writes itself can carry it: `dumps` writes it as its escape."""
    for _, key, node in nodes(value):
        if (isinstance(node, str) and _SURROGATE.search(node)) or (isinstance(key, str) and _SURROGATE.search(key)):
            return True
    return False


_SURROGATE = re.compile("[\ud800-\udfff]")


def plain_deep(value: Any) -> Any:
    """Return `value` with `plain` applied to each string and key, at any depth, without recursion."""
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
    """Return the text of a caller as a refusal can show it.

    Within the input limit of `kind`, the text is escaped, and quoted unless `quoted` is False.
    Beyond the limit, only the length and fingerprint show."""
    if len(text) <= MAX_INPUT[kind]:
        # quoted uses `repr`: it writes a hidden character as `plain` does, and a literal backslash as two.
        # So an override and the six characters that spell it stay different.
        return repr(text) if quoted else plain(text)
    return f"[{len(text)} chars sha256:{fingerprint(text)}]"


def said_names(names: Iterable[Any]) -> list[str]:
    """Return the names of a caller as one refusal or one answer field can show them, each escaped.

    The names together have at most MAX_INPUT["value"] characters. Beyond that, one last entry gives the count of
    the rest and one fingerprint of the whole list (`_list_fingerprint`)."""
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
    """Return the first 12 hex digits of the SHA-256 of the names in sorted order.

    Each name enters as its byte length (eight bytes, big-endian), then its UTF-8 bytes. A lone surrogate passes
    through, so two names never encode alike. No name can fake where another ends. The order of the caller has
    no effect."""
    digest = hashlib.sha256()
    for name in sorted(names):
        data = name.encode("utf-8", "surrogatepass")
        digest.update(len(data).to_bytes(8, "big") + data)
    return digest.hexdigest()[:12]


def finite(value: Any) -> bool:
    """Return True when no number in `value`, at any depth, is NaN or an infinity.

    The JSON reader of Python accepts `NaN` and `Infinity`, and reads a number beyond the range of a double as an
    infinity. None of these is a JSON number."""
    return not any(isinstance(node, float) and not math.isfinite(node) for _, _, node in nodes(value))


def _encodes(value: Any) -> bool:
    """Return True when each string and key in `value`, at any depth, encodes as UTF-8."""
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
    """Refuse a call that Proximo cannot send to the vendor as written.

    Such a call has a path, `fields`, `since`, or an argument name or value that UTF-8 cannot encode (a lone
    surrogate). An argument that holds NaN or an infinity is also such a call. `resolve`, `plan` and `execute`
    refuse it before they build, record or send anything. The refusal is one sentence. It names the argument
    (`said`), never the value. The shell checks its argv first and has its own sentence (`_say_unencodable` of
    `doors/shell.py`)."""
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
    """Refuse an input of a very large length, with a short sentence that gives the length and never the text.

    So a method of 60 KB does not return as a refusal of 60 KB."""
    limit = MAX_INPUT[kind]
    if isinstance(text, str) and len(text) > limit:
        raise ProximoError(f"the {kind} is {len(text)} characters; the longest this door takes is {limit}")
