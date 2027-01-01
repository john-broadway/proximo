"""The permission floor for secret files, and the redaction of secrets in text.

Proximo refuses a secret file that the group or others can access.
It does so when it loads the configuration, so a bad credential fails before any use.
Each loader that reads a secret by path uses this one rule. The callers are:

- the token or the credential of each remote (``vendor/wire.py``);
- the bearer token of each network door (``doors/start.py``);
- the check of a secret file that the shell door makes (``doors/shell.py``);
- the key of the ledger (``core/ledger_open.py``).
"""

from __future__ import annotations

import json
import os
import re
import threading
from bisect import bisect_left

# --- The output scrubber ------------------------------------------------------------------------
# `read_secret` registers each secret that Proximo reads by path.
# Text that leaves the process through an exception goes through `redact`: ProximoError scrubs
# its own message (errors.py). `vendor/wire.py` scrubs the message and the errors that Proxmox sends.
# The shapes cover the auth headers that Proximo sends.
# So `redact` also scrubs a header that nothing registered, for example in an httpx error that repeats a request.
# `register_secret` ignores a value shorter than `_MIN_SECRET_LEN`: a one-character secret would break
# every message that holds that character. The header shapes still cover such a value.
_MIN_SECRET_LEN = 8
_REDACTED = "<redacted>"
_lock = threading.Lock()
_registered: set[str] = set()
# The other spellings of each registered secret that a JSON body of the vendor can hold (`\\/`, `\\"`, `\\uXXXX`).
# The set is apart from the secrets. `register_secret` computes the spellings once.
_spellings: set[str] = set()
# --- A URL's password -----------------------------------------------------------------------------------------------
#
# Text writes the scheme separator of a URL as `://`, as JSON escapes (`:` `\` `/` `\` `/`), or percent-encoded as
# `%3A%2F%2F`. The text before the separator is a scheme in any case. The user stands between the separator and the
# password. The user can hold:
# - a plain `@`, as in an email address;
# - `%40`, or the JSON escapes `\u0040` and `\x40`;
# - `%3A`, `\u003a` or `\x3a` for a colon.
# The user ends at a plain `:` (or `\:`), or at the last encoded colon where the rest still fits.
# A plain span holds no quote, no backslash and no `<>`, because a URL does not hold them.
# So a plain URL in compact JSON never reaches the `@` of a later field. The pass for a password with special
# characters lets a quote in.
#
# This is a scanner and not one pattern. The user can end at any of many encoded colons. A pattern that tries each one
# reads the whole password again each time, so its time on a repeated `%3A` is quadratic.
# The scanner finds each span once for each separator: a possessive pattern reads a run, and one `finditer` finds the
# `@` and colon positions. Then a bisect judges each candidate end of the user, so the scan takes linear time.
# Each run stops at the slash of the next separator, so one separator never reads the text of another again.
_SEP = r"(?::\\?/\\?/|%3[Aa]%2[Ff]%2[Ff])"
_USER_CHAR = r'(?:(?!%2[Ff])[^\s:/?#"\\<>]|\\u0040|\\x40|\\u003[Aa]|\\x3[Aa])'
_USER_RUN = re.compile(_USER_CHAR + "*+")
_COLON_IN_USER = re.compile(r"%3[Aa]|\\u003[Aa]|\\x3[Aa]")      # an encoded colon the user run holds
_COLON_AT_END = re.compile(r":|\\:")                              # the colon that ends the run
_PW_CHAR = r'(?:(?!%2[Ff])[^\s/?#"\\<>])'
_PW_RUN = re.compile(_PW_CHAR + "*+")                             # what a plain password can hold
_AT_OR_ESCAPE = re.compile(r"@|\\")
_AT_ANY_OR_ESCAPE = re.compile(r"@|%40|\\")
_BACKSLASH = re.compile(r"\\")
_AT_ANY = re.compile(r"@|%40")
_AT_PLAIN = re.compile(r"@")
_AT_ESCAPED = ("\\u0040", "\\x40")
_STOP = re.compile(r"[\s<>\\]|" + _SEP)                          # what ends a password that holds a slash or a quote
# A password that holds a raw `/`, `?`, `#` or `"` ends at the first plain `@`: nothing else shows where the
# authority stops. An encoded `@` can be part of the password. If a port and its end follow the colon, the text is not a
# password. Examples are these:
# - `https://host:8006/api2/json/access/users/root@pam`
# - `...:8006?who=root@pam`
# - compact JSON
# - the same text percent-encoded
#
_PORT_END = r"""(?:[/?#"',;)\]}]|%2[Ff]|%3[Ff]|%23|$)"""
_PORT = re.compile(r"\d{1,5}" + _PORT_END)
# These patterns find, in C, the separators that the scan must read:
# - the user ends at a colon, and an `@` follows the password: any spelling of `@` for a plain password, a plain `@`
#   for the other kind;
# - or the user holds an encoded colon with a character after it.
# The scan below judges each one exactly. These patterns only skip the other separators.
# So a text of a million separators with nothing to hide runs no Python code.
_ENCODED_COLON = r"(?:%3[Aa]|\\u003[Aa]|\\x3[Aa])"
_SPECIAL_CHAR = r"(?:(?!" + _SEP + r")[^\s<>\\])"
_IN_RUN = _USER_CHAR + "*?" + _ENCODED_COLON
_IN_RUN_COMMON, _IN_RUN_SPECIAL = _IN_RUN + _PW_CHAR, _IN_RUN + _SPECIAL_CHAR
# A user can hold a `[` (`https://[u]:password@h`). A bracketed IPv6 host at the start of the authority is not a user:
# the brackets hold a colon, hex digits, dots and an optional zone (`https://[::1]:8006/x`).
_NOT_HOST = r"(?!\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*(?:%25?[\w.~-]+)?\])"
_COMMON_SEPS = re.compile(
    r"(?<=[A-Za-z0-9+.-])" + _SEP + "(?=" + _NOT_HOST + _USER_CHAR + r"*+(?::|\\:)(?:" + _PW_CHAR
    + r"+(?:@|%40)|" + _PW_CHAR + r"++(?:\\u0040|\\x40))|" + _IN_RUN_COMMON + ")")
_SPECIAL_SEPS = re.compile(
    r"(?<=[A-Za-z0-9+.-])" + _SEP + "(?=" + _NOT_HOST + _USER_CHAR + r"*+(?::|\\:)(?!\d{1,5}" + _PORT_END
    + r")(?:(?!" + _SEP + r")[^\s<>\\])+?@|" + _IN_RUN_SPECIAL + ")")


def _run_end(run: re.Pattern[str], text: str, at: int) -> int:
    """Return where the run of characters of `run` ends, from `at`. A run that can be empty always matches."""
    m = run.match(text, at)
    return m.end() if m else at


def _scan_urls(text: str, special: bool) -> str:
    """Return `text` without the password of each URL. The scheme, the user, the host and the rest stay.

    With `special`, a password can hold a `/`, `?`, `#` or `"`, and it ends at the first plain `@`.
    Without it, a password holds only what a URL can hold, and it ends at the last `@` of the authority."""
    if "@" not in text and "%40" not in text and "\\u0040" not in text and "\\x40" not in text:
        return text                                # no `@` written any way: no password to end at
    out: list[str] = []
    done = 0                                       # the scan copied or withheld the text before this
    colon_end, colon_in = _COLON_AT_END.match, _COLON_IN_USER.search
    for sep in (_SPECIAL_SEPS if special else _COMMON_SEPS).finditer(text):
        e = sep.end()
        if sep.start() < done:
            continue
        u = _run_end(_USER_RUN, text, e)
        end_colon = colon_end(text, u)
        if not end_colon and not colon_in(text, e, u):
            continue                               # the user ends at no colon
        # each end of the user, the longest first: the colon that ends the run, then each encoded colon in it
        cands: list[tuple[int, int]] = []          # (where the password starts, where its run ends)
        tail = _run_end(_PW_RUN, text, u)
        if not end_colon:
            if special:
                stop = _STOP.search(text, u)
                found = _AT_OR_ESCAPE.search(text, e, stop.start() if stop else len(text))
            else:
                found = _AT_ANY_OR_ESCAPE.search(text, e, tail + 6)
            if not found:
                continue                           # no `@` for a password to end at
        if end_colon:
            start = end_colon.end()
            cands.append((start, tail if text[u] == ":" else _run_end(_PW_RUN, text, start)))
        inner = [m.end() for m in _COLON_IN_USER.finditer(text, e, u)]
        if inner:
            backslashes = [m.start() for m in _BACKSLASH.finditer(text, e, u)]
            for start in reversed(inner):
                k = bisect_left(backslashes, start)
                cands.append((start, backslashes[k] if k < len(backslashes) else tail))
        if not cands:
            continue
        span = _pick_special(text, e, u, cands) if special else _pick_plain(text, e, cands)
        if span:
            out.append(text[done:span[0]])
            out.append(_REDACTED)
            done = span[1]
    if not out:
        return text
    out.append(text[done:])
    return "".join(out)


def _pick_plain(text: str, e: int, cands: list[tuple[int, int]]) -> tuple[int, int] | None:
    """Return the first candidate, the longest user first, whose password reaches an `@`, the last one in its run."""
    hi = max(run for _, run in cands)
    ats = [m.start() for m in _AT_ANY.finditer(text, e, hi)]
    for start, run in cands:
        if run > start and text.startswith(_AT_ESCAPED, run):
            return start, run
        i = bisect_left(ats, run) - 1
        if i >= 0 and ats[i] > start:
            return start, ats[i]
    return None


def _pick_special(text: str, e: int, u: int, cands: list[tuple[int, int]]) -> tuple[int, int] | None:
    """Return the first candidate, the longest user first, that is not a port and reaches a plain `@`.

    The password ends at the first plain `@` before a space, `<`, `>`, a backslash or another separator."""
    stops: list[int] = []
    for m in _STOP.finditer(text, e):
        stops.append(m.start())
        if m.start() >= u:
            break
    else:
        stops.append(len(text))
    ats = [m.start() for m in _AT_PLAIN.finditer(text, e, stops[-1])]
    scanned = stops[-1]                            # `ats` holds each plain `@` before this
    for start, _ in cands:
        if _PORT.match(text, start):
            continue
        if start <= u:
            stop = stops[bisect_left(stops, start)]
        else:
            m = _STOP.search(text, start)
            stop = m.start() if m else len(text)
        if stop > scanned:                         # this candidate starts after the run of the user
            ats += [m.start() for m in _AT_PLAIN.finditer(text, scanned, stop)]
            scanned = stop
        i = bisect_left(ats, start + 1)
        if i < len(ats) and ats[i] < stop:
            return start, ats[i]
    return None


def _url_plain(text: str) -> str:
    return _scan_urls(text, False)


def _url_special(text: str) -> str:
    return _scan_urls(text, True)


# A URL with no scheme: `user:password@host`. Only the host tells it from text such as `from:alice@example.com`,
# a `UPID:...:root@pam:` of a task or `local-zfs:vm-100-disk-0@snap`. The host must be an IP address, a bracketed IPv6
# address or a `host:port`. The pattern does not take a bare host name: nothing tells it from a mail address.
_URL_BARE = re.compile(
    r"(?<![\w.%+\-:/@\\])([\w.%+\-]{1,64}:)[^\s:/?#@\"'\\<>\[\]]{1,256}"
    r"(?=@(?:\[[0-9A-Fa-f:.]+\]|(?:\d{1,3}\.){3}\d{1,3}(?![\w.-])|[A-Za-z0-9][A-Za-z0-9.-]*:\d{1,5}(?![\w])))")
_SHAPES = (
    re.compile(r"(PVEAPIToken=)\S+"),
    re.compile(r"(PBSAPIToken=)\S+"),
    re.compile(r"(PDMAPIToken )\S+"),
    re.compile(r"(Bearer )\S+"),
    re.compile(r"((?:PVE|PBS|PDM|PMG)AuthCookie=)\S+"),      # a login ticket that a request sends
    re.compile(r"(CSRFPreventionToken[=:]\s*)\S+"),
    # The password in the userinfo of a URL: the text after the user and the colon, up to the `@` of the authority.
    # The scheme, the user, the host and the rest stay. Each of the three passes takes linear time.
    # The vendor repeats a URL as it is written.
    _url_plain,
    _url_special,
    _URL_BARE,
)


_ESCAPE_HEX = re.compile(r"\\\\|\\u([0-9a-f]{4})")      # an escaped backslash, which stays, or a `\\uXXXX`


def _upper_hex(spelled: str) -> str:
    """Return `spelled` with the hex digits of each `\\uXXXX` escape in upper case. No other character changes."""
    return _ESCAPE_HEX.sub(lambda m: m.group(0) if m.group(1) is None else "\\u" + m.group(1).upper(), spelled)


def _json_spellings(value: str) -> set[str]:
    """Return the spellings of `value` in JSON of the vendor that differ from `value`.

    - Quotes and backslashes are escaped.
    - A slash can be `\\/`.
    - A non-ASCII character can be `\\uXXXX` or itself.
    - Each character can be `\\uXXXX`.

    The hex digits of an escape can be in either case. The letters of the value itself do not change."""
    spelled: set[str] = set()
    for ascii_only in (True, False):
        plain = json.dumps(value, ensure_ascii=ascii_only)[1:-1]
        spelled.update((plain, plain.replace("/", "\\/"), _upper_hex(plain), _upper_hex(plain).replace("/", "\\/")))
    every = "".join(f"\\u{ord(c):04x}" if ord(c) < 0x10000 else json.dumps(c)[1:-1] for c in value)
    spelled.update((every, _upper_hex(every)))
    spelled.discard(value)
    return {x for x in spelled if len(x) >= _MIN_SECRET_LEN}


def register_secret(value: str | None) -> None:
    """Register a literal so that `redact` hides it. Ignore an empty or short value (see `_MIN_SECRET_LEN`)."""
    if not value or len(value) < _MIN_SECRET_LEN:
        return
    with _lock:
        _registered.add(value)
        _spellings.update(_json_spellings(value))


def redact(text: str) -> str:
    """Hide each registered literal, each auth header shape and the password of a URL in `text`.

    The longest literal goes first, so a whole token line goes before the secret half that it holds."""
    if not text:
        return text
    with _lock:
        literals = sorted(_registered | _spellings, key=len, reverse=True)
    for lit in literals:
        if lit in text:
            text = text.replace(lit, _REDACTED)
    for shape in _SHAPES:
        text = shape(text) if callable(shape) else shape.sub(lambda m: m.group(1) + _REDACTED, text)
    return text


def read_secret(path: str, what: str, *, floor: bool = False) -> str:
    """Read a secret file, strip it and register it. Two secrets do not go through here: see the last paragraph.

    It registers the whole line. For a `USER@REALM!ID=SECRET` or `ID:SECRET` token line, it also registers the
    secret half, because an error can hold either one. Each loader calls `refuse_exposed_secret` when it loads the
    configuration, before it builds a client. `floor=True` runs that check again here, for a caller
    that reads the file at each use: the read-only source of a remote (``vendor/wire.py``).

    The ledger key (``core/ledger.py``) and the served credential (``vendor/credential.py``) read their own file.
    Each of them registers what it reads."""
    if floor:
        refuse_exposed_secret(path, what)
    with open(path, encoding="utf-8") as f:
        value = f.read().strip()
    register_secret(value)
    for sep in ("=", ":"):
        if sep in value:
            register_secret(value.split(sep, 1)[1])
    return value


def refuse_exposed_secret(path: str, what: str) -> None:
    """Refuse a secret file that the group or others can access (mode & 0o077), and raise an error.

    This is the check on read for a secret by path. Proximo creates such files with mode 0600 and `O_NOFOLLOW`.
    This check finds a file that a person put in place with mode 0644. It skips:

    - an empty path: the secret is not configured;
    - a missing file: the read at call time already fails;
    - a system that is not POSIX: the mode bits have no meaning there.
    """
    if not path or os.name != "posix":
        return
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return  # a missing or unreadable file: the open at call time reports it
    if mode & 0o077:
        raise RuntimeError(
            f"{what} {path!r} is group/other-accessible (mode {mode & 0o777:03o}). "
            f"Refusing to start: anything on this box could read the secret. "
            f"Fix: chmod 600 {path}"
        )


# --- exception text that a caller can get ---------------------------------------------------
#
# `redact` hides registered secrets and auth header shapes. An internal IP address is neither, so it stays.
# httpx builds its error message from the request URL:
#
#     Client error '403 Forbidden' for url 'https://<internal-ip>:8006/api2/json/nodes/.../status'
#
# So a tool that puts the type name and the message into a response gives the caller the layout of the estate.
# A check of the source cannot find this leak, because the text does not exist until the call fails.
#
# Proximo keeps the message. A row of the ledger keeps the type name and the status
# (`vendor/wire_error.py`). A model that answers "why could you not read that storage?" needs "403 Forbidden".
# So Proximo removes the location and keeps the reason.
_URL_RE = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\"<>]+")
# A dotted IPv4 address with an optional port. The pattern does not match a host name: that would remove
# ordinary words from a message. httpx does not write a bare FQDN without a scheme.
_ADDR_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b")
# A filesystem path, quoted or bare. A caller asks for this removal with `paths=True`. An answer of the core over a
# network door must not show a remote caller the layout of the host. A plan for a token file with a wrong mode
# can say "chmod 600 /path/to/token". A caller that writes a path on purpose keeps the default.
# A quoted path can hold spaces. Either quote counts: the `repr` of Python uses double quotes for a path with an
# apostrophe, and JSON always uses double quotes. A bare path is one of these:
# - two or more POSIX segments;
# - a Windows drive path;
# - a `~` or `~user` path (`~user` holds a username);
# - a path after a colon (`file:/a/b`);
# - a UNC path (`\\srv\share`);
# - a path with a double slash (`//srv/a`);
# - a path with a trailing slash.
_PATH_RE = re.compile(
    r"'(?:/|[A-Za-z]:[\\/])[^']*'"
    r'|"(?:/|[A-Za-z]:[\\/])[^"]*"'
    r"|(?<![\w/])/+(?:(?:[\w.@+-]|%[0-9A-Fa-f]{2})+/+)+(?:[\w.@+-]|%[0-9A-Fa-f]{2})*"
    r"|(?<!\w)[A-Za-z]:[\\/](?:(?:[\w.@+-]|%[0-9A-Fa-f]{2})+[\\/])*(?:[\w.@+-]|%[0-9A-Fa-f]{2})+"
    r"|(?<![\w\\])\\\\(?:[\w.@+-]|%[0-9A-Fa-f]{2})+(?:\\(?:[\w.@+-]|%[0-9A-Fa-f]{2})+)+"
    r"|(?<!\w)~[\w.-]*(?:/(?:[\w.@+-]|%[0-9A-Fa-f]{2})+)+"
)
# `_PATH_RE` cuts a bare path at a space, and it cuts a single-quoted path at an apostrophe. The rest of the path then
# stays beside the marker ("<path> lab/secret.key", "<path> secret.key", "<path>s b/c").
# This pattern puts the following text into the marker when that text is:
# - word text that touches the marker;
# - a word with a slash;
# - a filename: a word, a dot and a letter (`3.4` and `v1.2` are not filenames).
# Punctuation stays. The pattern can remove too much, and that is the safe error.
_PATH_TAIL_RE = re.compile(r"<path>[\w']*(?:\s+(?:[^\s<>]*[\\/][^\s<>]*|[A-Za-z_][\w-]*\.[A-Za-z]\w*))*")
#: The limit of a ledger row on text of Proximo and on an exception message. The words of the vendor stay whole.
RECEIPT_TEXT = 400


def safe_exception_text(exc: BaseException, *, limit: int | None = None, paths: bool = False) -> str:
    """Return `Type: message` without a URL or an IPv4 address, so that a caller can get it. With `paths`, it has
    no file path either.

    It removes URLs and bare IPv4 addresses with their ports, then runs `redact`. So the layout of the estate
    and each registered secret are gone. Without a message, it returns only the type name.
    The text is whole unless the caller gives a `limit`. Use this function for exception text in a response.
    A row of the ledger does not use this text: `vendor/wire_error.py` says what a row keeps.
    """
    name = type(exc).__name__
    try:
        body = str(exc)
    except Exception:  # a `__str__` that raises must not break the caller
        body = ""
    return safe_text(f"{name}: {body}", limit=limit, paths=paths) if body else name


def safe_text(body: str, *, limit: int | None = None, paths: bool = False) -> str:
    """Return free text as one line, without locations and registered secrets.

    Use it for an exception message, never for the words of the vendor, which stay as sent.
    The text is whole unless the caller gives a `limit`: a ledger row uses `RECEIPT_TEXT`.
    `paths=True` also removes filesystem paths."""
    body = _URL_RE.sub("<url>", str(body))
    body = _ADDR_RE.sub("<addr>", body)
    if paths:
        body = _PATH_TAIL_RE.sub("<path>", _PATH_RE.sub("<path>", body))
    text = " ".join(redact(body).split())  # one line: a reader can take a multi-line body for a structure
    return text if limit is None or len(text) <= limit else text[: limit - 1].rstrip() + "…"
