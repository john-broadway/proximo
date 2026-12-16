"""Secret-file permission floor, shared by every loader that reads a secret by path.

One helper, one rule (mirrors ``_tls.py``'s role for TLS parsing): a secret file that
group/other can touch is refused LOUD at config/load time, so a mis-deployed credential
fails before it is ever used. Callers: PVE token + audit HMAC key (``config.py``),
PBS/PMG/PDM credentials (``pbs.py`` / ``pmg.py`` / ``pdm.py``), and the network faces'
bearer tokens + A2A signing key (``core/doors/guard.py`` / ``core/doors/a2a/app.py``).
"""

from __future__ import annotations

import json
import os
import re
import threading
from bisect import bisect_left

# --- The output scrubber ------------------------------------------------------------------------
# Every secret Proximo reads by path is registered here at read time (read_secret), and any text
# that leaves the process through an exception is passed through redact(): ProximoError scrubs
# its own message (backends.py) and targets.target_aware scrubs the args of whatever else a plane
# tool raises. Shapes cover the four auth headers Proximo itself sends, so a header that was
# never registered (an httpx error echoing a request) still scrubs. Floor: values shorter than
# _MIN_SECRET_LEN are not registered — a one-character secret would shred every message it
# happened to occur in (a rival's shipped incident, 2026); the header shapes still cover them.
_MIN_SECRET_LEN = 8
_REDACTED = "<redacted>"
_lock = threading.Lock()
_registered: set[str] = set()
# The other spellings of each registered secret a vendor's JSON body may hold (`\\/`, `\\"`, `\\uXXXX`), kept apart
# so registered_count() stays the count of secrets; computed once, at registration.
_spellings: set[str] = set()
# --- A URL's password -----------------------------------------------------------------------------------------------
# A URL's scheme separator as text writes it: `://`, JSON-escaped (`:` `\` `/` `\` `/`), or percent-encoded
# `%3A%2F%2F`; the text before it is a scheme of any case. What stands between it and the password is the user: it may
# hold a plain `@` (an email address), `%40` or the JSON escapes `\u0040` / `\x40`, and `%3A`, `\u003a`, `\x3a` written
# for a colon; it ends at a plain `:` (or `\:`), or at the LAST encoded colon the rest still fits. No span holds a
# quote, a backslash or `<>` (none stands in a URL), so a URL in compact JSON never reaches a later field's @.
#
# Why a scanner and not one pattern: the user can end at any of many encoded colons, and a pattern that tries each in
# turn reads the whole password again for each (a text of `%3A` repeated was quadratic: 30,000 characters took 20 s).
# Here every span is found ONCE per separator (a run is read by a possessive pattern, the `@` and colon positions by one
# `finditer`), and each candidate end of the user is then judged with a bisect, so a text is read in linear time. Every
# run stops at the next separator's slash, so one separator never rereads another's text.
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
# A password holding a raw `/`, `?`, `#` or `"` (no escape of its own) ends at the FIRST `@`, since where the authority
# stops cannot be told otherwise (a plain `@` only: an encoded one can be in the password). NOT when what follows the
# colon is a port and what ends it (`https://host:8006/api2/json/access/users/root@pam`, `...:8006?who=root@pam`,
# compact JSON, or the same percent-encoded): that is no password.
_PORT_END = r"""(?:[/?#"',;)\]}]|%2[Ff]|%3[Ff]|%23|$)"""
_PORT = re.compile(r"\d{1,5}" + _PORT_END)
# The separators worth the scan, found in C: one whose user ends at a colon and whose password is followed by an `@`
# (written any way for a plain password, a plain `@` for the other), or one whose user holds an encoded colon with a
# character after it. The scan below judges each one exactly; this only skips the rest, so a text of a million
# separators with nothing to hide costs no Python at all.
_ENCODED_COLON = r"(?:%3[Aa]|\\u003[Aa]|\\x3[Aa])"
_SPECIAL_CHAR = r"(?:(?!" + _SEP + r")[^\s<>\\])"
_IN_RUN = _USER_CHAR + "*?" + _ENCODED_COLON
_IN_RUN_COMMON, _IN_RUN_SPECIAL = _IN_RUN + _PW_CHAR, _IN_RUN + _SPECIAL_CHAR
# A `[` may stand in the user (`https://[u]:password@h`); what the authority opens with is NOT a user when it is a
# bracketed IPv6 host (a colon between the brackets, hex digits, dots and an optional zone: `https://[::1]:8006/x`).
_NOT_HOST = r"(?!\[[0-9A-Fa-f.]*:[0-9A-Fa-f:.]*(?:%25?[\w.~-]+)?\])"
_COMMON_SEPS = re.compile(
    r"(?<=[A-Za-z0-9+.-])" + _SEP + "(?=" + _NOT_HOST + _USER_CHAR + r"*+(?::|\\:)(?:" + _PW_CHAR
    + r"+(?:@|%40)|" + _PW_CHAR + r"++(?:\\u0040|\\x40))|" + _IN_RUN_COMMON + ")")
_SPECIAL_SEPS = re.compile(
    r"(?<=[A-Za-z0-9+.-])" + _SEP + "(?=" + _NOT_HOST + _USER_CHAR + r"*+(?::|\\:)(?!\d{1,5}" + _PORT_END
    + r")(?:(?!" + _SEP + r")[^\s<>\\])+?@|" + _IN_RUN_SPECIAL + ")")


def _run_end(run: re.Pattern[str], text: str, at: int) -> int:
    """Where the run of characters `run` describes ends, from `at` (a run that may be empty always matches)."""
    m = run.match(text, at)
    return m.end() if m else at


def _scan_urls(text: str, special: bool) -> str:
    """`text` with each URL's password withheld, the scheme, the user, the host and the rest standing. `special` reads
    the password that holds a `/`, `?`, `#` or `"` (to the first plain `@`); otherwise a password is what a URL can hold
    (to the last `@` of the authority)."""
    if "@" not in text and "%40" not in text and "\\u0040" not in text and "\\x40" not in text:
        return text                                # no `@` written any way: no password to end at
    out: list[str] = []
    done = 0                                       # text before this is copied or withheld
    colon_end, colon_in = _COLON_AT_END.match, _COLON_IN_USER.search
    for sep in (_SPECIAL_SEPS if special else _COMMON_SEPS).finditer(text):
        e = sep.end()
        if sep.start() < done:
            continue
        u = _run_end(_USER_RUN, text, e)
        end_colon = colon_end(text, u)
        if not end_colon and not colon_in(text, e, u):
            continue                               # the user ends at no colon
        # each way the user can end, longest user first: the colon that ends the run, then each encoded colon in it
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
        span = _pick_special(text, e, u, cands) if special else _pick_common(text, e, cands)
        if span:
            out.append(text[done:span[0]])
            out.append(_REDACTED)
            done = span[1]
    if not out:
        return text
    out.append(text[done:])
    return "".join(out)


def _pick_common(text: str, e: int, cands: list[tuple[int, int]]) -> tuple[int, int] | None:
    """The first candidate (longest user first) whose password runs to an `@`: the LAST one in its run."""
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
    """The first candidate (longest user first), not a port, whose password runs to the FIRST plain `@` before a space,
    `<`, `>`, a backslash or another separator."""
    stops: list[int] = []
    for m in _STOP.finditer(text, e):
        stops.append(m.start())
        if m.start() >= u:
            break
    else:
        stops.append(len(text))
    ats = [m.start() for m in _AT_PLAIN.finditer(text, e, stops[-1])]
    scanned = stops[-1]                            # every plain `@` before this is in `ats`
    for start, _ in cands:
        if _PORT.match(text, start):
            continue
        if start <= u:
            stop = stops[bisect_left(stops, start)]
        else:
            m = _STOP.search(text, start)
            stop = m.start() if m else len(text)
        if stop > scanned:                         # an end-of-run candidate: its run is past the user's
            ats += [m.start() for m in _AT_PLAIN.finditer(text, scanned, stop)]
            scanned = stop
        i = bisect_left(ats, start + 1)
        if i < len(ats) and ats[i] < stop:
            return start, ats[i]
    return None


def _url_common(text: str) -> str:
    return _scan_urls(text, False)


def _url_special(text: str) -> str:
    return _scan_urls(text, True)


# No scheme: `user:password@host`. Told from text like `from:alice@example.com`, a task's `UPID:...:root@pam:` or
# `local-zfs:vm-100-disk-0@snap` only by the host: an address, a bracketed IPv6 or a `host:port`. A host that is a bare
# name is NOT taken (a mail address has no port, and nothing else tells it from this shape).
_URL_BARE = re.compile(
    r"(?<![\w.%+\-:/@\\])([\w.%+\-]{1,64}:)[^\s:/?#@\"'\\<>\[\]]{1,256}"
    r"(?=@(?:\[[0-9A-Fa-f:.]+\]|(?:\d{1,3}\.){3}\d{1,3}(?![\w.-])|[A-Za-z0-9][A-Za-z0-9.-]*:\d{1,5}(?![\w])))")
_SHAPES = (
    re.compile(r"(PVEAPIToken=)\S+"),
    re.compile(r"(PBSAPIToken=)\S+"),
    re.compile(r"(PDMAPIToken )\S+"),
    re.compile(r"(Bearer )\S+"),
    re.compile(r"((?:PVE|PBS|PDM|PMG)AuthCookie=)\S+"),      # a served ticket on the wire (2026-11-05)
    re.compile(r"(CSRFPreventionToken[=:]\s*)\S+"),
    # THE PASSWORD OF A URL'S USERINFO (what follows the user and its colon, to the authority's `@`): the scheme, the
    # user, the host and the rest stand. Three passes, each linear; a vendor echoes a URL as written.
    _url_common,
    _url_special,
    _URL_BARE,
)


_ESCAPE_HEX = re.compile(r"\\\\|\\u([0-9a-f]{4})")      # an escaped backslash (skipped) or a `\\uXXXX`


def _upper_hex(spelled: str) -> str:
    """`spelled` with the hex digits of each `\\uXXXX` escape in upper case, every other character as written."""
    return _ESCAPE_HEX.sub(lambda m: m.group(0) if m.group(1) is None else "\\u" + m.group(1).upper(), spelled)


def _json_spellings(value: str) -> set[str]:
    """How a vendor's JSON writes `value`: quotes and backslashes escaped, a slash as `\\/`, a non-ASCII character as
    `\\uXXXX` or as itself, and every character as `\\uXXXX`, the hex in either case (the letters of the value itself
    stand as they are). Only those that differ from the value."""
    spelled: set[str] = set()
    for ascii_only in (True, False):
        plain = json.dumps(value, ensure_ascii=ascii_only)[1:-1]
        spelled.update((plain, plain.replace("/", "\\/"), _upper_hex(plain), _upper_hex(plain).replace("/", "\\/")))
    every = "".join(f"\\u{ord(c):04x}" if ord(c) < 0x10000 else json.dumps(c)[1:-1] for c in value)
    spelled.update((every, _upper_hex(every)))
    spelled.discard(value)
    return {x for x in spelled if len(x) >= _MIN_SECRET_LEN}


def register_secret(value: str | None) -> None:
    """Register a literal so redact() hides it. Empty and short values are ignored (see floor)."""
    if not value or len(value) < _MIN_SECRET_LEN:
        return
    with _lock:
        _registered.add(value)
        _spellings.update(_json_spellings(value))


def registered_count() -> int:
    return len(_registered)


def clear_registered_secrets() -> None:
    """Test seam only: the registry is process-wide and never cleared in production."""
    with _lock:
        _registered.clear()
        _spellings.clear()


def redact(text: str) -> str:
    """Hide every registered literal, every auth-header shape and a URL's password in `text`. Longest literal first,
    so a whole token line goes before the secret half it contains."""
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
    """Read a secret file, strip it, and register it — the whole line and, for a
    `USER@REALM!ID=SECRET` / `ID:SECRET` token line, the secret half on its own, since an error can
    carry either. The one read path for every secret Proximo holds by file. The permission floor
    stays where it has always been, at config load (every loader calls refuse_exposed_secret
    before it ever constructs a client); `floor=True` re-runs it here for the callers that check
    per call by design (the audit anchor)."""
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
    """Refuse a secret file that group/other can touch (mode & 0o077) — fail LOUD, not silent.

    READ-side floor for secrets referenced by path. Write-side hygiene is already
    0600+O_NOFOLLOW everywhere Proximo *creates* these; this catches the hand-deployed
    file that arrived 0644. Skips: empty path (secret not configured), missing file
    (the call-time read already fails loudly — don't change that), and non-POSIX
    (no meaningful mode bits).
    """
    if not path or os.name != "posix":
        return
    try:
        mode = os.stat(path).st_mode
    except OSError:
        return  # missing/unreadable => the call-time open reports it; perms aren't the story
    if mode & 0o077:
        raise RuntimeError(
            f"{what} {path!r} is group/other-accessible (mode {mode & 0o777:03o}). "
            f"Refusing to start: anything on this box could read the secret. "
            f"Fix: chmod 600 {path}"
        )


# --- exception text that can be handed to a caller ------------------------------------------
#
# THE GAP redact() DOES NOT CLOSE. redact() hides REGISTERED SECRET LITERALS and auth-header
# shapes. An internal address is neither, so it walks straight through. httpx builds its error
# message out of the REQUEST URL:
#
#     Client error '403 Forbidden' for url 'https://<internal-ip>:8006/api2/json/nodes/.../status'
#
# so any tool formatting the type-name-plus-message shape into a RESPONSE hands the caller the
# estate's topology. That is a RUNTIME leak: no source audit can ever catch it, because the
# string does not exist until the call fails.
#
# WHY NOT DROP THE MESSAGE. `_audited_run` keeps only the type name, which is right for a
# durable ledger. A model answering "why could you not read that storage?" needs "403
# Forbidden" to say anything useful. So the LOCATOR goes and the REASON stays.
_URL_RE = re.compile(r"\b[a-zA-Z][a-zA-Z0-9+.-]*://[^\s'\"<>]+")
# Dotted quad with an optional port. Deliberately not a general hostname sweep: that would eat
# ordinary words and make messages unreadable, and a bare FQDN with no scheme is not the shape
# httpx produces.
_ADDR_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b")
# A filesystem path, quoted or bare. Opt-in (`paths=True`): the core's answers over a network
# face must not teach a remote caller the box's layout (a plan on a mis-moded token said
# "chmod 600 /path/to/token"); 0.44's callers compose their own messages around paths
# on purpose and keep the default. Quoted (either quote: Python's repr switches to double
# quotes for a path holding an apostrophe, JSON always uses them) a path may hold spaces; bare,
# it is two or more POSIX segments, a Windows drive path, or a `~`/`~user` path (the review of
# 2026-10-09 named the first three shapes; `~user` carries a username, so it goes too).
# Review fold, the same day: a path glued to a colon (`file:/a/b`), a UNC or doubled-slash path
# (`\\srv\share`, `//srv/a`) and a trailing slash are paths too.
_PATH_RE = re.compile(
    r"'(?:/|[A-Za-z]:[\\/])[^']*'"
    r'|"(?:/|[A-Za-z]:[\\/])[^"]*"'
    r"|(?<![\w/])/+(?:(?:[\w.@+-]|%[0-9A-Fa-f]{2})+/+)+(?:[\w.@+-]|%[0-9A-Fa-f]{2})*"
    r"|(?<!\w)[A-Za-z]:[\\/](?:(?:[\w.@+-]|%[0-9A-Fa-f]{2})+[\\/])*(?:[\w.@+-]|%[0-9A-Fa-f]{2})+"
    r"|(?<![\w\\])\\\\(?:[\w.@+-]|%[0-9A-Fa-f]{2})+(?:\\(?:[\w.@+-]|%[0-9A-Fa-f]{2})+)+"
    r"|(?<!\w)~[\w.-]*(?:/(?:[\w.@+-]|%[0-9A-Fa-f]{2})+)+"
)
# A BARE path holding a space is cut at the space, and the rest stood beside the marker
# ("<path> lab/secret.key", "<path> secret.key"); a single-quoted path cut early by an apostrophe
# left a glued residue ("<path>s b/c"). What follows a scrubbed path folds into it when it is
# glued word text, a word carrying a slash, or a filename (a word, a dot, a letter: `3.4` and
# `v1.2` are not); punctuation stands. The error is to over-scrub, the safe side of this seam.
_PATH_TAIL_RE = re.compile(r"<path>[\w']*(?:\s+(?:[^\s<>]*[\\/][^\s<>]*|[A-Za-z_][\w-]*\.[A-Za-z]\w*))*")
#: the ledger row's bound on our own text and an exception's message (the vendor's own words are kept whole)
RECEIPT_TEXT = 400


def safe_exception_text(exc: BaseException, *, limit: int | None = None, paths: bool = False) -> str:
    """`Type: message` with every locator removed, safe to return to a caller.

    Strips URLs and bare IPv4[:port] before running the result through redact(), so both the
    estate's topology and any registered secret are gone. Returns the bare type name when the
    exception carries no message. Whole unless a `limit` is given. Use this anywhere exception text
    enters a RESPONSE; `_audited_run`'s type-only rule still governs what enters the LEDGER.
    """
    name = type(exc).__name__
    try:
        body = str(exc)
    except Exception:  # a __str__ that itself raises must not take the caller down
        body = ""
    return safe_text(f"{name}: {body}", limit=limit, paths=paths) if body else name


def safe_text(body: str, *, limit: int | None = None, paths: bool = False) -> str:
    """Free text with every locator removed and registered secrets redacted, one line: what an exception's
    message gets, never the vendor's own words (they stand as sent). Whole unless a `limit` is given (a
    ledger row's copy takes RECEIPT_TEXT; B4, 2026-09-30). `paths=True` takes filesystem paths out as
    well."""
    body = _URL_RE.sub("<url>", str(body))
    body = _ADDR_RE.sub("<addr>", body)
    if paths:
        body = _PATH_TAIL_RE.sub("<path>", _PATH_RE.sub("<path>", body))
    text = " ".join(redact(body).split())  # one line: a multi-line body reads as structure it is not
    return text if limit is None or len(text) <= limit else text[: limit - 1].rstrip() + "…"
