"""The oracles the Atheris harnesses (fuzz_*.py) and the corpus replay
(tests/repository/test_every_fuzz_seed_passes_its_oracle.py) share.

Atheris is imported by NONE of this: an input that the fuzzer finds must fail the normal suite, on a machine
with no Atheris. Each oracle takes the raw bytes that a fuzzer (or a corpus file) gives, and runs the code under
test. It raises when the outcome is not one the code promises. Any exception out of an oracle is a finding.

The harnesses import this module inside `atheris.instrument_imports()` so the product code it pulls in is
instrumented for coverage; the replay imports it plain.
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import unquote

import httpx

from proximo import secret_file
from proximo.core import path_check
from proximo.core.ledger import LedgerVerification, _rows_of, verify_lines
from proximo.errors import ProximoError
from proximo.vendor import api_tree, wire

#: One input that takes longer than this is a finding: every parser here is promised linear in its input.
SLOW_SECONDS = 1.0

#: What the engine really builds: a client on an API root, a request for the governed path.
_API_ROOT = "https://192.0.2.1:8006/api2/json"
_CLIENT = httpx.Client(base_url=_API_ROOT)

TARGETS = ("wire_answer", "path_gate", "redact", "ledger_verify")


class Finding(AssertionError):
    """The code under test did something its contract forbids."""


def _timed(what: str, run: Callable[[], Any]) -> Any:
    start = time.perf_counter()
    try:
        result = run()
    except BaseException as exc:
        _too_slow(what, start, exc)
        raise
    _too_slow(what, start, None)
    return result


def _too_slow(what: str, start: float, cause: BaseException | None) -> None:
    took = time.perf_counter() - start
    if took > SLOW_SECONDS:
        raise Finding(f"{what} took {took:.2f}s on one input (more than {SLOW_SECONDS}s: not linear?)") from cause


# ---- the vendor's answer ----------------------------------------------------------------------------------------

def wire_answer(data: bytes) -> None:
    """`wire._read_answer` on any bytes a product could send as a 2xx body: a dict, or `AnswerUnread`; nothing else."""
    wire.ANSWER_TEXT.set(None)
    response = httpx.Response(200, content=data)
    try:
        body = _timed("_read_answer", lambda: wire._read_answer(response))
    except wire.AnswerUnread:
        return
    if type(body) is not dict:
        raise Finding(f"_read_answer returned {type(body).__name__}, not a dict")
    text = wire.ANSWER_TEXT.get()
    if text is not None and not isinstance(text, (str, bool)):
        raise Finding(f"ANSWER_TEXT holds {type(text).__name__}")
    # the tokenizer on its own: a body or ValueError (UnicodeDecodeError and JSONDecodeError are ValueErrors);
    # RecursionError is the one other exit `_read_answer` catches.
    try:
        _timed("_spelled", lambda: wire._spelled(data))
    except (ValueError, RecursionError):
        pass


# ---- the path gate ----------------------------------------------------------------------------------------------

def _segments(path: str) -> list[str]:
    return [unquote(part) for part in path.split("/")]


def path_gate(data: bytes) -> None:
    """`path_check.reject_malformed`, `validate` and `canonical` on a product byte and a path: only ProximoError; and a
    path the gate ACCEPTS is the path that goes on the wire (what is sent equals what was governed)."""
    # the first byte picks the product (the four published; a seed spells it `0` to `3`), the rest is the path
    products = api_tree.PRODUCTS
    product = products[data[0] % len(products)] if data else products[0]
    path = data[1:].decode("utf-8", errors="replace")
    try:
        _timed("reject_malformed", lambda: path_check.reject_malformed(path))
    except ProximoError:
        rejected = True
    else:
        rejected = False
        _accepted_is_what_is_sent(path)
    try:
        path_check.reject_malformed(path, allow_placeholders=True)
    except ProximoError:
        if not rejected:
            raise Finding(f"allow_placeholders refused a path the strict gate took: {path!r}") from None
    try:
        published = _timed("validate", lambda: path_check.validate(product, path))
    except ProximoError:
        pass
    else:
        if rejected:
            raise Finding(f"validate took a path reject_malformed refused: {path!r}")
        if not isinstance(published, str) or "//" in published:
            raise Finding(f"validate gave {published!r} for {path!r}")
    once = path_check.canonical(path)
    if path_check.canonical(once) != once:
        raise Finding(f"canonical is not idempotent on {path!r}")


def _accepted_is_what_is_sent(path: str) -> None:
    decoded = unquote(path)
    if not path.startswith("/") or "//" in path or "//" in decoded:
        raise Finding(f"accepted a path that is not one absolute, unambiguous path: {path!r}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in decoded):
        raise Finding(f"accepted a control character: {path!r}")
    if {".", ".."} & set(decoded.split("/")):
        raise Finding(f"accepted a dot segment after one decode: {path!r}")
    if "%" in decoded:
        raise Finding(f"accepted a percent that survives one decode: {path!r}")
    request = _CLIENT.build_request("GET", path)
    sent = request.url.raw_path.decode("ascii")
    want = "/api2/json" + path
    if "?" in sent or "#" in sent or _segments(sent) != _segments(want):
        raise Finding(f"governed {path!r} but the URL library sends {sent!r}")


# ---- the output scrubber ----------------------------------------------------------------------------------------

#: What cuts a redact input into its secrets and its text: printable, so a seed holds no NUL (the public-tree audit
#: reads a NUL as a binary file and refuses it).
_CUT = b"\n--\n"

#: Where a leak hides: the text bare, in a header, quoted, JSON-escaped, and as a URL's password.
_CONTEXTS: tuple[Callable[[str], str], ...] = (
    lambda s: s,
    lambda s: f"Bearer {s}",
    lambda s: f'"{s}"',
    lambda s: json.dumps(s),
    lambda s: f"https://user:{s}@host.invalid/x",
    lambda s: f"PVEAPIToken=user@pam!id={s}",
)


def _forget_secrets() -> None:
    secret_file._registered.clear()
    secret_file._spellings.clear()


def redact(data: bytes) -> None:
    """`secret_file.redact`: the input is cut at each `\\n--\\n`, secrets first and the text last. After redaction the
    text, and each registered secret placed in each context, holds no registered secret."""
    *raw, tail = data.split(_CUT)
    secrets = [s.decode("utf-8", errors="replace") for s in raw[:4]]
    texts = [tail.decode("utf-8", errors="replace")]
    registered = [s for s in secrets if len(s) >= 8]
    # A secret that shares characters with the replacement mark can be re-spelled BY the replacement itself (a secret
    # `redacted` is in every `<redacted>`): not a leak, and not worth a verdict.
    if any("<" in s or ">" in s or s in secret_file._REDACTED for s in registered):
        return
    texts += [ctx(s) + " " + texts[0] for s in registered for ctx in _CONTEXTS]
    _forget_secrets()
    try:
        for secret in secrets:
            secret_file.register_secret(secret)
        for text in texts:
            out = _timed("redact", lambda text=text: secret_file.redact(text))
            for secret in registered:
                if secret in out:
                    raise Finding(f"a registered secret survived redact (length {len(secret)})")
    finally:
        _forget_secrets()


# ---- the ledger reader ------------------------------------------------------------------------------------------

def ledger_verify(data: bytes) -> None:
    """`verify_lines` on any bytes a file could hold: a verdict, never an exception, keyed or not."""
    lines = _rows_of(data.decode("utf-8", errors="surrogateescape"))
    for key in (None, b"k" * 32):
        for head in (None, "0" * 64):
            verdict = _timed("verify_lines", lambda key=key, head=head: verify_lines(lines, key, head))
            if not isinstance(verdict, LedgerVerification) or not isinstance(verdict.ok, bool):
                raise Finding(f"verify_lines gave {verdict!r}")
            if not verdict.ok and (not isinstance(verdict.reason, str) or not verdict.reason):
                raise Finding(f"a broken verdict with no reason: {verdict!r}")
            if verdict.broken_at is not None and (not isinstance(verdict.broken_at, int) or verdict.broken_at < 1):
                raise Finding(f"broken_at is {verdict.broken_at!r}")


ORACLES: dict[str, Callable[[bytes], None]] = {
    "wire_answer": wire_answer,
    "path_gate": path_gate,
    "redact": redact,
    "ledger_verify": ledger_verify,
}
