"""The ledger: an append-only record that shows tampering. It is the PROVE pillar.

Each entry has a link to the entry before it:
    entry_hash = H(prev_hash + canonical(body))
`body` is the entry without the chain fields. H is SHA-256, or HMAC-SHA256 with a key of the operator.
If someone changes, inserts, moves or removes an interior entry, `verify()` names the first break.
A walk of the chain does not find a change at the tail: a removed last entry, a forged entry or a wiped file.
To find one, pin the value of `head()` off-box and pass it as `verify(expected_head=...)`.
The operator copies the pin, or the anchor does (core/anchor.py, opt-in).
The guarantee comes from a copy that this box cannot write, not from code.

Each entry is keyed. A door refuses to run while ``PROXIMO_AUDIT_KEYED`` is set to off.
    With a key, entry_hash = HMAC-SHA256(key, prev_hash + canonical(body)), and each entry has
    ``"alg": "hmac-sha256"``. An attacker who can write the log but cannot read the key cannot forge a
    valid rewrite. In a keyed ledger, `verify()` fails on an unkeyed entry, because it is a downgrade.
    The key of the ledger decides the algorithm, not the ``alg`` tag of the entry. One log has one mode.

    Key path: ``config.ledger_key_path`` (``PROXIMO_LEDGER_KEY_PATH``). If it is not set, Proximo generates
    ``<audit-log-dir>/audit.key`` (0600). If the key cannot be generated, the call fails.

    Seal-and-rotate: when ``open_ledger`` finds an unkeyed or mixed log, it does these things:
    - It seals the old log with a last ``ledger_rotate`` entry.
    - It archives the log as ``<log>.unkeyed-<UTCstamp>-<head8>``. It never deletes it.
    - It starts a new keyed log that records ``prev_log`` and ``prev_head``.

    Threat model: an attacker who runs as the same user can often read the 0600 key too.
    Thus the key adds little protection. The pin of `head()` off-box is the strong guarantee. Use both.

The ledger shows tampering and does not prevent it. A person with write access (and the key, in keyed mode)
can rewrite the chain from one point on.

Proximo never writes the PVE API token here. Callers pass detail that is not secret. The secrets record
(`secrets.toml`) names some arguments, for example the argv of a container command. The ledger holds only a
fingerprint of such an argument (sha256, kind and length). No setting records it in full.
"""

from __future__ import annotations

import fcntl
import glob
import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import tempfile
import threading
import time
import uuid
from collections.abc import Callable
from contextvars import ContextVar, Token
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from proximo import echo

from ..errors import ProximoError
from ..operator import settings
from ..secret_file import register_secret

GENESIS_HASH = "0" * 64
_KEY_ALG = "hmac-sha256"

def refuse_old_names() -> None:
    """Raise when a variable of the ledger is set with its old name. Each way into the ledger calls
    this, so no read and no write uses a ledger other than the one that the operator named."""
    said = settings.renamed_said(settings.RENAMED_ENV)
    if said is not None:
        raise ProximoError(said)


def old_name_station() -> dict[str, Any] | None:
    """The report of the doctor when a variable of the ledger is set with its old name, or None.

    The doctor does not know which ledger the operator means. Each other section of its report reads the
    ledger or writes a row to it. So the report is this one finding, and the doctor reads no ledger."""
    renamed = settings.renamed_said(settings.RENAMED_ENV)
    if renamed is None:
        return None
    said = f"a variable of the ledger is set with its old name, and the doctor read no ledger: {renamed}"
    return {"retired": [renamed], "flags": [said], "complete": False}


# The fields that the hashed `body` does not include. `alg` is a marker and `verify()` does not trust it:
# the key of the ledger decides the algorithm, so a changed `alg` cannot downgrade the check.
_CHAIN_FIELDS = ("prev_hash", "entry_hash", "alg")
_HEAD_RE = re.compile(r"[0-9a-f]{64}")

# A row says what it is about in one of two fields:
#   `path`  the Proxmox API path of a call
#   `part`  a part of Proximo, when the row is not about a call: a door, the ledger, a ticket
# A row has exactly one of them. A caller can choose the text of a path, so `record` cleans both.
_C0_RE = re.compile(r"[\x00-\x1f]")
_FIELD_MAX = 512
#: The value of the field `target` in a row from before `path` and `part`, when that value is a path.
_OLD_PATH = re.compile(r"(?:[a-z]+:[A-Z]+ )?/")
#: The names of three doors in a row from before. A door now has one name (`docs/NAMES.md`).
_DOOR_NAMES = {"stdio": "mcp-stdio", "http": "rest", "cli": "shell"}

#: A row from before for a call that a door rejected: its action says the door, and its `target`
#: holds the name of the tool. A row of today says the door in `part`.
_OLD_REJECTED = {"http_rejected": "http", "a2a_rejected": "a2a"}
#: The names of an action in a row from before, each with the name that Proximo writes now.
#: An old name that started with `core.` is the same word with no `core.` in front.
_OLD_ACTIONS = {"http_rejected": "call_rejected", "a2a_rejected": "call_rejected",
                "session_start": "door_start", "session_end": "door_end",
                "audit_rotate": "ledger_rotate", "audit_anchor": "ledger_anchor"}


def clean(raw: str) -> str:
    """Make a caller's text safe to store in a row. Each control character (U+0000 to U+001F) becomes `?`.
    Text longer than `_FIELD_MAX` characters is cut, and a marker says so.

    A control character can make one row look like two to a tool that reads the file. The `?` shows that
    something was there."""
    cleaned = _C0_RE.sub("?", raw)
    if len(cleaned) > _FIELD_MAX:
        cleaned = cleaned[:_FIELD_MAX] + "…[truncated]"
    return cleaned


def door_name(name: str) -> str:
    """The name of a door as Proximo writes it now. A row from before can hold `stdio`, `http` or `cli`."""
    name = name.strip().lower()
    return _DOOR_NAMES.get(name, name)


def door_part(name: str) -> str:
    """The `part` of a row about a door: `door/mcp-stdio`, `door/rest`, `door/a2a`, `door/mcp-http`."""
    return f"door/{door_name(name)}"


def subject(entry: dict[str, Any]) -> tuple[str | None, str | None]:
    """What a row is about, as `(path, part)`. One of the two is None.

    A row from before these fields has one field, `target`. Its value is a path when it starts with `/`
    (or with a product and a method, then `/`). Any other value is a part. This function gives it the name
    that Proximo writes now (`_old_part`). Proximo reads such a row here and never writes it again,
    because its hash covers the name `target`."""
    path, part = entry.get("path"), entry.get("part")
    if isinstance(path, str):
        return path, None
    if isinstance(part, str):
        return None, part
    old = entry.get("target")
    if not isinstance(old, str):
        return None, None
    rejected = _OLD_REJECTED.get(str(entry.get("action")))
    if rejected is not None:            # the `target` of this row is the name of a tool, not a path
        return None, door_part(rejected)
    return (old, None) if _OLD_PATH.match(old) else (None, _old_part(old))


def _old_part(old: str) -> str:
    """The part that a `target` of a row from before names, in the name of today. `face/stdio` is `door/mcp-stdio`.
    `memory where` is `memory`: the verb is in `detail.verb`. Each other part has the same name."""
    if old.startswith("face/"):
        return door_part(old[len("face/"):])
    if old.startswith("memory "):
        return "memory"
    return old


def action_of(entry: dict[str, Any]) -> str | None:
    """The action of a row, in the name that Proximo writes now. A row from before has an old name:
    `core.execute` is `execute`, `session_start` is `door_start`, `audit_rotate` is `ledger_rotate`,
    and `http_rejected` and `a2a_rejected` are `call_rejected`. Proximo reads such a row here and never
    writes it again, because its hash covers the old name."""
    action = entry.get("action")
    if not isinstance(action, str):
        return None
    if action.startswith("core."):
        return action[len("core."):]
    return _OLD_ACTIONS.get(action, action)


def changes(entry: dict[str, Any]) -> bool:
    """True when the call of a row can change something. A row from before says it in `mutation`."""
    return bool(entry["change"] if "change" in entry else entry.get("mutation"))


def published(entry: dict[str, Any]) -> tuple[str | None, str | None]:
    """The method of a row and the form of its path in the API document of Proxmox, as
    `(method, published_path)`. A row from before holds the two as one text in `detail.governed_as`."""
    method, path = entry.get("method"), entry.get("published_path")
    if isinstance(method, str) or isinstance(path, str):
        return (method if isinstance(method, str) else None), (path if isinstance(path, str) else None)
    detail = entry.get("detail")
    old = detail.get("governed_as") if isinstance(detail, dict) else None
    if isinstance(old, str) and " " in old:
        method, _, path = old.partition(" ")
        return method, path
    return None, None


def asked_by(entry: dict[str, Any]) -> dict[str, Any] | None:
    """The principal of a row, with the door in `door`. A row from before names the door in `face`."""
    who = entry.get("principal")
    if not isinstance(who, dict):
        return None
    if "door" in who or "face" not in who:
        return who
    return {**{k: v for k, v in who.items() if k != "face"}, "door": who["face"]}


def ran_on(entry: dict[str, Any]) -> dict[str, str]:
    """The remote that a row names, as the fields `site` and `remote`.

    - A row from before Proximo had sites has `remote` and no site. It gives `remote` only.
    - A row for the remote of the environment names none. It gives nothing.
    - Some `arm` and `disarm` rows name it only inside `detail`. Such a row gives what `detail` has."""
    out = {k: str(entry[k]) for k in ("site", "remote") if entry.get(k) is not None}
    if not out and action_of(entry) in ("arm", "disarm"):
        detail = entry.get("detail")
        if isinstance(detail, dict):
            out = {k: str(detail[k]) for k in ("site", "remote") if detail.get(k) is not None}
    return out


def looks_like_head(value: str) -> bool:
    """True if `value` has the shape of a head() hash: 64 lowercase hex characters.

    A SHA-256 or HMAC-SHA256 hexdigest matches, and so does GENESIS_HASH. This is the one shape rule
    for a pinned head. It checks PROXIMO_LEDGER_EXPECTED_HEAD and the `expected_head` of a call.
    Thus a typing error is an error of the caller, not a "head mismatch".
    """
    return bool(_HEAD_RE.fullmatch(value))


#: A UTF-16 surrogate code point. In the output of `json.dumps(ensure_ascii=False)`, each one is a lone surrogate
#: inside a string (a vendor can send `"a\\ud800b"`). In text that Proximo reads from the file, each one is a byte
#: that is not UTF-8 (`surrogateescape`), because the writer never puts one there.
_SURROGATE = re.compile("[\ud800-\udfff]")


def _json_text(value: Any, **kwargs: Any) -> str:
    """`json.dumps(value, ensure_ascii=False)`, but a lone surrogate appears as its escape (`\\ud800`).
    UTF-8 cannot hold that one character. For a row without one, the output is that of json.dumps."""
    return _SURROGATE.sub(lambda m: f"\\u{ord(m[0]):04x}", json.dumps(value, ensure_ascii=False, **kwargs))


def _canonical(body: dict[str, Any]) -> bytes:
    # The same body gives the same bytes in any key order, so the hash is stable.
    return _json_text(body, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _hash(body: dict[str, Any], prev_hash: str, key: bytes | None = None) -> str:
    msg = prev_hash.encode("ascii") + _canonical(body)
    if key is not None:
        return hmac.new(key, msg, hashlib.sha256).hexdigest()
    # sha256(prev || canonical(body))
    return hashlib.sha256(msg).hexdigest()


def load_or_create_key(path: str) -> bytes:
    """Load the HMAC key of the ledger from `path` (hex). If the file is absent, make a 32-byte key at 0600.

    An empty or non-hex key file raises. The module docstring gives the threat model:
    the key does not replace a pin of head() off-box.
    """
    path = os.path.expanduser(path)
    directory = os.path.dirname(path) or "."
    if os.path.islink(directory):
        # A symlinked key directory can redirect the key to a path that the planter of the link chooses.
        # O_NOFOLLOW stops only a symlinked file, not a symlinked parent directory, so refuse here.
        # `gates._rate_reserve` has the same guard.
        raise OSError(f"refusing to use a symlinked directory of the ledger key: {directory!r}")
    os.makedirs(directory, exist_ok=True)
    if not os.path.exists(path):
        # Write a 0600 temporary file in the same directory, then os.link it into place. Thus no other
        # process sees a half-written key. The process that loses the link race reads the key of the winner.
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".audit-key-")
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, (secrets.token_bytes(32).hex() + "\n").encode("ascii"))
            os.fsync(fd)
        finally:
            os.close(fd)
        try:
            os.link(tmp, path)  # atomic; raises if another process already created the key
        except FileExistsError:
            pass
        finally:
            os.unlink(tmp)
    with open(path, encoding="utf-8") as f:
        text = f.read().strip()
    register_secret(text)  # the HMAC key must never appear in an error either
    if not text:
        raise ValueError(f"the ledger key file {path} is empty; an empty key is refused (fail-closed)")
    try:
        key = bytes.fromhex(text)
    except ValueError as e:
        raise ValueError(f"the ledger key file {path} is not valid hex: {e}") from e
    if len(key) < 32:
        raise ValueError(f"the ledger key file {path} is too short ({len(key)} bytes; need >=32); "
                         "refused (fail-closed)")
    return key


#: The seconds that a row waits for the seal lock before Proximo refuses it. A seal holds `<log>.lock`
#: exclusive for its whole run. A seal renames one file and writes one first row, so it is short.
#: One minute is much longer than a seal. A lock that a person holds forever then gives an error, not a hang.
ROTATION_WAIT_SECONDS = 60.0
#: The wait for the rows that never fail the call that they record: a row of a door, a memory receipt and the
#: re-arm row of the anchor. An engine row, and the outcome of a change, keeps the long wait.
#: This value is longer than a seal of a ledger with 1,000,000 rows, so a normal seal loses none of them.
#: A lock that a person holds forever then costs the request seconds, not a minute.
BEST_EFFORT_WAIT_SECONDS = 15.0
_ROTATION_POLL_SECONDS = 0.02


def find_rotation_archive(log_path: str) -> str | None:
    """Return the newest rotation archive beside the log (``*.unkeyed-*`` or ``*.keyed-*``), or None.

    A rotation changes the head, so a stale pin off-box gives "head mismatch". The archive shows the caller
    that a rotation is the cause, not an attack on the tail. The function returns a path and reads nothing.
    """
    matches = glob.glob(glob.escape(log_path) + ".unkeyed-*") + glob.glob(glob.escape(log_path) + ".keyed-*")
    # Sort by the UTC stamp, not by the whole name: "keyed" sorts before "unkeyed".
    return max(matches, key=lambda m: m.rsplit("-", 2)[-2]) if matches else None


def _algorithms(path: str) -> list[tuple[int, str]]:
    """(line, alg) for each entry that parses. The alg of an unkeyed row is "sha256"."""
    out: list[tuple[int, str]] = []
    if not os.path.exists(path):
        return out
    # A damaged row (a byte that is not UTF-8, deep nesting, a long int) is no entry. A torn row is none either.
    with open(path, encoding="utf-8", errors="surrogateescape") as f:
        for lineno, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = _parse_row(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict):
                out.append((lineno, obj.get("alg") or "sha256"))
    return out


#: A line ends where a text-mode read ends it (\n, \r\n, a lone \r). These bytes are never inside a UTF-8
#: sequence, so a split of the raw bytes gives the lines that a text read gives.
_EOL = re.compile(rb"[\r\n]")
_TAIL_BLOCK = 64 * 1024

#: path: (identity of the scanned region, bytes scanned, kinds seen). This is what `detect_mode` read,
#: not what it trusts. The file is append-only, so scanned bytes cannot change their kinds.
#: The identity is (st_dev, st_ino, hash of the first 4 KiB, hash of the last 4 KiB). Proximo reads the whole
#: file again if one of these is true:
#: - The inode is new (a rotation).
#: - The file is smaller.
#: - The first 4 KiB differ (a file that was deleted and made again can get the same inode on ext4).
#: - The last 4 KiB differ (a file that was cut and grew again on the same inode).
_HEAD_BYTES = 4096
_MODE_SEEN: dict[str, tuple[tuple[int, int, str, str], int, frozenset[str]]] = {}
_MODE_LOCK = threading.Lock()
#: The door session that this context writes for (`open_session`). The calls of the stdio door have it, because
#: anyio copies the context into each task and worker thread. A writer outside that context has none.
_SESSION: ContextVar[str | None] = ContextVar("proximo_ledger_session", default=None)
#: The sessions whose `door_end` is in the ledger (`record(..., last=True)`). Proximo writes no later row
#: for them. A call that still runs then loses its outcome row. A door that ends on SIGTERM says so.
_ENDED: set[str] = set()
_ENDED_LOCK = threading.Lock()


def open_session() -> Token[str | None]:
    """Start the session of a door in this context. Give the result to `close_session` when the door returns."""
    return _SESSION.set(uuid.uuid4().hex)


def close_session(token: Token[str | None]) -> None:
    """Give the context of the caller its session back. The session of the door stays ended, so a call that
    still runs writes nothing after its `door_end`."""
    _SESSION.reset(token)


def current_session() -> str | None:
    """The session of this context. A thread that does not have it (the SIGTERM path) can then name it."""
    return _SESSION.get()
#: The sidecar: a file beside the ledger that holds what a process scanned, signed with the key of the ledger.
#: The next process starts where it ended, so a new `proximo-shell` call does not read the whole ledger.
#: Without the key, nothing can write a sidecar that Proximo accepts, as with a row that `verify()` accepts.
_SIDECAR = ".mode"
_SIDECAR_V = 1
_SIDECAR_MAX = 4096
_HEX64 = re.compile(r"[0-9a-f]{64}")


def _region_id(f: Any, st: os.stat_result, done: int) -> tuple[int, int, str, str]:
    """(dev, inode, sha256 of the first and of the last min(done, 4 KiB) bytes of the scanned region)."""
    n = min(done, _HEAD_BYTES)
    f.seek(0)
    head = hashlib.sha256(f.read(n)).hexdigest()
    f.seek(done - n)
    tail = hashlib.sha256(f.read(n)).hexdigest()
    return st.st_dev, st.st_ino, head, tail


def _sidecar_mac(key: bytes, body: dict[str, Any]) -> str:
    msg = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    return hmac.new(key, b"proximo-ledger-mode\0" + msg, hashlib.sha256).hexdigest()


def _sidecar_directory_ok(path: str) -> bool:
    """Use the sidecar only if the ledger directory is not a link. `Ledger` does the same test, but
    `detect_mode` runs first, so a write here would go through the link. Neither test checks a link higher up."""
    directory = os.path.dirname(path)
    return not (directory and os.path.islink(directory))


def _sidecar_read(path: str, key: bytes) -> tuple[tuple[int, int, str, str], int, frozenset[str]] | None:
    """`_sidecar_parse`, but no error leaves this function. A file at this name can raise in many ways, for
    example a FIFO, a directory, a signed Infinity or a non-ASCII mac. The worst result is a read of the whole
    ledger."""
    try:
        return _sidecar_parse(path, key)
    except Exception:          # noqa: BLE001 -- a sidecar is a cache: if the read fails, read the whole ledger
        return None


def _sidecar_parse(path: str, key: bytes) -> tuple[tuple[int, int, str, str], int, frozenset[str]] | None:
    """(identity, bytes scanned, kinds) of the sidecar if the key signed it, else None (read the whole ledger).
    Read only a regular file, and never block: a FIFO at this name must not hang a keyed open."""
    if not _sidecar_directory_ok(path):
        return None
    try:
        fd = os.open(path + _SIDECAR, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        raw = os.read(fd, _SIDECAR_MAX + 1)
    except OSError:
        return None
    finally:
        os.close(fd)
    try:
        body = json.loads(raw.decode("utf-8")) if len(raw) <= _SIDECAR_MAX else None
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    # Check the shape of the mac before the compare: compare_digest raises on a non-ASCII str,
    # and a person with no key can plant {"mac":"é"}.
    if not isinstance(body, dict) or not isinstance(mac := body.pop("mac", None), str) \
            or not _HEX64.fullmatch(mac):
        return None
    if not hmac.compare_digest(_sidecar_mac(key, body), mac):
        return None
    # Check the type of each value and convert none: int() raises OverflowError on a signed "done": Infinity.
    # A field of another shape gives a read of the whole ledger.
    dev, ino, head, tail, done, kinds = (body.get(k) for k in ("dev", "ino", "head", "tail", "done", "kinds"))
    v = body.get("v")
    if isinstance(v, bool) or not isinstance(v, int) or v != _SIDECAR_V:
        return None
    if isinstance(dev, bool) or isinstance(ino, bool) or isinstance(done, bool):
        return None
    if not (isinstance(dev, int) and isinstance(ino, int) and isinstance(done, int) and done >= 0):
        return None
    if not (isinstance(head, str) and isinstance(tail, str) and isinstance(kinds, list)
            and all(isinstance(k, str) for k in kinds)):
        return None
    if done == 0 and kinds:
        return None           # with 0 bytes scanned there is no kind, so this sidecar is false
    return (dev, ino, head, tail), done, frozenset(kinds)


def _sidecar_write(path: str, key: bytes, ident: tuple[int, int, str, str], done: int,
                   kinds: frozenset[str]) -> None:
    """Store what was scanned. Write a temporary file in the ledger directory, then rename it over the sidecar.
    This never goes through a link. If the write fails, the next process reads the whole ledger. Nothing raises."""
    if not _sidecar_directory_ok(path):
        return
    dev, ino, head, tail = ident
    body: dict[str, Any] = {"v": _SIDECAR_V, "dev": dev, "ino": ino, "head": head, "tail": tail,
                            "done": done, "kinds": sorted(kinds)}
    body["mac"] = _sidecar_mac(key, body)
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=os.path.basename(path) + ".mode.")
        with os.fdopen(fd, "w", encoding="utf-8") as out:
            out.write(json.dumps(body, separators=(",", ":")))
        os.replace(tmp, path + _SIDECAR)
        tmp = None
    except (OSError, TypeError, ValueError):
        pass
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def _line_algorithm(raw: bytes) -> str | None:
    """The alg of one raw line, as `_algorithms` reads it ("sha256" for an unkeyed row). None if it is no entry."""
    line = raw.decode("utf-8", errors="surrogateescape").strip()
    if not line:
        return None
    try:
        obj = _parse_row(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(obj, dict):
        return None
    alg = obj.get("alg") or "sha256"
    # A kind is always text, because the sidecar sorts the kinds. A row can have "alg": 5 or true.
    # An alg that is not a string is a kind of its own, never the keyed kind: the chain is then "mixed",
    # or "unkeyed" with no keyed row. A keyed writer refuses to append after such a last row (`record`).
    return alg if isinstance(alg, str) else f"not-a-string:{type(alg).__name__}"


def _kinds_seen(path: str, key: bytes | None = None) -> frozenset[str]:
    """Each kind of row in the whole file (the answer of `_algorithms` as a set). It reads only the new bytes since
    the last look of this process, or else of the signed sidecar (with the key). `open_ledger` runs before each
    receipt, so a read of the whole ledger would cost too much.

    It assumes that the ledger is append-only. It does not see a change between the first and the last 4 KiB of
    the scanned region. If the size does not shrink and the inode is the same, the old answer stays. It stays
    in this process and, through the sidecar, in later processes. It stays until one of these happens:
    - Someone removes the sidecar, or it stops verifying.
    - The key changes.
    - The ledger rotates.

    A keyless caller in this process gets the same answer. Proximo replaces a ledger only by a rename (a new
    inode). Another change is tampering, and `verify()` names it. This only decides if a chain needs migration."""
    with _MODE_LOCK:
        try:
            f = open(path, "rb")    # noqa: SIM115 -- closed by the with below
        except FileNotFoundError:
            _MODE_SEEN.pop(path, None)
            return frozenset()
        with f:
            st = os.fstat(f.fileno())
            def scan(start: int) -> tuple[int, frozenset[str], str | None]:
                # Cache only whole lines. Read a partial last line too, as the walk does, but do not keep it,
                # because its end is not here yet.
                f.seek(start)
                chunk = f.read(st.st_size - start)
                ends = [m.end() for m in _EOL.finditer(chunk)]
                cut = ends[-1] if ends else 0
                more = frozenset(a for raw in _EOL.split(chunk[:cut]) if (a := _line_algorithm(raw)) is not None)
                return cut, more, _line_algorithm(chunk[cut:])

            def at_line_start(n: int) -> bool:
                if n == 0:
                    return True
                f.seek(n - 1)
                return f.read(1) in (b"\n", b"\r")

            done, kinds, kept = 0, frozenset(), False
            side = _sidecar_read(path, key) if key is not None else None
            for seen in (_MODE_SEEN.get(path), side):
                try:
                    fits = seen is not None and st.st_size >= seen[1] and at_line_start(seen[1]) \
                        and seen[0] == _region_id(f, st, seen[1])
                except Exception:      # noqa: BLE001 -- a remembered point that cannot be checked is not used
                    fits = False
                if fits and seen is not None:
                    _, done, kinds = seen
                    kept = seen == side       # the sidecar says this already: nothing to rewrite
                    break
            # If a read from a remembered point fails, read again from byte 0. An example is a signed `done`
            # inside a multibyte character. The read from byte 0 then fails as a read of the whole file fails.
            try:
                cut, more, tail = scan(done)
            except Exception:          # noqa: BLE001 -- the fallback is the read of the whole file, with its error
                if not done:
                    raise
                done, kinds, kept = 0, frozenset(), False
                cut, more, tail = scan(0)
            moved = cut > 0 or not kept           # rewrite only what the sidecar does not say already
            kinds = kinds | more
            ident = _region_id(f, st, done + cut)
            _MODE_SEEN[path] = (ident, done + cut, kinds)
            if key is not None and moved:
                _sidecar_write(path, key, ident, done + cut, kinds)
        return kinds | ({tail} if tail is not None else set())


def detect_mode(path: str, key: bytes | None = None) -> str:
    """The chain mode of a ledger on disk. Use it only to decide a migration, not to verify.

    It returns one of these:
    - "empty": the file is absent or holds no entry.
    - "keyed": each entry has an HMAC key.
    - "unkeyed": no entry has one.
    - "mixed": both kinds.

    It judges the whole file, not the last row, so that the record of a rotation does not name a mixed chain
    "sha256". `verify()` uses the key of the ledger, never the `alg` of an entry.
    """
    kinds = _kinds_seen(path, key)
    if not kinds:
        return "empty"
    if kinds == {_KEY_ALG}:
        return "keyed"
    if _KEY_ALG in kinds:
        return "mixed"
    return "unkeyed"


def seam_line(path: str) -> int | None:
    """The first line whose alg differs from the alg of the first entry: where a mixed chain changed."""
    algs = _algorithms(path)
    return next((n for n, alg in algs if alg != algs[0][1]), None) if algs else None


def seal_and_rotate(log_path: str, key: bytes) -> tuple[str, str]:
    """Seal an unkeyed ledger and start a new keyed ledger in its place.

    It holds the lock `<log_path>.lock`, because the log itself is renamed. It does these things:
    - It appends a last `ledger_rotate` entry to the old log.
    - It archives the chain, unchanged, as `<log>.unkeyed-<UTCstamp>-<head8>`.
    - It starts a new keyed log. The first row of that log records `prev_log` and `prev_head`.

    If the log is not unkeyed or mixed when the lock is held (another process rotated it), it returns ("", head).
    It never deletes the old log.
    """
    lock_path = log_path + ".lock"
    # O_NOFOLLOW: if another writer plants `<log>.lock` as a symlink, the lock must not go to another path
    # and O_CREAT must not make a file there. The open then raises OSError (ELOOP).
    with open(lock_path, "a+", encoding="utf-8",
              opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW, 0o600)) as lf:
        fcntl.flock(lf.fileno(), fcntl.LOCK_EX)
        try:
            mode = detect_mode(log_path, key)
            if mode not in ("unkeyed", "mixed"):
                return "", Ledger(log_path, key=key).head()
            # A mixed chain (keyed rows, then unkeyed rows) has an unkeyed tail, so only an unkeyed seal can
            # extend it. The first row of the new log says "mixed" and names the line where the chain changed.
            seam = seam_line(log_path) if mode == "mixed" else None
            old = Ledger(log_path)  # an unkeyed writer agrees with the tail in both cases
            old._rotation_lock = False   # this run holds <log>.lock exclusive, so a shared hold would wait on it
            # No principal=: this row is not the action of a caller.
            old.record("ledger_rotate", part="ledger",
                       detail={"reason": "keyed-default upgrade", "sealed": True,
                               **({"seam_line": seam} if seam else {})})
            sealed_head = old.head()
            stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
            archive_path = f"{log_path}.unkeyed-{stamp}-{sealed_head[:8]}"
            # The process can die after the rename and before the first row below. Then the archive stays a
            # complete chain, but the new log has no prev_log and prev_head. Both logs still verify alone. The
            # next open_ledger finds an empty log and starts a new one.
            os.rename(log_path, archive_path)
            # Write the keyed first row to a temporary file, then os.replace() it into place. record() locks the
            # log inode and this function locks `.lock`, so another process can create log_path now. The replace
            # removes that file. Without it, the first row could follow an unkeyed entry and verify() would
            # fail from then on. A flock cannot help, because it binds to the inode, not to the path.
            fd, tmp = tempfile.mkstemp(dir=os.path.dirname(log_path) or ".", prefix=".audit-new-")
            os.close(fd)
            # No principal=: this row is not the action of a caller.
            genesis = Ledger(tmp, key=key)
            genesis._rotation_lock = False   # no other process knows this path, and a hold would leave <tmp>.lock
            genesis.record(
                "ledger_rotate", part="ledger",
                detail={"prev_log": os.path.basename(archive_path),
                        "prev_head": sealed_head, "prev_alg": mode if seam else "sha256",
                        **({"seam_line": seam} if seam else {})})
            os.replace(tmp, log_path)
            return archive_path, sealed_head
        finally:
            fcntl.flock(lf.fileno(), fcntl.LOCK_UN)


@dataclass(frozen=True)
class LedgerVerification:
    ok: bool
    entries: int
    broken_at: int | None = None  # the line number of the first bad entry, from 1
    reason: str | None = None
    # Only `verify_chain` sets this: (alg, rows) runs in file order, to show where a mixed chain changed.
    segments: tuple[tuple[str, int], ...] = ()
    head: str | None = None


class Ledger:
    """The append-only ledger in JSON lines, with a hash chain and a file lock.

    Pass `key` (bytes) to use HMAC-SHA256 in place of SHA-256. `open_ledger` always passes one. A log file is
    all keyed or all unkeyed for its whole life. The module docstring says why.
    """

    def __init__(self, path: str, *, key: bytes | None = None):
        self.path = path
        self.key = key
        #: `record` calls this with the ledger after each row, outside the lock. `open_ledger` sets the hook of
        #: the off-box anchor on the instance ledger only. A failure of the hook never fails a write.
        self.after_write: Callable[[Ledger], None] | None = None
        #: Hold `<log>.lock` shared while writing a row (`_hold_rotation`). False only for the writers that
        #: `seal_and_rotate` makes while it holds that lock exclusive.
        self._rotation_lock = True
        self._refuse_if_symlinked_dir()
        directory = os.path.dirname(path)
        if directory:
            os.makedirs(directory, exist_ok=True)

    def _refuse_if_symlinked_dir(self) -> None:
        # A symlinked ledger directory redirects each read and write to a path that an attacker chooses.
        # The O_NOFOLLOW of the append cannot find a symlinked parent, so refuse here, as
        # `gates._rate_reserve` does. Each record(), head() and verify() call checks again, because a person
        # can swap the directory while a long-lived ledger object exists.
        directory = os.path.dirname(self.path)
        if directory and os.path.islink(directory):
            raise OSError(f"refusing to use a symlinked directory of the ledger: {directory!r}")

    @property
    def keyed(self) -> bool:
        return self.key is not None

    @staticmethod
    def _last_entry(f) -> tuple[str, str | None]:
        """(head hash, alg of the last entry). `alg` is None for an unkeyed row and "" for an empty file.
        So a caller can tell "nothing to agree with" from "an unkeyed chain"."""
        # Read from the end, so that a receipt does not parse each row. The first entry found on the way back
        # is the last entry. Lines end as in a text read. A line longer than a block, or junk at the tail,
        # makes the read go further back, to byte 0 if necessary.
        # Split each byte only once: keep the blocks of a line that is not whole, and join them when its start
        # is found. A join and split for each block is quadratic on a long tail, under the exclusive lock.
        fd = f.fileno()
        pos, carry = os.fstat(fd).st_size, []        # carry: the blocks of the line above, latest first
        while True:
            start = max(0, pos - _TAIL_BLOCK)
            pieces = _EOL.split(os.pread(fd, pos - start, start))
            if len(pieces) == 1 and start:
                carry.append(pieces[0])                 # no line end in this block: the line goes on back
                pos = start
                continue
            pieces[-1] += b"".join(reversed(carry))
            carry = [pieces.pop(0)] if start else []     # the first piece may begin in the block before
            for raw in reversed(pieces):
                hit = Ledger._entry_of(raw)
                if hit is not None:
                    return hit
            if not start:
                return GENESIS_HASH, ""
            pos = start

    @staticmethod
    def _entry_of(raw: bytes) -> tuple[str, str | None] | None:
        """(entry_hash, alg) if one raw line is an entry that the chain extends, else None."""
        # A tail that no writer finished is junk and must not raise: a write cut inside a character, a row
        # nested past the recursion limit, or an int past the digit limit. Otherwise one torn row stops each
        # later row. `verify()` reads all three as a broken row too (`_read_rows`, `_parse_row`).
        line = raw.decode("utf-8", errors="surrogateescape").strip()
        if not line:
            return None
        try:
            entry = _parse_row(line)
        except json.JSONDecodeError:
            return None
        # A line that is valid JSON but not a dict (int, list, str) raises TypeError on the subscript below.
        # So check the type, as `verify()` does. A corrupt tail must not crash record() during a change.
        # The entry_hash must be an ASCII str, because _hash() encodes it as ASCII. A planted
        # {"entry_hash": 123}, "é"*64 or a byte that is not UTF-8 would stop each later record().
        if isinstance(entry, dict) and isinstance(entry.get("entry_hash"), str) and entry["entry_hash"].isascii():
            return entry["entry_hash"], entry.get("alg")
        return None

    @classmethod
    def _last_hash(cls, f) -> str:
        return cls._last_entry(f)[0]

    def record(self, action: str, *, path: str | None = None, part: str | None = None, change: bool = False,
               method: str | None = None, published_path: str | None = None,
               outcome: str = "ok", detail: dict[str, Any] | None = None,
               site: str | None = None, remote: str | None = None,
               principal: dict[str, Any] | None = None,
               last: bool = False, session: str | None = None, wait: float | None = None) -> dict[str, Any]:
        """Append one row. Give exactly one of these:
        - `path`, for a row about a call.
        - `part`, for a row about a part of Proximo.

        `method` and `published_path` are those of the call, as the API document of Proxmox writes the path.
        `site` and `remote` name the remote that a call ran on.
        `last` marks the `door_end` of a door. After it, Proximo writes no row of that session (`_ENDED`).
        The session is that of this context (`open_session`), or `session` from a thread that does not have it.

        `wait` is how long the row waits for the seal lock before a refusal. None means `ROTATION_WAIT_SECONDS`.
        Each engine row and each caller that gates an act use it. A writer whose failure never fails the call
        passes `BEST_EFFORT_WAIT_SECONDS`."""
        session = session if session is not None else _SESSION.get()
        if last and session is None:
            raise ValueError("a last row ends a door's session, and there is no session here to end")
        self._refuse_if_symlinked_dir()
        if (path is None) == (part is None):
            raise ValueError("a row is about a path or about a part of Proximo: give exactly one")
        body = {
            "ts": datetime.now(UTC).isoformat(),
            "action": action,
            **({"path": clean(path)} if path is not None else {"part": clean(str(part))}),
            "change": change,
            "outcome": outcome,
            "detail": detail or {},
        }
        if method is not None:
            body["method"] = clean(method)
        if published_path is not None:
            body["published_path"] = clean(published_path)
        # The remote that the call ran on. A row about a part of Proximo has none. The hash covers
        # each field that is not a chain field, so it covers these two.
        if site is not None:
            body["site"] = clean(site)
        if remote is not None:
            body["remote"] = clean(remote)
        # The principal says who asked and through which door. It is absent if no door runs and no caller
        # has a name. Without an `id`, the principal names only the door: it has no `id` and no `via`, so no
        # reader takes an empty name for a caller.
        if principal is not None and not principal.get("id"):
            if principal.get("door"):
                body["principal"] = {"door": str(principal["door"])}
        elif principal is not None:
            body["principal"] = {
                "id": clean(str(principal.get("id", ""))),
                "via": str(principal.get("via", "")),
                **({"door": str(principal["door"])} if principal.get("door") else {}),   # no door ran it: no key
            }
        # Refuse NaN and Infinity here: they are not RFC 8259 JSON, and strict parsers (Go, Rust, jq) cannot
        # read them. `verify()` still accepts an entry that already has them.
        try:
            json.dumps(body, allow_nan=False)
        except ValueError as e:
            raise ValueError(f"the detail of a ledger row must be JSON-finite (no NaN/Infinity): {e}") from e
        # `_append` holds an exclusive lock from the read of the head to the append, so writers keep the chain.
        # It creates the file for the owner only, because entries hold commands and SQL. An existing file keeps
        # its mode. O_NOFOLLOW: if the ledger path is a symlink, the open raises OSError (ELOOP), so that
        # no append goes to a path that another writer chooses.
        rotation = self._hold_rotation(wait)
        try:
            entry = self._append(body, session, last)
        finally:
            if rotation is not None:
                os.close(rotation)               # releases the shared lock
        if self.after_write is not None:
            try:
                self.after_write(self)
            except Exception:  # noqa: BLE001, S110 -- a publish failure never fails the call that wrote the row
                pass
        return entry

    def _hold_rotation(self, wait: float | None = None) -> int | None:
        """Take a shared lock on `<log>.lock`. `seal_and_rotate` takes it exclusive for its whole run.

        The row lock binds to the inode of the log, and a seal moves that inode away and puts a new file at
        the path. Without this lock, a writer that opens the path during a seal writes its row to a file that
        the seal replaces. The row is then lost, and both chains still verify. Thus each writer takes this lock
        before it opens the log.

        If the lock cannot be opened, the writer writes the row without it. The causes are these:
        - The process cannot write the directory.
        - A link or a directory is at its name.
        - Another user made the lock.

        A seal by this user fails on the same name, so it cannot race. A seal that another user (root, by hand)
        runs while doors write is the one case that this lock does not cover.

        If another process holds the lock exclusive, the row waits up to `ROTATION_WAIT_SECONDS`, then raises a
        ProximoError that names the lock. It does not write the row without the lock. To plant such a lock, a
        person needs write access to the ledger directory.

        When root writes a row (`sudo proximo-shell doctor`), it gives the lock to the owner of the log.
        A root lock of mode 0600 makes the next seal of the service user raise PermissionError."""
        if not self._rotation_lock:
            return None
        try:
            fd = os.open(self.path + ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        except OSError:
            return None
        try:
            if os.geteuid() == 0:
                try:
                    log, lock = os.stat(self.path), os.fstat(fd)
                    # Only a regular file with one link is a lock. O_NOFOLLOW stops a symlink, not a hard link
                    # or a planted file, and root must not change the owner of such a file.
                    if (stat.S_ISREG(lock.st_mode) and lock.st_nlink == 1
                            and (lock.st_uid, lock.st_gid) != (log.st_uid, log.st_gid)):
                        os.fchown(fd, log.st_uid, log.st_gid)
                except OSError:
                    pass        # there is no log yet (root makes it too), or chown is not possible here
            bound = ROTATION_WAIT_SECONDS if wait is None else wait
            deadline = time.monotonic() + bound
            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic() >= deadline:
                        raise ProximoError(
                            f"the ledger's lock {self.path}.lock has been held for {bound:g}s: "
                            "a seal or another holder has it, and a row written without the hold could be lost, "
                            "so none is written; wait for the seal to end, or stop the holder") from None
                    time.sleep(_ROTATION_POLL_SECONDS)
        except BaseException:
            os.close(fd)
            raise
        return fd

    def _append(self, body: dict[str, Any], session: str | None, last: bool) -> dict[str, Any]:
        with open(self.path, "a+", encoding="utf-8",
                  opener=lambda p, flags: os.open(p, flags | os.O_NOFOLLOW, 0o600)) as f:
            fcntl.flock(f.fileno(), fcntl.LOCK_EX)
            try:
                if session is not None and session in _ENDED:
                    raise ProximoError("this door's session has ended (its door_end is written); no row is "
                                       "written after it")
                f.seek(0)
                prev, last_alg = self._last_entry(f)
                # Under the lock of the append, refuse a writer whose algorithm differs from that of the last
                # row. Otherwise a bare `Ledger(path)` could append unkeyed rows to a keyed chain.
                # Only `open_ledger` migrates a chain.
                if last_alg != "" and (last_alg == _KEY_ALG) != (self.key is not None):
                    raise ValueError(
                        f"refusing to append {'an unkeyed' if self.key is None else 'a keyed'} entry "
                        f"to {'a keyed' if last_alg == _KEY_ALG else 'an unkeyed'} chain at {self.path}: "
                        "open the ledger through open_ledger(), which migrates a chain instead of "
                        "corrupting it"
                    )
                entry = {**body, "prev_hash": prev, "entry_hash": _hash(body, prev, self.key)}
                if self.key is not None:
                    entry["alg"] = _KEY_ALG
                # If a crash left the last line without an end, start a new line. Otherwise two JSON objects
                # share one line, and the walk reads it as one line that does not parse. os.pread checks the
                # last byte without a text decode or a seek.
                size = os.fstat(f.fileno()).st_size
                if size and os.pread(f.fileno(), 1, size - 1) != b"\n":
                    f.write("\n")
                f.write(_json_text(entry, separators=(",", ":")) + "\n")
                f.flush()
                os.fsync(f.fileno())
                if last and session is not None:
                    with _ENDED_LOCK:
                        _ENDED.add(session)
            finally:
                fcntl.flock(f.fileno(), fcntl.LOCK_UN)
        return entry

    def head(self) -> str:
        """The latest entry_hash (GENESIS if empty). Pin it off-box to find tampering at the tail."""
        self._refuse_if_symlinked_dir()
        if not os.path.exists(self.path):
            return GENESIS_HASH
        with open(self.path, encoding="utf-8") as f:
            return self._last_hash(f)

    def verify(self, expected_head: str | None = None, pinned_row: str | None = None) -> LedgerVerification:
        """Walk the chain and report the first break.

        It finds an interior change, insert, removal or move. A keyed ledger also finds a downgrade
        (a keyed entry rewritten without the HMAC), because the key of the ledger decides the algorithm.

        To find a cut tail, a forged append or a replaced file, pass `expected_head`, the head() value that
        you pinned off-box. It fails if the last hash of the chain differs.
        `pinned_row` is weaker: a row hash that the chain must still hold. Later rows pass, and a cut below it
        or a replaced file fails. A row forged after it passes.
        """
        self._refuse_if_symlinked_dir()
        lines = _read_rows(self.path) if os.path.exists(self.path) else []
        return verify_lines(lines, self.key, expected_head, pinned_row)


def _rows_of(text: str) -> list[str]:
    r"""The rows of the file, split on `\n` only, as the writer joins them. `str.splitlines` also splits on
    U+2028, U+2029 and U+0085, which `json.dumps(ensure_ascii=False)` keeps raw inside a string. One real row
    would become two parts that do not parse, and a clean ledger would read as tampered."""
    return text.split("\n")


#: The writer cannot make this row: it holds bytes that are not UTF-8 (`surrogateescape` reads them as surrogates).
#: The writer does make an escaped lone surrogate (`\\ud800`), and it hashes as any other value.
UNENCODABLE = "row holds bytes that are not UTF-8"


def _read_rows(path: str) -> list[str]:
    """The rows of the file as the writer joined them, for each check that gives a verdict.
    Text mode reads a lone `\r` as a row break that the writer never wrote, so a check could disagree with
    a checker that splits on `\n`. With `surrogateescape`, a byte that is not UTF-8 breaks one row and does not
    crash the whole check."""
    with open(path, "rb") as f:
        return _rows_of(f.read().decode("utf-8", errors="surrogateescape"))


def _parse_row(raw: str) -> Any:
    """json.loads, but each error from a planted row raises JSONDecodeError: a 5,000 digit int (ValueError)
    or deep nesting (RecursionError) must not crash proximo_ledger_verify."""
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        raise json.JSONDecodeError("unparseable", raw, 0) from None


def verify_lines(lines: list[str], key: bytes | None, expected_head: str | None = None,
                 pinned_row: str | None = None) -> LedgerVerification:
    """`Ledger.verify` on lines that the caller read. Thus a restore verifies, finds and pairs on one
    read of a writable file. With three reads, a swap between them can send a forged capture to Proxmox."""
    prev = GENESIS_HASH
    count = 0
    sealed_seen = False
    held = pinned_row is None or pinned_row == GENESIS_HASH
    for lineno, raw in enumerate(lines, start=1):
        raw = raw.strip()
        if not raw:
            continue
        if sealed_seen:
            # A seal (ledger_rotate with sealed: true) is the last entry. An entry after it is a write to a
            # sealed log, for example through a file descriptor that stayed open across the rotation.
            return LedgerVerification(False, count, lineno, "entry recorded after ledger seal")
        try:
            entry = _parse_row(raw)
        except json.JSONDecodeError:
            return LedgerVerification(False, count, lineno, "unparseable line")
        if not isinstance(entry, dict):
            return LedgerVerification(False, count, lineno, "non-object line")
        if entry.get("prev_hash") != prev:
            return LedgerVerification(False, count, lineno,
                                      "prev_hash mismatch (entry inserted, removed, or reordered)")
        body = {k: v for k, v in entry.items() if k not in _CHAIN_FIELDS}
        entry_alg = entry.get("alg")
        if key is not None:
            # Each entry of a keyed ledger is keyed. Refuse another entry as a downgrade, so that the `alg`
            # that an attacker controls does not choose the algorithm.
            if entry_alg != _KEY_ALG:
                return LedgerVerification(False, count, lineno,
                                          "expected an HMAC-keyed entry but found none (possible downgrade)")
            if _SURROGATE.search(raw):
                return LedgerVerification(False, count, lineno, UNENCODABLE)
            expected = _hash(body, prev, key)
        else:
            # An unkeyed ledger cannot verify a keyed entry without the key, so say so.
            if entry_alg == _KEY_ALG:
                return LedgerVerification(False, count, lineno, "chain is HMAC-keyed but verify() has no key")
            if entry_alg is not None:
                return LedgerVerification(False, count, lineno, f"unknown chain alg {entry_alg!r}")
            if _SURROGATE.search(raw):
                return LedgerVerification(False, count, lineno, UNENCODABLE)
            expected = _hash(body, prev, None)
        found_hash = entry.get("entry_hash")
        if not isinstance(found_hash, str):
            # compare_digest raises on a non-str entry_hash (42, a list, a dict). Report it as tampering, so
            # that a writer cannot stop verify().
            return LedgerVerification(False, count, lineno, "entry_hash missing or not a string")
        if not found_hash.isascii():
            # compare_digest raises TypeError on a non-ASCII str, and the writer writes only hex.
            return LedgerVerification(False, count, lineno, "entry_hash mismatch (entry altered)")
        if not hmac.compare_digest(expected, found_hash):
            return LedgerVerification(False, count, lineno, "entry_hash mismatch (entry altered)")
        prev = entry["entry_hash"]
        held = held or prev == pinned_row
        count += 1
        detail = entry.get("detail")
        if action_of(entry) == "ledger_rotate" and isinstance(detail, dict) and detail.get("sealed") is True:
            sealed_seen = True
    # A walk cannot see a cut tail, a forged append or a wiped file. Only a pin off-box can.
    if expected_head is not None and prev != expected_head:
        return LedgerVerification(False, count, None, "head mismatch (tail truncated/appended or file replaced)")
    if not held:
        return LedgerVerification(False, count, None,
                                  "pinned row not in the chain (truncated below the pin, or the file replaced)")
    return LedgerVerification(ok=True, entries=count)


@dataclass(frozen=True)
class LedgerConfig:
    """The two settings of the instance ledger. It needs nothing of a product.

    `open_ledger` reads only these attributes, so each config that has them opens the same ledger in the same
    way. A shell door on a box with no PVE settings still opens its ledger.
    """

    ledger_log_path: str = settings.LEDGER_DEFAULT
    ledger_key_path: str | None = None

    @classmethod
    def from_environment(cls) -> LedgerConfig:
        refuse_old_names()
        return cls(
            ledger_log_path=os.environ.get("PROXIMO_LEDGER_LOG", settings.LEDGER_DEFAULT),
            ledger_key_path=os.environ.get("PROXIMO_LEDGER_KEY_PATH") or None,
        )


def ledger_key(config: Any) -> bytes | None:
    """The key that signs the ledger at `config`. It reads the key and never creates one (`open_ledger` does that).
    None if the key file does not exist. A ledger that has rows and no key cannot be verified."""
    key_path = os.path.expanduser(
        config.ledger_key_path or os.path.join(os.path.dirname(config.ledger_log_path) or ".", "audit.key"))
    if not os.path.exists(key_path):
        return None
    with open(key_path, encoding="utf-8") as f:
        return bytes.fromhex(f.read().strip())


def read_log(log_path: str) -> list[str]:
    """The lines of the live log, read once. A missing log raises, because "no ledger" does not mean that
    nothing happened."""
    if not os.path.exists(log_path):
        raise ProximoError(f"no ledger at {log_path}; nothing can be found on it")
    return _read_rows(log_path)


def parse_lines(lines: list[str]) -> list[dict]:
    """The rows in `lines`, in order. It skips a line that is not JSON, because `verify_lines` judges
    integrity."""
    out: list[dict] = []
    for raw in lines:
        raw = raw.strip()
        if not raw:
            continue
        try:
            entry = _parse_row(raw)
        except json.JSONDecodeError:
            continue
        if isinstance(entry, dict):
            out.append(entry)
    return out


def find_entry(entries: list[dict], ref: str, log_path: str) -> dict:
    """The one entry whose hash starts with `ref` (8 to 64 hex characters), as recorded. A change returns the
    first 12 characters as `undo.id`, and `read_entries` prints them. If two rows share a prefix, this function
    refuses and asks for more characters. It never picks the newer row."""
    if not re.fullmatch(r"[0-9a-f]{8,64}", ref or ""):
        raise ProximoError(f"a receipt id is at least 8 hex characters of the row's hash, not {echo.said(ref)}")
    found = [e for e in entries if str(e.get("entry_hash", "")).startswith(ref)]
    if not found:
        raise ProximoError(f"no capture {ref}: not in the live log at {log_path}; sealed archives beside it "
                           f"are not searched")
    if len(found) > 1:
        raise ProximoError(f"{ref} names {len(found)} receipts; give more characters of the id")
    return found[0]


def executing_for(entries: list[dict], capture: dict) -> dict | None:
    """The detail of the `executing` row for `capture`: the row whose preview names the id of the capture
    (`undo.id`). None if the process died between the two rows. Pairing by intent would mix two equal calls
    that run at the same time on one path. Its `args` name what the captured change sent, which is what a
    restore can remove again."""
    ref = str(capture.get("entry_hash", ""))[:12]
    for entry in entries:
        d = entry.get("detail") or {}
        if entry.get("outcome") == EXECUTING and ((d.get("undo") or {}).get("id") == ref):
            return d
    return None


def verify_chain(path: str, key: bytes | None) -> LedgerVerification:
    """Walk a chain row by row, each with the algorithm that the row declares. For archives.

    `Ledger.verify` checks the live log and needs one algorithm: on a live keyed chain, an unkeyed row is
    a downgrade. An archive can be one chain with keyed rows and unkeyed rows. A keyed row with no key, or an
    unknown algorithm, breaks the walk at that row. The result names the segments in file order, so a reader
    sees where the algorithm changed.
    """
    prev, count, segments, sealed_seen = GENESIS_HASH, 0, [], False
    if not os.path.exists(path):
        return LedgerVerification(False, 0, None, "no such file")
    for lineno, raw in enumerate(_read_rows(path), start=1):  # split as the writer joined it
        raw = raw.strip()
        if not raw:
            continue
        if sealed_seen:
            # The seal is the last entry, here as in verify(): a valid row after `ledger_rotate` with
            # sealed: true must fail.
            return LedgerVerification(False, count, lineno, "entry recorded after ledger seal",
                                      tuple(segments))
        try:
            entry = _parse_row(raw)
        except json.JSONDecodeError:
            return LedgerVerification(False, count, lineno, "unparseable line", tuple(segments))
        if not isinstance(entry, dict):
            return LedgerVerification(False, count, lineno, "non-object line", tuple(segments))
        if entry.get("prev_hash") != prev:
            return LedgerVerification(False, count, lineno,
                                      "prev_hash mismatch (entry inserted, removed, or reordered)",
                                      tuple(segments))
        alg = entry.get("alg") or "sha256"
        if alg == _KEY_ALG and key is None:
            return LedgerVerification(False, count, lineno,
                                      "keyed entry but no key was given to verify it", tuple(segments))
        if alg not in (_KEY_ALG, "sha256"):
            return LedgerVerification(False, count, lineno, f"unknown chain alg {alg!r}", tuple(segments))
        body = {k: v for k, v in entry.items() if k not in _CHAIN_FIELDS}
        if _SURROGATE.search(raw):
            return LedgerVerification(False, count, lineno, UNENCODABLE, tuple(segments))
        expected = _hash(body, prev, key if alg == _KEY_ALG else None)
        found = entry.get("entry_hash")
        if not isinstance(found, str) or not found.isascii() or not hmac.compare_digest(expected, found):
            return LedgerVerification(False, count, lineno, "entry_hash mismatch (entry altered)",
                                      tuple(segments))
        prev = found
        count += 1
        detail = entry.get("detail")
        if action_of(entry) == "ledger_rotate" and isinstance(detail, dict) \
                and detail.get("sealed") is True:
            sealed_seen = True
        if segments and segments[-1][0] == alg:
            segments[-1] = (alg, segments[-1][1] + 1)
        else:
            segments.append((alg, 1))
    return LedgerVerification(True, count, None, None, tuple(segments), prev)


# --- Crash forensics: which changes ran when the process stopped. ---
# A change records an `executing` entry before the call and a final entry after it. Both have the same
# `intent`. Thus an `executing` entry with no final entry shows a change that was in progress.
# These functions read parsed entries and never touch the ledger, so they work on an export, a copy or a live
# log. The order of the entries matters, so a second attempt of one intent opens a new interval.
EXECUTING = "executing"


def in_flight(entries: list[dict]) -> list[dict]:
    """The `executing` entries with no final entry for the same intent, oldest first. Such a call has no outcome
    row: a door died during the call, or the call runs now. An error row for a request that got no status back
    (`delivery: unknown`) closes it: the call ended, and `not_known` reports it.

    It skips an entry with no `intent` in its detail, so that it does not report a crash that did not happen.

    Two equal calls that run at the same time share one intent. Thus each intent has a stack: each final entry
    closes the newest open `executing` entry of that intent, and N entries minus M final entries stay open.
    """
    open_by_intent: dict[str, list[tuple[int, dict]]] = {}
    for i, entry in enumerate(entries):
        intent = (entry.get("detail") or {}).get("intent")
        if not intent:
            continue
        if entry.get("outcome") == EXECUTING:
            open_by_intent.setdefault(intent, []).append((i, entry))
        elif action_of(entry) in ("undo_point", "task"):
            # These rows do not close an `executing` row. The UNDO capture comes before its own `executing`
            # row, and the receipt of the wait comes after `submitted` closed it.
            continue
        else:
            stack = open_by_intent.get(intent)
            if stack:
                stack.pop()  # a final entry closes the newest open `executing` entry of this intent
    still_open = [pair for stack in open_by_intent.values() for pair in stack]
    still_open.sort(key=lambda p: p[0])  # oldest first, by position in the chain
    return [entry for _, entry in still_open]


def not_known(entries: list[dict]) -> list[dict]:
    """The confirmed calls whose request got no status back (an error row with `delivery: unknown`), oldest
    first. Each has `intent`, `method`, `published_path`, `path` and `ts`. Each call ended, and nobody knows
    if the vendor took it, so a person reads its path."""
    lost = [e for e in entries if action_of(e) == "error"
            and (e.get("detail") or {}).get("delivery") == "unknown" and (e.get("detail") or {}).get("intent")]
    return [{"intent": e["detail"]["intent"], "method": published(e)[0], "published_path": published(e)[1],
             "path": subject(e)[0], "ts": e.get("ts")} for e in lost]


_SKIPPED_LINES_CAP = 100      # the number of skipped line numbers that an answer names


def read_entries(limit: int = 20, path: str | None = None, part: str | None = None,
                 action: str | None = None, principal: str | None = None, changes_only: bool = False,
                 file: str | None = None) -> dict:
    """Read the ledger: who did what, when, and to what. The newest row is first.

    - `path` keeps the rows of one API path.
    - `part` keeps the rows of one part of Proximo.
    - `file` is the ledger file to read. The default is the file that this Proximo writes.

    Each row in the answer has `path` or `part`, also a row from before those fields (`subject`). `part` and
    `action` are names that Proximo writes now. Each also keeps the rows from before with the old name
    (`subject` for a part, `action_of` for an action).

    The answer states its limits:
    - `matched` counts the entries that pass the filters, and `total` counts the whole ledger.
    - `truncated` says that `limit` cut rows.
    - A row with no caller shows only the door (`{"door": ...}`), or `null` with no door, and a note.
      The note does not say that nobody was responsible.

    A missing ledger raises, because "no ledger here" does not mean that nothing happened.
    """
    refuse_old_names()
    log_path = file or os.environ.get("PROXIMO_LEDGER_LOG", settings.LEDGER_DEFAULT)
    if not os.path.exists(log_path):
        raise ProximoError(
            f"no ledger at {log_path}. This is not a statement that nothing has happened; "
            "it is the absence of a log. Check PROXIMO_LEDGER_LOG points where the server writes.")
    if action is not None and action_of({"action": action}) != action:
        # Refuse the old name: a result with no rows would read as "this did not occur".
        raise ProximoError(f"`{echo.plain(action)}` is the old name of an action. "
                           f"The name is now `{action_of({'action': action})}`.")
    if part is not None and _old_part(part) != part:
        raise ProximoError(f"`{echo.plain(part)}` is the old name of a part. "
                           f"The name is now `{echo.plain(_old_part(part))}`.")
    rows: list[dict] = []
    total = 0
    not_entries: list[int] = []     # line numbers of rows that are JSON but no entry
    with open(log_path, encoding="utf-8") as f:   # bytes that are not text raise, because the chain does not hold
        for lineno, raw in enumerate(f, start=1):
            raw = raw.strip()
            if not raw:
                continue
            try:
                entry = json.loads(raw)
            except json.JSONDecodeError:
                continue          # verify() judges integrity, and this function only reads
            except RecursionError:
                # A row nested past the limit raises ValueError, as a 5,000-digit int does.
                raise ValueError("a row is nested too deep to read") from None
            if not isinstance(entry, dict):
                not_entries.append(lineno)    # JSON but no entry: the answer names it and does not return it
                continue
            total += 1
            row_path, row_part = subject(entry)
            if path and path != row_path:
                continue
            if part and part != row_part:
                continue
            if action and action != action_of(entry):
                continue
            if changes_only and not changes(entry):
                continue
            who = asked_by(entry)
            if principal and (who or {}).get("id") != principal:
                continue
            row = {"ts": entry.get("ts"), "id": str(entry.get("entry_hash") or "")[:12],
                   "action": action_of(entry),
                   **({"path": row_path} if row_path is not None else {"part": row_part}),
                   "change": changes(entry), "outcome": entry.get("outcome"),
                   "principal": who}
            row.update(ran_on(entry))
            if not (who or {}).get("id"):
                # A row of a door has `principal: {"door": ...}` and no caller. The note says "caller", not
                # "no principal", beside a `principal` key.
                row["note"] = ("no caller recorded on this entry: the ledger did not "
                               "capture a caller identity here, which is not a claim that "
                               "nobody was responsible")
            rows.append(row)
    rows.reverse()
    out = {"source": "ledger", "file": log_path, "total": total, "matched": len(rows),
           "truncated": len(rows) > limit, "entries": rows[:limit],
           "note": "matched counts entries passing the filters; total counts the whole ledger. "
                   "This reads the chain and does not verify it: call proximo_ledger_verify for that."}
    if not_entries:
        # The answer has this key only if a row was skipped, so other answers stay the same.
        out["skipped"] = {"count": len(not_entries), "lines": not_entries[:_SKIPPED_LINES_CAP]}   # not in total
        if len(not_entries) > _SKIPPED_LINES_CAP:
            out["skipped"]["lines_cut_at"] = _SKIPPED_LINES_CAP     # only if the list was cut
    return out
