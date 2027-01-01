"""The anchor: the head of the ledger, kept in a file that this box cannot write over, and read back.

The hash chain of the ledger finds a row that someone edited, added, moved or removed inside it. It does not
find a cut tail, because the rows that stay are a sound chain. Only a head that the writer cannot reach shows
that. `proximo_ledger_verify(expected_head=...)` takes a head that a person copied. The anchor makes the copy.
It is off until the operator sets it. After that, a pin that is absent, unreachable or not held by the chain
reads as refused. A stale pin is a flag.

    PROXIMO_LEDGER_ANCHOR_SINK       file | none (not set is none)
    PROXIMO_LEDGER_ANCHOR_FILE_PATH  an absolute path that the operator keeps out of the agent's reach
    PROXIMO_LEDGER_ANCHOR_INTERVAL   seconds between two writes of the pin, 60 if not set
    PROXIMO_LEDGER_ANCHOR_REARM      1 lets one write go to an empty path of a ledger that had a pin

A write of the pin happens after a row of the ledger, at most one time in an interval. A small file beside the
ledger holds the time of the last try, so a short process does not read the pin on each call. The age of the
pin keeps the interval between hosts. With interval 0, each row writes the pin and reads the whole chain: use
it for a small ledger. A failed write of the pin never fails the call that wrote the row.
`proximo_ledger_verify` and the doctor read the pin themselves and say its state.

A pin moves only forward, on a chain that still holds it. If each write moved the pin, an attacker could cut
the tail, wait for one honest row and get a pin on the cut chain. So a write first reads the pin and checks the
whole chain. It writes only if the chain is sound, holds the row of the pin and has more rows than the pin
says. If the chain is not sound or does not hold the row of the pin, the state is `diverged`. A lost pin is
the same threat. The first write puts a `ledger_anchor` row in the ledger. A ledger with that row does not
write to an empty path until the operator sets PROXIMO_LEDGER_ANCHOR_REARM=1.

The chain must hold the row of the pin, so a cut below that row, a wipe and a replaced file fail. The chain
of the rows after it is checked, but no pin covers them: `unwatched_rows` is their number, and `tail_verified`
is true only if the pin is the last row. The path must be harder to change than this box. Proximo cannot prove that.

No answer has a path in it. An error is a fixed phrase that names a variable, never its value.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from typing import Any

from proximo.core import ledger as ledger_mod
from proximo.core.ledger import (
    GENESIS_HASH,
    Ledger,
    action_of,
    ledger_key,
    looks_like_head,
    parse_lines,
    read_log,
    refuse_old_names,
    verify_lines,
)
from proximo.errors import ProximoError
from proximo.secret_file import safe_text

ENV_SINK = "PROXIMO_LEDGER_ANCHOR_SINK"
ENV_FILE = "PROXIMO_LEDGER_ANCHOR_FILE_PATH"
ENV_INTERVAL = "PROXIMO_LEDGER_ANCHOR_INTERVAL"
ENV_REARM = "PROXIMO_LEDGER_ANCHOR_REARM"
ANCHOR_ACTION = "ledger_anchor"

DEFAULT_INTERVAL = 60
#: A pin that is not the head of the chain and is older than this number of intervals (with a minimum) is stale:
#: nothing published it, or nothing could.
STALE_INTERVALS, STALE_FLOOR = 10, 600
#: A pin is one small JSON object. A larger file is not a pin.
_MAX_PIN_BYTES = 4096
#: The clock, so that a test can replace it.
_clock = time.time
_publishing = False


class AnchorError(Exception):
    """Proximo could not write or read the sink. The text is a fixed phrase with no path, URL or secret, and
    never the text of the system error."""


def _validate(raw: bytes) -> dict[str, Any]:
    """The bytes of the file as a pin, or AnchorError."""
    if len(raw) > _MAX_PIN_BYTES:
        raise AnchorError("the sink holds something larger than a pin")
    try:
        pin = json.loads(raw)
        head, at, entries = pin["head"], pin["at"], pin["entries"]
    except (ValueError, KeyError, TypeError, RecursionError):
        raise AnchorError("the sink's pin is corrupt or incomplete") from None
    if not isinstance(head, str) or not looks_like_head(head) or head == GENESIS_HASH:
        raise AnchorError("the sink's pin holds a malformed head")
    if (type(at) is not int or type(entries) is not int or entries < 1 or at < 0):
        raise AnchorError("the sink's pin holds a malformed field")
    return {"head": head, "at": at, "entries": entries}


class FileSink:
    """The file of the pin. Proximo replaces it whole, so a reader never sees half a pin."""

    def __init__(self, path: str):
        self._path = os.path.expanduser(path)

    def fetch(self) -> dict[str, Any] | None:
        directory = os.path.dirname(self._path) or "."
        if not os.path.isdir(directory):
            raise AnchorError("the file sink's directory is not there")
        try:
            with open(self._path, "rb") as f:
                raw = f.read(_MAX_PIN_BYTES + 1)
        except FileNotFoundError:
            return None
        except OSError as exc:
            raise AnchorError(f"the file sink cannot be read ({type(exc).__name__})") from None
        return _validate(raw)

    def publish(self, pin: dict[str, Any]) -> None:
        directory = os.path.dirname(self._path) or "."
        tmp: str | None = None
        try:
            fd, tmp = tempfile.mkstemp(dir=directory, prefix=".proximo-anchor-")   # 0600
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(pin, f, separators=(",", ":"))
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self._path)
            tmp = None
            dfd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dfd)          # the rename must survive a crash
            finally:
                os.close(dfd)
        except OSError as exc:
            raise AnchorError(f"the file sink cannot be written ({type(exc).__name__})") from None
        finally:
            if tmp is not None:
                try:
                    os.unlink(tmp)
                except OSError:
                    pass


class Anchor:
    """A configured anchor: a sink and an interval, or `problem` with the reason why Proximo cannot build it.
    Then each verify refuses, because a set switch that Proximo cannot obey proves nothing."""

    def __init__(self, sink: FileSink | None, interval: int, identity: str, problem: str | None = None):
        self.sink, self.interval, self.identity, self.problem = sink, interval, identity, problem

    @property
    def stale_after(self) -> int:
        return max(STALE_INTERVALS * self.interval, STALE_FLOOR)

    # -- publish -----------------------------------------------------------------------------

    def after_write(self, ledger: Ledger) -> None:
        """Run after a ledger write. It never raises: a failure shows later as the state of the anchor."""
        if self.sink is None:
            return
        try:
            self._publish_if_due(self.sink, ledger)
        except Exception:  # noqa: BLE001, S110 -- the anchor must not fail the write; verify and doctor read the sink
            pass

    def _publish_if_due(self, sink: FileSink, ledger: Ledger) -> None:
        global _publishing  # noqa: PLW0603 -- the row that this writes must not publish again
        if _publishing:
            return
        now = _clock()
        if self.interval > 0:
            last = _read_state(ledger.path, self.identity)
            if last is not None and 0 <= now - last < self.interval:
                return                               # inside the interval: do not read the pin
            _write_state(ledger.path, self.identity, now)
        pin = sink.fetch()
        if pin is not None and self.interval > 0 and now - pin["at"] < self.interval:
            return                                   # another process published inside the interval
        lines = read_log(ledger.path)
        rows = parse_lines(lines)
        rearm = bool(os.environ.get(ENV_REARM, "").strip())
        if pin is None and not rearm and any(action_of(r) == ANCHOR_ACTION for r in rows):
            return                                   # the ledger had a pin and it is gone: no write without re-arm
        held = verify_lines(lines, ledger.key, None, pin["head"] if pin else None)
        if not held.ok:
            return                                   # a broken chain or a cut below the pin: never publish
        if pin is not None and pin["entries"] >= held.entries:
            return                                   # the pin is not behind: it never moves backward or sideways
        sink.publish({"head": rows[-1]["entry_hash"], "at": int(now), "entries": held.entries})
        if pin is None:                              # the first write or a re-arm: put it in the chain
            _publishing = True
            try:
                ledger.record(ANCHOR_ACTION, part="ledger", detail={"rearmed": rearm},
                              wait=ledger_mod.BEST_EFFORT_WAIT_SECONDS)   # a pin write never fails the row
            finally:
                _publishing = False
            lines = read_log(ledger.path)
            rows = parse_lines(lines)
            sink.publish({"head": rows[-1]["entry_hash"], "at": int(now), "entries": len(rows)})

    # -- read back ---------------------------------------------------------------------------

    def check(self, lines: list[str], key: bytes | None) -> dict[str, Any]:
        """What the anchor says about `lines` (the rows of the ledger, read once). `ok` is False for each state
        except present and stale."""
        if self.problem or self.sink is None:
            return {"state": "misconfigured", "ok": False, "reason": self.problem or "no sink"}
        try:
            pin = self.sink.fetch()
        except AnchorError as exc:
            return {"state": "unreachable", "ok": False, "reason": str(exc)}
        if pin is None:
            return {"state": "empty", "ok": False, "rearm": ENV_REARM,
                    "reason": "nothing is published to the anchor, so the tail is unproven (the first write "
                              "publishes; a ledger anchored before is not re-anchored until the operator "
                              f"sets {ENV_REARM}=1 for one write)"}
        v = verify_lines(lines, key, None, pin["head"])
        if not v.ok:
            return {"state": "diverged", "ok": False, "reason": v.reason or "the chain does not hold the anchor",
                    "broken_at": v.broken_at}
        rows = parse_lines(lines)
        exact = bool(rows) and rows[-1].get("entry_hash") == pin["head"]
        age = max(0, int(_clock()) - pin["at"])
        behind = 0 if exact else max(0, v.entries - pin["entries"])
        state = "present" if exact or age <= self.stale_after else "stale"
        out = {"state": state, "ok": True, "head_is_chain_head": exact, "behind": behind,
               "unwatched_rows": behind, "age_seconds": age, "stale_after_seconds": self.stale_after}
        if behind:
            out["note"] = (f"{behind} row(s) after the anchored head are not verified: a cut that stays above "
                           "the anchored row would still read ok")
        return out


def from_environment() -> Anchor | None:
    """None if no sink is set: Proximo then writes and reads no pin. An old name of an anchor variable is refused
    first. Else
    an Anchor, with `problem` set if Proximo cannot obey the settings."""
    refuse_old_names()
    sink_name = os.environ.get(ENV_SINK, "").strip().lower()
    if sink_name in ("", "none"):
        return None
    interval = DEFAULT_INTERVAL
    raw_interval = os.environ.get(ENV_INTERVAL, "").strip()
    if raw_interval:
        try:
            interval = int(raw_interval)
            if interval < 0:
                raise ValueError
        except ValueError:
            return Anchor(None, DEFAULT_INTERVAL, "", f"{ENV_INTERVAL} must be a whole number of seconds, 0 or more")
    if sink_name == "file":
        path = os.environ.get(ENV_FILE, "").strip()
        if not path:
            return Anchor(None, interval, "", f"{ENV_SINK}=file needs {ENV_FILE}")
        if not os.path.isabs(os.path.expanduser(path)):
            return Anchor(None, interval, "", f"{ENV_FILE} must be an absolute path (a relative one means "
                                              "something different to every door's working directory)")
        return Anchor(FileSink(path), interval, f"file:{path}")
    return Anchor(None, interval, "", f"{ENV_SINK} names a sink this build does not have (file)")


def _state_path(log_path: str) -> str:
    return log_path + ".anchor"


def _read_state(log_path: str, identity: str) -> float | None:
    """The time of the last try for this sink, from the file beside the ledger. It is not a security boundary:
    an agent that edits it can only make writes of the pin rarer, and then the state is `stale`."""
    try:
        with open(_state_path(log_path), encoding="utf-8") as f:
            st = json.load(f)
        if st["sink"] == hashlib.sha256(identity.encode()).hexdigest()[:16] and type(st["at"]) in (int, float):
            return float(st["at"])
    except (OSError, ValueError, KeyError, TypeError):
        pass
    return None


def _write_state(log_path: str, identity: str, at: float) -> None:
    try:
        with open(_state_path(log_path), "w", encoding="utf-8") as f:
            json.dump({"sink": hashlib.sha256(identity.encode()).hexdigest()[:16], "at": at}, f)
    except OSError:
        pass


def after_write(ledger: Ledger) -> None:
    """The hook that `open_ledger` installs. It reads the environment each time, so a setting in the env file
    takes effect at the next write, and no setting does nothing."""
    a = from_environment()
    if a is not None:
        a.after_write(ledger)


def inspect_ledger(log_path: str, key: bytes | None) -> dict[str, Any] | None:
    """What the anchor says about the ledger at `log_path`, or None if no anchor is set. A missing log is the
    empty chain, so a wiped or deleted ledger fails against a pin and does not read as "nothing was
    recorded"."""
    a = from_environment()
    if a is None:
        return None
    try:
        lines = read_log(log_path)
    except ProximoError:
        lines = []
    return a.check(lines, key)


_RAISE = (f"{ENV_SINK}=file (with {ENV_FILE}): the ledger's head is then "
          "published off-box and proximo_ledger_verify catches a cut or wiped tail with no human copying it")


def station(ledger_config: Any, flags: list[str]) -> dict[str, Any]:
    """The PROVE anchor station of the doctor. It adds its one flag to `flags`. It gives the state and counts,
    never a path. The states are:
    - absent: the operator did not ask for it.
    - present: the chain holds the pin, and the pin is the head or new.
    - stale: the chain holds the pin, but the pin is behind and old.
    - empty or unreachable: the sink cannot confirm the head.
    - diverged: the chain does not hold the pin.
    - misconfigured: Proximo cannot obey the settings."""
    try:
        try:
            key = ledger_key(ledger_config)
        except (OSError, ValueError):
            key = None
        answer = inspect_ledger(ledger_config.ledger_log_path, key)
    except OSError as exc:
        answer = {"state": "unreachable", "ok": False, "reason": f"the ledger cannot be read ({type(exc).__name__})"}
    if answer is None:
        flags.append("PROVE has no off-box anchor: a cut or wiped ledger tail is invisible unless you copy "
                     "the head somewhere this box cannot write")
        return {"state": "absent", "standing": False, "raise": _RAISE}
    out = {k: v for k, v in answer.items() if k not in ("ok", "reason")}
    state = out["state"]
    out["standing"] = state == "present"
    why = safe_text(str(answer.get("reason", "")), limit=200, paths=True)
    said = {"stale": "the PROVE anchor is stale: the pinned head is held by the chain but behind it and old; "
                     "the rows after it are unwatched",
            "diverged": f"the PROVE anchor is diverged: {why}; the chain does not hold the head pinned "
                        "off-box (a cut tail, a wipe, or a replaced ledger)"}
    if state != "present":
        flags.append(said.get(state, f"the PROVE anchor is {state}: {why}"))
    return out
