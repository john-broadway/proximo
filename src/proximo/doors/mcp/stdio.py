"""The MCP door on standard input and output: the `proximo-mcp-stdio` command.

`proximo.doors.mcp.server` (`build_server`) holds the six tools and the server that carries them. This process
serves them on standard input and output, where the caller is the operator's own process. `--help` and
`--version` are answered before any config is read. While it serves, the process:

- writes `door_start` and `door_end` to the ledger,
- escapes each frame on the way out (`stdio_filter`),
- ends within a time limit on SIGTERM.

`proximo.doors.mcp.http` serves the same server over the network.
"""
from __future__ import annotations

import contextlib
import os
import signal
import sys
import threading
from collections.abc import Callable, Iterator
from typing import Any

from proximo import echo
from proximo.core import principal
from proximo.core.ledger import close_session, current_session, door_part, open_session
from proximo.doors import BANNER, version_line
from proximo.doors.mcp.server import build_server
from proximo.doors.stdio_filter import FilteredStdout
from proximo.errors import ProximoError
from proximo.operator import instructions, runbooks, settings

PROG = "proximo-mcp-stdio"
DOOR = "mcp-stdio"         # the name of this door: in a row of the ledger, and the extra that installs it
_USAGE = f"""usage: {PROG}          serve the MCP door on standard input and output (six tools)
       {PROG} --help
       {PROG} --version

This command has no verbs. The verbs of an operator are on the shell door: `proximo-shell doctor`.

configured by env: PROXIMO_SITES names the sites file, with one table for each remote
([sites.<site>.<remote>]); PROXIMO_LEDGER_LOG names the ledger. Stdout is the protocol; the
banner and every refusal go to stderr.
"""


#: On SIGTERM, the time that the standard output filter gets to send what it holds, after the door writes
#: `door_end`. Then the process ends, so a client that reads nothing cannot hold the door.
SIGTERM_DRAIN_SECONDS = 3.0
#: On SIGTERM, the time that the door waits for running calls to end and write their outcome rows, before it writes
#: `door_end`. The door ends at most SIGTERM_CALLS_SECONDS + SIGTERM_DRAIN_SECONDS after the first SIGTERM. This
#: is true also when a client reads nothing, or when another process holds the lock of the ledger.
SIGTERM_CALLS_SECONDS = 3.0


class _Calls:
    """The running calls of the stdio door: `admit` wraps each, and on SIGTERM `settle` waits for them to end."""

    def __init__(self) -> None:
        self._changed = threading.Condition()
        self._running = 0
        self._closed = False

    @contextlib.contextmanager
    def admit(self) -> Iterator[None]:
        with self._changed:
            if self._closed:
                raise ProximoError("the door is ending (SIGTERM): this call was not run; send it to the next door")
            self._running += 1
        try:
            yield
        finally:
            with self._changed:
                self._running -= 1
                self._changed.notify_all()

    def settle(self, seconds: float) -> None:
        """Take no new call, and wait up to `seconds` for the running calls to end."""
        with self._changed:
            self._closed = True
            self._changed.wait_for(lambda: self._running == 0, timeout=seconds)


class _End:
    """How the stdio door ends: it writes `door_end` one time, ends the filter one time, and handles SIGTERM."""

    def __init__(self, out: FilteredStdout, calls: _Calls, write_door_end: Callable[[], None]) -> None:
        self._out = out
        self._calls = calls
        self._write_door_end = write_door_end
        self._said_end = threading.Lock()     # the normal end or the SIGTERM path writes `door_end`, one time
        self._ended = False
        self._draining = threading.Lock()     # one caller ends the filter; a second caller waits for it
        self._drained = threading.Event()
        self.signalled = threading.Event()

    def say_end(self) -> None:
        with self._said_end:
            if not self._ended:
                self._ended = True
                self._write_door_end()

    def drain(self) -> None:
        if self._draining.acquire(blocking=False):
            try:
                self._out.__exit__(None, None, None)     # the filter writes what the pipe holds, then stops
            finally:
                self._drained.set()
        self._drained.wait()

    @staticmethod
    def _ends_in(seconds: float, signum: int) -> None:
        timer = threading.Timer(seconds, os._exit, args=(128 + signum,))
        timer.daemon = True
        timer.start()

    def _way_out(self, signum: int) -> None:
        # SIGTERM. First set the time limit, before anything that can block: `door_end` waits for the lock of the
        # ledger, which another process can hold. Then:
        # 1. Take no new call.
        # 2. Give the running calls SIGTERM_CALLS_SECONDS to end and write their outcome rows.
        # 3. Write `door_end`, the last row.
        # 4. Give the drain SIGTERM_DRAIN_SECONDS, and end the process.
        # End with os._exit. The stdin reader of the SDK is a thread that does not return while the client keeps
        # stdin open. A normal exit waits for it.
        self._ends_in(SIGTERM_CALLS_SECONDS + SIGTERM_DRAIN_SECONDS, signum)
        try:
            self._calls.settle(SIGTERM_CALLS_SECONDS)
            self.say_end()
        finally:
            self._ends_in(SIGTERM_DRAIN_SECONDS, signum)
            try:
                self.drain()
            finally:
                os._exit(128 + signum)

    def _at_once(self, signum: int) -> None:
        # a second SIGTERM: do not wait for calls or the drain; still write `door_end`, within the first time limit
        try:
            self.say_end()
        finally:
            os._exit(128 + signum)

    def _watch(self, wake_r: int) -> None:
        while True:
            for byte in os.read(wake_r, 64):
                if byte != signal.SIGTERM:
                    continue
                if self.signalled.is_set():
                    threading.Thread(target=self._at_once, args=(signal.SIGTERM,), name="proximo-sigterm-again",
                                     daemon=True).start()
                    continue
                self.signalled.set()
                threading.Thread(target=self._way_out, args=(signal.SIGTERM,), name="proximo-sigterm",
                                 daemon=True).start()

    def watch_sigterm(self) -> None:
        """Read SIGTERM on a separate thread, from the byte of the signal on a wakeup pipe.

        Linux can give the signal of a process to any thread. Python runs a handler only when the main thread next
        runs code, and the event loop of the server can stay in select without end. The first SIGTERM starts the
        shutdown. A second SIGTERM ends the process at once, at any stage of the shutdown."""
        wake_r, wake_w = os.pipe()
        os.set_blocking(wake_w, False)
        signal.signal(signal.SIGTERM, lambda signum, frame: None)   # the wakeup pipe carries it; see _watch()
        signal.set_wakeup_fd(wake_w, warn_on_full_buffer=False)
        threading.Thread(target=self._watch, args=(wake_r,), name="proximo-sigterm-watch", daemon=True).start()


def _answer_without_serving(argv: list[str]) -> int | None:
    """Answer `--help`, `--version` or an unknown argument. Return the exit code, or None when the door serves."""
    if argv[:1] in (["-h"], ["--help"]):
        print(_USAGE, end="")
        return 0
    if argv[:1] == ["--version"]:
        print(version_line(PROG))
        return 0
    if argv:
        print(f"{PROG}: unknown argument {echo.said(argv[0])}\n{_USAGE}", file=sys.stderr)
        return 3
    return None


def main(argv: list[str] | None = None) -> int:
    """The `proximo-mcp-stdio` command.

    `--help` prints the usage and `--version` prints the installed version. Both exit 0 before the command reads
    any config or opens a socket: a door must never serve on `--help`. Each other argument refuses (rc 3). This
    command has no verbs: the verbs of an operator are on the shell door.

    Before it serves, the door reads the operator's env file (`operator.settings`; the process environment wins).
    It refuses `PROXIMO_SURFACES`, as the network doors do. It writes `door_start` and `door_end` through the
    recorder, the second in a `finally`."""
    argv = sys.argv[1:] if argv is None else argv
    if (answered := _answer_without_serving(argv)) is not None:
        return answered
    from proximo.doors import logs  # noqa: PLC0415
    from proximo.doors.start import recorder, refuse_surfaces, say_unusable  # noqa: PLC0415
    settings.load(prog=PROG)   # read the operator's file before the first env read. The process env wins.
    principal.set_serving_door(DOOR)   # a row of this door names this door, as each other door does
    if refuse_surfaces(PROG):
        return 3
    say_unusable(PROG)
    logs.start()        # the log of this door goes to standard error, with no text of a call
    calls = _Calls()
    record = recorder(PROG)
    try:
        # stdio: the caller is the operator's own process, the one that set the variables
        settings.say_not_read()
        server = build_server(instructions=instructions.read_at_start(), runbooks=runbooks.read_at_start(),
                              admit=calls.admit, record=record, door=DOOR)
        from proximo.doors.mcp import sdk  # noqa: PLC0415 -- import after build_server, which reports a missing SDK
    except ProximoError as e:
        print(f"{PROG}: {e}", file=sys.stderr)
        return 3
    from proximo.estate import reach  # noqa: PLC0415
    if not reach.greet(PROG, DOOR):   # a changed grant goes on the ledger first; a lane is open and no row: no start
        return 3
    return _serve(server, sdk, calls, record)


def _serve(server: Any, sdk: Any, calls: _Calls, record: Callable[..., Any]) -> int:
    """Serve the MCP server on standard input and output, from the `door_start` row to the `door_end` row.

    Return 4 when the filter failed, 1 when the client stopped reading, and 0 otherwise."""
    opened = open_session()          # the session of this door: its calls carry it, and `door_end` ends only it
    session = current_session()
    print(BANNER, file=sys.stderr)   # stderr: stdout is the protocol
    record("door_start", part=door_part(DOOR), detail={"door": DOOR})
    out = FilteredStdout()          # each frame of the SDK leaves with each hidden character as its escape
    # `door_end` is the last row: the ledger writes no row of this session after it (`ledger._ENDED`). Name the
    # session, because the context of the SIGTERM thread does not carry it.
    end = _End(out, calls, lambda: record("door_end", part=door_part(DOOR), detail={"door": DOOR}, last=True,
                                          session=session))
    out.__enter__()
    end.watch_sigterm()
    try:
        sdk.run_stdio(server)
    finally:
        if not end.signalled.is_set():
            end.drain()
        if end.signalled.is_set():
            threading.Event().wait()           # the SIGTERM thread ends the process
        try:
            end.say_end()
        finally:
            close_session(opened)              # the rows of the caller do not belong to this session
    # 4: the filter failed. 1: the client stopped reading, which is the code of a broken write of the SDK.
    return 4 if out.failed else 1 if out.gone else 0


if __name__ == "__main__":
    raise SystemExit(main())
