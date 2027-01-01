"""The stdio door's exit: each byte that the MCP SDK writes to standard output passes the text filter of the
network doors (`echo.escape_hidden`). So a hidden character in a frame, also in the structured copy, leaves as its
JSON escape. A client parses the value of the vendor.

The SDK writes its frames itself (pydantic's `model_dump_json`) and has no public way to take our stream for its
stdio transport. So the filter works below it, at the operating system:

- Before the server starts, the door points fd 1 at a pipe.
- A reader thread sends what arrives on the pipe, filtered, to the real standard output.

The frames go through the pipe in each case. The SDK claims fd 1, moves the wire to a private descriptor and points
fd 1 at stderr while it serves. So a child process can never write into the protocol.

The reader decodes incrementally, so a character that two reads split stays whole. A frame of any size passes whole
and in order. Bytes that are not UTF-8 pass as they came. The filter says so on stderr, stops for the rest of the
stream and drops nothing.

At the end (a normal end, EOF on stdin or an exception), the door puts fd 1 back. The reader takes all that the
pipe holds, and the door joins it before it returns. So each frame that the SDK finished reaches a client that still
reads. On SIGTERM, the door does the same, but waits only `mcp.stdio.SIGTERM_DRAIN_SECONDS` after it writes
`door_end`. Then the client does not get:

- a frame that the SDK was still writing when the signal came (no public name lets the door wait for it),
- the rest of a frame that the client did not read in time.

Such a frame is cut. The ledger rows of its call are written, but its answer is not whole.

The reader never ends the process, because a client that stops reading must not stop a running call. When the real
standard output is gone (the client exited or closed its end):

- the reader says so one time on stderr and stops writing,
- it keeps emptying the pipe, so the SDK never blocks,
- running calls end and write their rows and `door_end`,
- the door exits 1.

If the filter fails, it says so on stderr, writes nothing more (never raw output), keeps emptying the pipe, and the
door exits 4. The filter does not touch stderr.
"""
from __future__ import annotations

import codecs
import os
import select
import sys
import threading
from typing import Any

from proximo import echo

_READ = 1 << 16


class FilteredStdout:
    """Use `with FilteredStdout():` to serve. At exit, the reader has written all that the pipe held."""

    def __init__(self, fd: int = 1) -> None:
        self._fd = fd
        self.gone = False       # the real standard output could not be written: the client stopped reading
        self.failed = False     # the filter itself failed

    def __enter__(self) -> FilteredStdout:
        sys.stdout.flush()
        self._real = os.dup(self._fd)               # the real standard output, not inherited by a child
        read_end, write_end = os.pipe()
        self._wake_r, self._wake_w = os.pipe()
        os.dup2(write_end, self._fd)
        os.close(write_end)
        self._reader = threading.Thread(target=self._pump, args=(read_end,), name="proximo-stdout", daemon=True)
        self._reader.start()
        return self

    def __exit__(self, *exc: object) -> None:
        # The SDK keeps its own copy of fd 1 open (a worker can still hold it), so the pipe never ends on its own.
        # When the server returns, each frame that it wrote is in the pipe. Tell the reader to take them and stop,
        # and join it. So a frame that the SDK finished reaches a client that reads (the module docstring says how
        # SIGTERM limits this wait).
        try:
            if not sys.stdout.closed:              # the SDK may close sys.stdout as its transport ends
                sys.stdout.flush()
        finally:
            os.dup2(self._real, self._fd)
            os.write(self._wake_w, b"\0")
            self._reader.join()
            for fd in (self._real, self._wake_r, self._wake_w):
                os.close(fd)

    def _pump(self, read_end: int) -> None:
        try:
            _copy(read_end, self._real, self._wake_r, self)
        finally:
            os.close(read_end)


def _copy(source: int, sink: int, wake: int, state: FilteredStdout) -> None:
    """Copy `source` to `sink`, filtered, until `source` ends or `wake` says that the writer is done.

    On `wake`, it takes each byte that `source` still holds, and ends. When it cannot write `sink`, or the filter
    fails, it reads and drops the rest, so the writer never blocks and never stops."""
    text = _Text()
    writing = True
    done = False
    while not done:
        ready, _, _ = select.select([source, wake], [], [])
        if wake in ready:                       # stop: take all that the pipe holds now, then end
            os.set_blocking(source, False)
            chunk = _held(source)
            done = True
        else:
            chunk = os.read(source, _READ)
            done = not chunk
        if not writing:
            continue
        try:
            chunk = text.filtered(chunk, done)
        except Exception as e:  # for each error of the filter, the reader must keep the pipe empty
            state.failed, writing = True, False
            _say(f"the standard output filter failed ({type(e).__name__}); nothing more is written to standard "
                 "output, and the door goes on until its input ends")
            continue
        try:
            _write_all(sink, chunk)
        except OSError as e:
            state.gone, writing = True, False
            _say(f"standard output can no longer be written ({type(e).__name__}): the client stopped reading; "
                 "calls already running finish and are recorded")


class _Text:
    """The filter: it decodes UTF-8 incrementally and escapes it.

    From the first bytes that are not UTF-8, all bytes pass as they came, and the filter says so one time on
    stderr."""

    def __init__(self) -> None:
        self._decoder: Any = codecs.getincrementaldecoder("utf-8")()

    def filtered(self, chunk: bytes, final: bool) -> bytes:
        if self._decoder is None:
            return chunk
        pending = self._decoder.getstate()[0]
        try:
            return echo.escape_hidden(self._decoder.decode(chunk, final)).encode("utf-8")
        except UnicodeDecodeError:
            self._decoder = None
            _say("standard output carried bytes that are not UTF-8; from here on they pass as they came, unfiltered")
            return pending + chunk


def _say(sentence: str) -> None:
    print(f"proximo: {sentence}", file=sys.stderr, flush=True)


def _held(source: int) -> bytes:
    """Return what a non-blocking `source` holds now."""
    parts = []
    while True:
        try:
            part = os.read(source, _READ)
        except BlockingIOError:
            break
        if not part:
            break
        parts.append(part)
    return b"".join(parts)


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view):]
