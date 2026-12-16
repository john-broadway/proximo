"""The stdio door's exit: every byte the MCP SDK writes to standard output passes the same text filter as the
network doors (`rawdoor.escape_hidden`), so a hidden character in a frame, the structured copy included, leaves as
its JSON escape and the value a client parses is the vendor's.

The SDK writes its frames itself (pydantic's `model_dump_json`) and offers no public way to hand its stdio
transport our stream, so the filter sits below it, at the operating system: before the server starts, fd 1 is
pointed at a pipe, and a reader thread passes what arrives on it to the real standard output, filtered, as it
comes. However the SDK opens or duplicates fd 1 (2.x claims it, moves the wire to a private descriptor and points
fd 1 at stderr while it serves, so a child can never write into the protocol), its frames go through the pipe.

The reader decodes incrementally, so a character split between two reads is whole; a frame of any size passes
whole and in order; bytes that are not UTF-8 pass as they came (the filter says so on stderr and stops for the rest
of the stream; nothing is dropped). On the way out (a normal end, EOF on stdin, an exception) fd 1 is put back, the
reader takes everything the pipe holds and is joined before the door returns, so every frame the SDK finished
writing reaches the client, as long as the client is still reading. On SIGTERM the door does the same, but for a
fixed wait only (`mcp.SIGTERM_DRAIN_SECONDS`, after `session_end` is written), then ends whatever the reader is
doing. What is not kept then: a frame the SDK was still writing when the signal came (no public name lets the door
wait for it), and the rest of any frame the client has not read within the wait. Such a frame is cut where it
stands; its call's ledger rows are written, its answer is not whole.

The reader never ends the process: a client that stops reading must never end work in flight. When the real
standard output is gone (a client that exited or closed its end), the reader says so once on stderr, stops writing
and keeps emptying the pipe, so the SDK is never blocked; calls in flight finish and their rows and `session_end`
are written, and the door then exits 1, as it did before the filter existed. If the filter itself fails, it says
so on stderr, writes nothing more (it never falls back to raw output) and keeps emptying the pipe the same way,
and the door exits 4. stderr is not touched.
"""
from __future__ import annotations

import codecs
import os
import select
import sys
import threading
from typing import Any

from proximo.core.engine import rawdoor

_READ = 1 << 16


class FilteredStdout:
    """`with FilteredStdout():` serve. On the way out the reader has written everything the pipe held."""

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
        # The SDK keeps its own copy of fd 1 open for good (a worker may still hold it), so the pipe never ends
        # on its own: once the server has returned, every frame it wrote is in the pipe, and the reader is told to
        # take what is there and stop. It is joined before the door goes on, so a frame the SDK finished writing is
        # handed on whole, as long as the client reads (SIGTERM bounds this wait: see the module's docstring).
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
    """Everything `source` carries, to `sink`, filtered as it comes, until `source` ends or `wake` says the writer
    is done (then what `source` still holds is taken, to the last byte, and the copy ends). Once `sink` cannot be
    written, or the filter fails, the rest is read and discarded: the writer is never blocked and never ended."""
    text = _Text()
    writing = True
    done = False
    while not done:
        ready, _, _ = select.select([source, wake], [], [])
        if wake in ready:                       # told to stop: what the pipe holds now is taken whole, then the end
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
        except Exception as e:  # the reader keeps the pipe empty whatever the filter does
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
    """The filter: UTF-8 decoded incrementally and escaped, until bytes that are not UTF-8 arrive; from then on
    the bytes pass as they came (said once on stderr)."""

    def __init__(self) -> None:
        self._decoder: Any = codecs.getincrementaldecoder("utf-8")()

    def filtered(self, chunk: bytes, final: bool) -> bytes:
        if self._decoder is None:
            return chunk
        pending = self._decoder.getstate()[0]
        try:
            return rawdoor.escape_hidden(self._decoder.decode(chunk, final)).encode("utf-8")
        except UnicodeDecodeError:
            self._decoder = None
            _say("standard output carried bytes that are not UTF-8; from here on they pass as they came, unfiltered")
            return pending + chunk


def _say(sentence: str) -> None:
    print(f"proximo: {sentence}", file=sys.stderr, flush=True)


def _held(source: int) -> bytes:
    """What a non-blocking `source` holds now."""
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
