"""The stdio door's structured copy and frames: the door run as a real subprocess and
spoken to over its own stdin and stdout, against a real HTTP vendor on loopback. Every byte the SDK writes to
standard output passes `doors.stdio_filter`, the same text filter as the network doors: no raw hidden character in
the bytes a client receives, the parsed value is the vendor's, visible non-ASCII is unchanged, frames are whole.
"""
from __future__ import annotations

import http.server
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

import test_hidden_characters_in_vendor_data as thc
from conftest import DOOR_WAIT_SECONDS, door_line, wait_for_door

pytest.importorskip("mcp", reason="the [mcp-stdio] extra is not installed")

S, VISIBLE, STATUS, CONFIG = thc.S, thc.VISIBLE, thc.STATUS, thc.CONFIG
BIG = "/nodes/pve1/qemu/102/config"
LONE_AT = "/nodes/pve1/qemu/103/config"
TOKEN = "test@pam!t=00000000-0000-0000-0000-000000000000"


class _Vendor:
    """A real HTTP server on loopback answering as the vendor does (`{"data": ...}`), keeping every write."""

    def __init__(self):
        self.answers: dict[str, Any] = {STATUS: thc._vendor_answer(),
                                        CONFIG: {"description": S, "memory": "4096", "visible": VISIBLE},
                                        LONE_AT: {"name": "a\ud800b"},
                                        BIG: {f"k{i:06d}": (S if i % 97 == 0 else "v" * 40) for i in range(65_000)}}
        self.writes: list[tuple[str, str, bytes]] = []
        self.put_delay = 0.0
        self.put_answer: Any = None
        self.put_raw: bytes | None = None
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self, data: Any) -> None:
                body = json.dumps({"data": data}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def read(self):
                path = self.path.split("/api2/json", 1)[1].split("?", 1)[0]
                self._answer(outer.answers.get(path, {}))

            def write(self):
                time.sleep(outer.put_delay)
                size = int(self.headers.get("Content-Length") or 0)
                outer.writes.append(("PUT", self.path, self.rfile.read(size)))
                if outer.put_raw is None:
                    self._answer(outer.put_answer)
                    return
                self.send_response(200)                     # the vendor's own bytes, a number JSON cannot carry
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(outer.put_raw)))
                self.end_headers()
                self.wfile.write(outer.put_raw)

            def log_message(self, *a):
                pass

        Handler.do_GET = Handler.read          # the stdlib's names for the verbs
        Handler.do_PUT = Handler.write
        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}/api2/json"


@pytest.fixture
def door(tmp_path, estate):
    """The stdio door as a child process against the loopback vendor; yields a client. The sites
    file is the default estate, with `lab/pve` at the vendor and armed (its served token has the bytes of
    its arm source). A call names it with `remote="pve"`."""
    vendor = _Vendor()
    vendor.thread.start()
    token = tmp_path / "token"
    token.write_text(TOKEN)
    token.chmod(0o600)
    arm = tmp_path / "arm"
    arm.write_text(TOKEN)
    arm.chmod(0o600)
    estate.change("pve", base_url=vendor.url, token_path=str(token), arm_source=str(arm))
    env = {k: v for k, v in os.environ.items()
           if not k.startswith("PROXIMO_") or k in ("PROXIMO_ENV_FILE", "PROXIMO_SITES")}
    env["PROXIMO_LEDGER_LOG"] = str(tmp_path / "audit.log")
    client = _Client(env)
    client.ledger_path = tmp_path / "audit.log"
    try:
        yield client, vendor
    finally:
        client.close()
        vendor.server.shutdown()
        vendor.server.server_close()


class _Client:
    """A stdio MCP client that keeps the bytes: one JSON-RPC message per line each way."""

    def __init__(self, env: dict[str, str]):
        self.proc = subprocess.Popen([sys.executable, "-m", "proximo.doors.mcp.stdio"], stdin=subprocess.PIPE,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
        self.next_id = 1
        self.notes: list[dict[str, Any]] = []
        self.send({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                   "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                              "clientInfo": {"name": "test", "version": "0"}}})
        assert json.loads(self.line())["id"] == 0
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def send(self, message: dict[str, Any] | bytes) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write(message if isinstance(message, bytes) else json.dumps(message).encode() + b"\n")
        self.proc.stdin.flush()

    def line(self) -> bytes:
        return door_line(self.proc, self.stderr)

    def call(self, tool: str, args: dict[str, Any]) -> tuple[bytes, dict[str, Any]]:
        """(the frame's bytes as the client received them, the result parsed)."""
        n = self.next_id
        self.next_id += 1
        self.send({"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {"name": tool, "arguments": args}})
        while True:                                  # a notification on the way is kept, not taken for the answer
            raw = self.line()
            frame = json.loads(raw)
            if "id" in frame:
                break
            self.notes.append(frame)
        assert frame["id"] == n and not frame["result"].get("isError"), raw[:400]
        return raw, frame["result"]

    def stderr(self) -> str:
        """What the door said on stderr (only once it has ended)."""
        if self.proc.poll() is None or self.proc.stderr is None:
            return "<still running>"
        return self.proc.stderr.read().decode(errors="replace")[-2000:]

    def end(self, timeout: float = DOOR_WAIT_SECONDS) -> tuple[bytes, int]:
        """Close stdin; (everything the door wrote after that, its exit code)."""
        assert self.proc.stdin is not None and self.proc.stdout is not None
        self.proc.stdin.close()
        rest = self.proc.stdout.read()
        return rest, self.proc.wait(timeout=timeout)

    def close(self) -> None:
        if self.proc.poll() is None:
            self.proc.kill()
        self.proc.wait(timeout=10)
        for pipe in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            if pipe is not None:
                pipe.close()


def _no_raw(raw: bytes) -> bool:
    return not any(ch.encode() in raw for ch in thc.RAW)


def _text(result: dict[str, Any]) -> dict[str, Any]:
    (text,) = [b["text"] for b in result["content"] if b.get("type") == "text"]
    return json.loads(text)


def test_a_read_frame_is_escaped_and_both_copies_parse_to_the_vendors_value(door):
    client, vendor = door
    raw, result = client.call("proximo_read", {"remote": "pve", "path": STATUS})
    assert _no_raw(raw)
    assert result["structuredContent"]["data"] == vendor.answers[STATUS] == _text(result)["data"]
    assert VISIBLE.encode() in raw


def test_a_plans_frame_is_escaped_and_parses_whole(door):
    client, _ = door
    raw, result = client.call("proximo_plan", {"remote": "pve", "method": "PUT", "path": CONFIG,
                                               "args": {"description": "n" + S}})
    assert _no_raw(raw)
    for plan in (result["structuredContent"], _text(result)):
        assert plan["arguments"] == {"description": "n" + S}
        assert plan["change"]["description"] == {"from": S, "to": "n" + S}


def test_an_undo_frame_is_escaped_and_puts_back_the_vendors_bytes(door):
    client, vendor = door
    _, done = client.call("proximo_call", {"remote": "pve", "method": "PUT", "path": CONFIG,
                                           "args": {"description": "new"}, "confirm": True, "wait": 0})
    vendor.answers[CONFIG] = {"description": "new", "memory": "4096", "visible": VISIBLE}
    raw, result = client.call("proximo_call", {"remote": "pve", "method": "undo",
                                               "path": done["structuredContent"]["undo"]["id"]})
    assert _no_raw(raw)
    for plan in (result["structuredContent"], _text(result)):
        assert plan["change"]["description"] == {"from": "new", "to": S}


def test_a_3mb_frame_arrives_whole(door):
    client, vendor = door
    raw, result = client.call("proximo_read", {"remote": "pve", "path": BIG})
    assert len(raw) > 3_000_000 and _no_raw(raw)
    assert result["structuredContent"]["data"] == vendor.answers[BIG]


def test_200_frames_none_lost_and_each_whole(door):
    """Sent at once: every answer arrives, each a whole frame. (The order the SDK answers in is its own; the
    filter passes bytes in the order it gets them.)"""
    client, vendor = door
    ids = range(1000, 1200)
    client.send(b"".join(json.dumps({"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {
        "name": "proximo_read", "arguments": {"remote": "pve", "path": STATUS}}}).encode() + b"\n" for n in ids))
    frames = [json.loads(client.line()) for _ in ids]
    assert sorted(f["id"] for f in frames) == list(ids)
    assert all(f["result"]["structuredContent"]["data"] == vendor.answers[STATUS] for f in frames)


def test_stdin_closing_ends_the_door_clean(door):
    """EOF on stdin ends the door with exit 0 and nothing more on stdout. (A request still running when stdin
    closes gets no answer from the SDK, with or without the filter.)"""
    client, _ = door
    client.call("proximo_read", {"remote": "pve", "path": STATUS})
    rest, code = client.end()
    assert (rest, code) == (b"", 0), client.stderr()


def _write_200_frames() -> None:
    """The child of the drain test: 200 frames through the filter, then a line after it has ended."""
    from proximo.doors.stdio_filter import FilteredStdout
    with FilteredStdout():
        os.dup(1)                                    # a copy of the write end left open, as the SDK leaves one
        for n in range(200):
            os.write(1, json.dumps({"id": n, "v": S * 50}, ensure_ascii=False).encode() + b"\n")
    print("after", flush=True)


def test_the_filter_hands_on_every_byte_written_before_it_ends():
    """The drain, in a process of its own. The process writes 200 frames up to the moment the filter ends. All of
    them arrive, the last one included, filtered and in order. A second copy of the write end is still open, as the
    SDK keeps one. The process ends 0."""
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}
    done = subprocess.run([sys.executable, "-c", "import test_the_stdio_door_escapes_hidden_characters as t; "
                           "t._write_200_frames()"], capture_output=True, timeout=DOOR_WAIT_SECONDS, env=env)
    lines = done.stdout.splitlines()
    assert done.returncode == 0, done.stderr[-500:]
    assert [json.loads(x) for x in lines[:-1]] == [{"id": n, "v": S * 50} for n in range(200)]
    assert lines[-1] == b"after" and _no_raw(done.stdout)


def test_sigterm_ends_the_door_through_its_way_out(door):
    client, _ = door
    raw, _ = client.call("proximo_read", {"remote": "pve", "path": STATUS})
    client.proc.send_signal(signal.SIGTERM)
    assert client.proc.wait(timeout=DOOR_WAIT_SECONDS) == 128 + signal.SIGTERM
    assert "filter failed" not in client.stderr()


def test_an_unencodable_argument_still_gets_no_answer_and_the_door_goes_on(door):
    """The SDK writes nothing for the line, with or without the filter: no answer for that id, and the door
    answers the next call."""
    client, vendor = door
    client.send(b'{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"proximo_read",'
                b'"arguments":{"remote":"pve","path":"/nodes/pve1/status","args":{"type":"a\\ud800b"}}}}\n')
    raw, result = client.call("proximo_read", {"remote": "pve", "path": STATUS})
    assert json.loads(raw)["id"] != 5 and result["structuredContent"]["data"] == vendor.answers[STATUS]
    assert all(note.get("method") == "notifications/message" for note in client.notes)


def test_a_frame_takes_a_few_milliseconds_through_the_filter(door, capsys):
    """Measured, not asserted: the round trip of a small read, median of 50."""
    client, _ = door
    times = []
    for _ in range(50):
        start = time.perf_counter()
        client.call("proximo_find", {"query": "version"})
        times.append(time.perf_counter() - start)
    with capsys.disabled():
        print(f"\nstdio round trip, median of 50: {sorted(times)[25] * 1000:.2f} ms")


def _rows(ledger_path) -> list[dict[str, Any]]:
    return [json.loads(x) for x in ledger_path.read_text().splitlines() if x.strip()]


def test_a_client_that_stops_reading_never_ends_work_in_flight(door):
    """The client closes its read end while a confirmed PUT is at the vendor. The next answer that the door
    writes then has nowhere to go. After it comes a 3 MB answer, more than a pipe holds. The door goes
    on: the PUT finishes, its outcome row and door_end are written when stdin closes, and it exits 1."""
    client, vendor = door
    vendor.put_delay = 3.0
    client.send({"jsonrpc": "2.0", "id": 900, "method": "tools/call", "params": {"name": "proximo_call", "arguments": {
        "remote": "pve", "method": "PUT", "path": CONFIG, "args": {"description": "new"}, "confirm": True,
        "wait": 0}}})
    time.sleep(1.0)
    assert client.proc.stdout is not None
    client.proc.stdout.close()                       # the client is gone as a reader
    client.send({"jsonrpc": "2.0", "id": 901, "method": "tools/call", "params": {
        "name": "proximo_find", "arguments": {"query": "version"}}})
    client.send({"jsonrpc": "2.0", "id": 902, "method": "tools/call", "params": {   # more than a pipe holds
        "name": "proximo_read", "arguments": {"remote": "pve", "path": BIG}}})
    time.sleep(4.0)                                  # the PUT's answer is written into the broken pipe too
    assert client.proc.stdin is not None
    client.proc.stdin.close()
    code = client.proc.wait(timeout=DOOR_WAIT_SECONDS)
    rows = _rows(client.ledger_path)
    said = [(r.get("action"), r.get("outcome")) for r in rows]
    assert len(vendor.writes) == 1
    assert ("execute", "executing") in said and ("execute", "ok") in said, said
    assert said[-1][0] == "door_end", said
    assert code == 1, (code, client.stderr())       # the door's exit when standard output is gone


def test_a_lone_surrogate_from_the_vendor_is_refused_with_its_sentence_and_the_door_goes_on(door):
    """The MCP library cannot write a lone surrogate in a frame. So the door refuses the answer with a sentence
    that says so, and it answers the next call."""
    client, vendor = door
    client.send({"jsonrpc": "2.0", "id": 950, "method": "tools/call", "params": {
        "name": "proximo_read", "arguments": {"remote": "pve", "path": LONE_AT}}})
    frame = json.loads(client.line())
    assert frame["id"] == 950 and frame["result"]["isError"] is True
    assert "a lone surrogate" in frame["result"]["content"][0]["text"], frame
    assert "the shell, REST and A2A doors return it" in frame["result"]["content"][0]["text"]
    raw, result = client.call("proximo_read", {"remote": "pve", "path": STATUS})
    assert result["structuredContent"]["data"] == vendor.answers[STATUS]


def test_a_confirmed_call_that_ran_says_so_when_only_its_answer_cannot_be_written(door):
    """The vendor took the change and answered with a lone surrogate. The frame cannot carry the answer. Proximo
    writes the outcome row. The error says that the call ran and names its receipt, so the caller does not send the
    change again. The door goes on."""
    client, vendor = door
    vendor.put_answer = "a\ud800b"
    client.send({"jsonrpc": "2.0", "id": 960, "method": "tools/call", "params": {"name": "proximo_call", "arguments": {
        "remote": "pve", "method": "PUT", "path": CONFIG, "args": {"description": "new"}, "confirm": True,
        "wait": 0}}})
    frame = json.loads(client.line())
    text = frame["result"]["content"][0]["text"]
    assert frame["id"] == 960 and frame["result"]["isError"] is True
    assert "the call ran" in text and "do not send it again" in text and "a lone surrogate" in text, text
    rows = _rows(client.ledger_path)
    done = [r for r in rows if r.get("action") == "execute" and r.get("outcome") == "ok"]
    assert len(done) == 1 and len(vendor.writes) == 1
    assert f"intent {done[0]['detail']['intent']}" in text, (text, done[0])
    raw, result = client.call("proximo_read", {"remote": "pve", "path": STATUS})   # the door goes on
    assert result["structuredContent"]["data"] == vendor.answers[STATUS]


def test_a_confirmed_call_whose_answer_holds_1e400_says_it_ran(door):
    """The one rule on the stdio door, in a real subprocess: the vendor answers the PUT with 1e400 (past a double,
    read as an infinity), which no door writes. The error says the call ran and its outcome is recorded."""
    client, vendor = door
    vendor.put_raw = b'{"data":{"v":1e400}}'
    client.send({"jsonrpc": "2.0", "id": 970, "method": "tools/call", "params": {"name": "proximo_call", "arguments": {
        "remote": "pve", "method": "PUT", "path": CONFIG, "args": {"description": "new"}, "confirm": True,
        "wait": 0}}})
    frame = json.loads(client.line())
    text = frame["result"]["content"][0]["text"]
    assert frame["id"] == 970 and frame["result"]["isError"] is True
    done = [r for r in _rows(client.ledger_path) if r.get("action") == "execute" and r.get("outcome") == "ok"]
    assert len(done) == 1 and len(vendor.writes) == 1
    assert f"the call ran and its outcome is in the ledger (intent {done[0]['detail']['intent']}" in text, text
    raw, result = client.call("proximo_read", {"remote": "pve", "path": STATUS})   # the door goes on
    assert result["structuredContent"]["data"] == vendor.answers[STATUS]


def _read_rows_until(client, path: str) -> None:
    """Wait until the door has written its outcome row for a read of `path` (the answer is written after it)."""
    wait_for_door(client.proc, lambda: any(
        r.get("action") == "execute" and r.get("outcome") == "ok" and path in json.dumps(r)
        for r in _rows(client.ledger_path)), client.stderr)


@pytest.mark.timing
def test_sigterm_ends_the_door_when_the_client_holds_stdout_and_reads_nothing(door):
    """A frozen client: stdout open, nothing read, a 3 MB answer stuck in the pipe. SIGTERM writes `door_end`,
    gives the drain its fixed wait and exits 143, whatever the reader is doing."""
    from proximo.doors.mcp.stdio import SIGTERM_DRAIN_SECONDS
    client, _ = door
    for n in (900, 901):
        client.send({"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {
            "name": "proximo_read", "arguments": {"remote": "pve", "path": BIG}}})
    _read_rows_until(client, BIG)
    time.sleep(0.5)
    started = time.monotonic()
    client.proc.send_signal(signal.SIGTERM)
    code = client.proc.wait(timeout=SIGTERM_DRAIN_SECONDS + 10)
    took = time.monotonic() - started
    assert code == 128 + signal.SIGTERM and took < SIGTERM_DRAIN_SECONDS + 5, (code, took)
    assert [r for r in _rows(client.ledger_path) if r.get("action") == "door_end"], _rows(client.ledger_path)[-3:]


@pytest.mark.timing
def test_a_second_sigterm_ends_the_door_at_once(door):
    from proximo.doors.mcp.stdio import SIGTERM_DRAIN_SECONDS
    client, _ = door
    client.send({"jsonrpc": "2.0", "id": 902, "method": "tools/call", "params": {
        "name": "proximo_read", "arguments": {"remote": "pve", "path": BIG}}})
    _read_rows_until(client, BIG)
    time.sleep(0.5)
    started = time.monotonic()
    client.proc.send_signal(signal.SIGTERM)
    time.sleep(0.2)
    client.proc.send_signal(signal.SIGTERM)
    code = client.proc.wait(timeout=SIGTERM_DRAIN_SECONDS + 10)
    took = time.monotonic() - started
    assert code == 128 + signal.SIGTERM and took < SIGTERM_DRAIN_SECONDS - 1, (code, took)


@pytest.mark.timing
def test_sigterm_writes_door_end_and_drains_a_finished_frame_before_it_exits(door):
    """The SDK has finished writing a frame, and the frame is still in the door when SIGTERM comes. The frame is
    about 100 kB: the answer's 50 kB in both copies. That is more than the client's pipe holds unread, and less than
    that pipe and the filter's pipe hold together. The client starts reading only once `door_end` is on the ledger,
    inside the drain's wait. The whole frame arrives, then the door exits 143."""
    client, vendor = door
    vendor.answers[STATUS] = {"v": "x" * 50_000}
    client.send({"jsonrpc": "2.0", "id": 903, "method": "tools/call", "params": {
        "name": "proximo_read", "arguments": {"remote": "pve", "path": STATUS}}})
    _read_rows_until(client, STATUS)
    time.sleep(1.0)
    client.proc.send_signal(signal.SIGTERM)
    end = time.monotonic() + 10
    while not [r for r in _rows(client.ledger_path) if r.get("action") == "door_end"]:
        assert time.monotonic() < end, "no door_end"
        time.sleep(0.01)
    assert client.proc.stdout is not None
    frame = json.loads(client.proc.stdout.readline())
    assert frame["id"] == 903 and frame["result"]["structuredContent"]["data"] == vendor.answers[STATUS]
    assert client.proc.wait(timeout=30) == 128 + signal.SIGTERM


def _ends(client, timeout: float) -> tuple[int, float]:
    """(the door's exit code, the seconds it took) after the SIGTERM just sent."""
    started = time.monotonic()
    code = client.proc.wait(timeout=timeout)
    return code, time.monotonic() - started


def _bound() -> float:
    from proximo.doors.mcp.stdio import SIGTERM_CALLS_SECONDS, SIGTERM_DRAIN_SECONDS
    return SIGTERM_CALLS_SECONDS + SIGTERM_DRAIN_SECONDS


@pytest.mark.timing
def test_sigterm_ends_the_door_inside_its_bound_while_another_process_holds_the_ledger(door):
    """Another process holds the ledger's lock (a stopped Proximo, a hung filesystem), so `door_end` cannot be
    written: SIGTERM still ends the door inside its bound, and `door_end` is what is lost. Only the way out's
    timer can end the door here, so this holds the timer every time."""
    import fcntl
    client, _ = door
    client.call("proximo_find", {"query": "node status"})
    with open(client.ledger_path, "a") as held:
        fcntl.flock(held.fileno(), fcntl.LOCK_EX)
        try:
            client.proc.send_signal(signal.SIGTERM)
            code, took = _ends(client, _bound() + 10)
        finally:
            fcntl.flock(held.fileno(), fcntl.LOCK_UN)
    assert code == 128 + signal.SIGTERM and took < _bound() + 2, (code, took)
    assert not [r for r in _rows(client.ledger_path) if r.get("action") == "door_end"]


def _sigterm_taken(pid: int) -> None:
    """Wait until the kernel has handed the SIGTERM just sent to the process (its handler has run and written its byte).
    Linux holds one pending standard signal, not two: a second sent while the first still waits is lost, and the door
    then sees one. So the second is sent only after the first is no longer pending."""
    end = time.monotonic() + 30
    while True:
        status = Path(f"/proc/{pid}/status").read_text()
        pending = [int(line.split()[1], 16) for line in status.splitlines()
                   if line.startswith(("ShdPnd:", "SigPnd:"))]
        if not any(mask & (1 << (signal.SIGTERM - 1)) for mask in pending):
            return
        assert time.monotonic() < end, "the first SIGTERM was never taken"
        time.sleep(0.001)


@pytest.mark.timing
def test_two_quick_sigterms_still_leave_door_end(door):
    """The first SIGTERM is waiting for a PUT at the vendor when the second comes (sent once the door has taken the
    first): the door ends without waiting for it, inside its bound, with `door_end` as its last row. The PUT's
    outcome row is what a second SIGTERM gives up: had the door waited, the PUT (2.5 s, inside the calls' 3 s) would
    have written it. No tight time is asserted: under load the way out is slower, and the property is the rows."""
    client, vendor = door
    vendor.put_delay = 2.5
    client.send({"jsonrpc": "2.0", "id": 954, "method": "tools/call", "params": {"name": "proximo_call", "arguments": {
        "remote": "pve", "method": "PUT", "path": CONFIG, "args": {"description": "new"}, "confirm": True,
        "wait": 0}}})
    _executing(client)
    client.proc.send_signal(signal.SIGTERM)
    _sigterm_taken(client.proc.pid)         # the door has the first; the second is a second, however slow the box
    client.proc.send_signal(signal.SIGTERM)
    code, took = _ends(client, _bound() + 10)
    rows = _rows(client.ledger_path)
    assert code == 128 + signal.SIGTERM and took < _bound(), (code, took)
    assert rows[-1]["action"] == "door_end", rows[-3:]
    assert [r["outcome"] for r in rows if r.get("action") == "execute"][-1:] == ["executing"], rows[-3:]


def _executing(client) -> None:
    wait_for_door(client.proc, lambda: any(r.get("outcome") == "executing" for r in _rows(client.ledger_path)),
                  client.stderr)


@pytest.mark.parametrize("run", range(3))
def test_a_put_in_flight_at_sigterm_writes_its_outcome_before_door_end(door, run):
    """A confirmed PUT is at the vendor when SIGTERM comes: the door waits for it (inside its bound), so its
    outcome row is written, and `door_end` is the last row."""
    client, vendor = door
    vendor.put_delay = 1.0
    client.send({"jsonrpc": "2.0", "id": 950, "method": "tools/call", "params": {"name": "proximo_call", "arguments": {
        "remote": "pve", "method": "PUT", "path": CONFIG, "args": {"description": "new"}, "confirm": True,
        "wait": 0}}})
    _executing(client)
    client.proc.send_signal(signal.SIGTERM)
    code, _ = _ends(client, _bound() + 10)
    rows = _rows(client.ledger_path)
    assert code == 128 + signal.SIGTERM and len(vendor.writes) == 1
    assert [r["outcome"] for r in rows if r.get("action") == "execute"][-2:] == ["executing", "ok"], rows[-3:]
    assert rows[-1]["action"] == "door_end", rows[-3:]


def test_a_put_in_flight_when_the_client_closes_stdin_writes_its_outcome_before_door_end(door):
    """The client closes the door's stdin while a confirmed PUT is at the vendor. The door ends as it does on SIGTERM:
    it waits for the call, inside the same bound. So the door writes the outcome row of the call, and `door_end` is
    the last row."""
    client, vendor = door
    vendor.put_delay = 1.0
    client.send({"jsonrpc": "2.0", "id": 954, "method": "tools/call", "params": {"name": "proximo_call", "arguments": {
        "remote": "pve", "method": "PUT", "path": CONFIG, "args": {"description": "new"}, "confirm": True,
        "wait": 0}}})
    _executing(client)
    client.proc.stdin.close()
    client.proc.wait(timeout=_bound() + 10)
    rows = _rows(client.ledger_path)
    assert len(vendor.writes) == 1
    assert [r["outcome"] for r in rows if r.get("action") == "execute"][-2:] == ["executing", "ok"], rows[-3:]
    assert rows[-1]["action"] == "door_end", rows[-3:]


def test_no_row_is_written_after_door_end(door):
    """A PUT outlasts the wait for calls in flight, while a client that reads nothing holds the drain open. The door
    writes `door_end` when the wait is over. The PUT ends inside the drain. Its outcome row would come after
    `door_end`, so the door does not write it (the stated loss). The ledger ends with `door_end`."""
    from proximo.doors.mcp.stdio import SIGTERM_CALLS_SECONDS
    client, vendor = door
    for n in (952, 953):                               # 6 MB of answers the client never reads: the drain waits
        client.send({"jsonrpc": "2.0", "id": n, "method": "tools/call", "params": {
            "name": "proximo_read", "arguments": {"remote": "pve", "path": BIG}}})
    _read_rows_until(client, BIG)
    vendor.put_delay = SIGTERM_CALLS_SECONDS + 1.0
    client.send({"jsonrpc": "2.0", "id": 951, "method": "tools/call", "params": {"name": "proximo_call", "arguments": {
        "remote": "pve", "method": "PUT", "path": CONFIG, "args": {"description": "new"}, "confirm": True,
        "wait": 0}}})
    _executing(client)
    client.proc.send_signal(signal.SIGTERM)
    code, _ = _ends(client, _bound() + 10)
    rows = _rows(client.ledger_path)
    assert code == 128 + signal.SIGTERM and rows[-1]["action"] == "door_end", rows[-3:]


def test_the_filter_told_to_stop_takes_every_byte_the_pipe_still_holds():
    """The filter's copy loop, told to stop while the pipe still holds frames: every byte is handed on, escaped,
    none dropped (the stop takes what the pipe holds whole)."""
    from proximo.doors import stdio_filter
    frames = b"".join(json.dumps({"id": n, "v": "x" * 900 + S}).encode() + b"\n" for n in range(40))
    source_r, source_w = os.pipe()
    sink_r, sink_w = os.pipe()
    wake_r, wake_w = os.pipe()
    try:
        os.write(source_w, frames)                     # 40 kB: less than a pipe holds, so no reader is needed yet
        os.write(wake_w, b"\0")
        stdio_filter._copy(source_r, sink_w, wake_r, stdio_filter.FilteredStdout())
        os.close(sink_w)
        got = b""
        while chunk := os.read(sink_r, 1 << 16):
            got += chunk
    finally:
        for fd in (source_r, source_w, sink_r, wake_r, wake_w):
            os.close(fd)
    assert [json.loads(x) for x in got.splitlines()] == [json.loads(x) for x in frames.splitlines()]
    assert _no_raw(got)
