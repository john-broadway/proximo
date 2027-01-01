"""A test that starts a door as a process waits for its ready signal with the one limit of `conftest.py`.

A loaded box makes a door slow: that does not fail a test. A door that ends early fails it at once, with what the
door said. A door that never becomes ready fails it at the limit. The doors here are stand-ins, so each of
these cases is certain.
"""
from __future__ import annotations

import ast
import pathlib
import re
import socket
import subprocess
import sys

import pytest

from conftest import DOOR_WAIT_SECONDS, answers_http, door_line, wait_for_door

_HERE = pathlib.Path(__file__)


@pytest.fixture
def stand_in(tmp_path):
    """Start Python code in the place of a door: (the process, what it wrote on stderr)."""
    started = []

    def start(code: str):
        with open(tmp_path / "stderr", "wb") as err:
            started.append(subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=err))  # noqa: S603
        return started[-1], lambda: (tmp_path / "stderr").read_text()
    yield start
    for proc in started:
        proc.kill()
        proc.wait()
        proc.stdout.close()


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


_ENDS = "import sys; print('no token file', file=sys.stderr); sys.exit(3)"
_HANGS = "import sys, time; print('still here', file=sys.stderr, flush=True); time.sleep(600)"
_SERVES = """
import http.server, time
time.sleep(1)
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(401); self.end_headers()
http.server.HTTPServer(("127.0.0.1", {port}), H).serve_forever()
"""


def test_a_network_door_that_is_slow_and_then_answers_passes(stand_in):
    """The answer is a refusal (401): it is an answer."""
    port = _free_port()
    proc, said = stand_in(_SERVES.format(port=port))
    wait_for_door(proc, answers_http(port), said)
    assert proc.poll() is None


def test_a_network_door_that_never_answers_fails_at_the_limit(stand_in):
    proc, said = stand_in(_HANGS)
    wait_for_door(proc, lambda: "still here" in said(), said)
    with pytest.raises(pytest.fail.Exception, match=r"not ready in 1 seconds: still here"):
        wait_for_door(proc, answers_http(_free_port()), said, limit=1)
    assert proc.poll() is None              # it failed for the limit, not for an end of the door


def test_a_network_door_that_ends_fails_with_what_it_said(stand_in):
    """The limit is the one of the suite: a wait that did not look at the process would say `not ready`."""
    proc, said = stand_in(_ENDS)
    with pytest.raises(pytest.fail.Exception, match=r"ended with 3 before it was ready: no token file"):
        wait_for_door(proc, answers_http(_free_port()), said)


def test_a_stdio_door_that_is_slow_and_then_answers_passes(stand_in):
    proc, said = stand_in("import time; time.sleep(1); print('{}', flush=True); time.sleep(600)")
    assert door_line(proc, said) == b"{}\n"
    assert proc.poll() is None


def test_a_stdio_door_that_never_answers_fails_at_the_limit(stand_in):
    proc, said = stand_in(_HANGS)
    wait_for_door(proc, lambda: "still here" in said(), said)
    with pytest.raises(pytest.fail.Exception, match=r"wrote no line in 1 seconds: still here"):
        door_line(proc, said, limit=1)


def test_a_stdio_door_that_ends_fails_with_what_it_said(stand_in):
    proc, said = stand_in(_ENDS)
    with pytest.raises(pytest.fail.Exception, match=r"ended with 3 before it answered.*no token file"):
        door_line(proc, said)


# --- each test uses it ----------------------------------------------------------------------------------------

_STARTS_A_DOOR = re.compile(r'"-m",\s*(module|"proximo\.doors\.)|StdioServerParameters\(|from proximo\.doors')
_CALLS = {"run", "wait_for"}            # subprocess.run, asyncio.wait_for


def _own_limits(text: str) -> list[str]:
    """Each wait for a door that a test file ends by a number of its own."""
    found = [f"line {n}: a poll of its own" for n, line in enumerate(text.splitlines(), 1)
             if "except httpx.TransportError" in line]
    if not _STARTS_A_DOOR.search(text):
        return found
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in _CALLS:
            if '["bash"' in (ast.get_source_segment(text, node) or ""):
                continue                    # a script of the shell, not a door
            found += [f"line {k.value.lineno}: timeout={k.value.value}" for k in node.keywords
                      if k.arg == "timeout" and isinstance(k.value, ast.Constant)]
    return found


def test_no_test_of_a_door_process_has_a_limit_of_its_own():
    found = {p.name: own for p in sorted(_HERE.parent.parent.rglob("test_*.py"))
             if p != _HERE and (own := _own_limits(p.read_text(encoding="utf-8")))}
    assert found == {}, "\n".join(f"{name}: {own}" for name, own in found.items())


def test_the_check_above_sees_each_form():
    door = 'subprocess.run([sys.executable, "-m", "proximo.doors.shell"], timeout={})\n'
    assert _own_limits(door.format("20")) == ["line 1: timeout=20"]
    assert _own_limits(door.format("DOOR_WAIT_SECONDS")) == []
    assert _own_limits("p = StdioServerParameters()\nasyncio.wait_for(s.initialize(), timeout=30)\n") == [
        "line 2: timeout=30"]
    assert _own_limits("try:\n    get()\nexcept httpx.TransportError:\n    pass\n") == ["line 3: a poll of its own"]
    assert DOOR_WAIT_SECONDS >= 120
