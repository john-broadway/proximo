"""The chain is total over what the file already holds.

A bare `Ledger(path)` has no key. If it could write onto an HMAC-keyed chain, the file would hold two
algorithms. A start that read only the unkeyed TAIL would then seal the whole file as unkeyed. Three
rules prevent that, and each has a test here:

- The writer looks at the chain that it appends to.
- The mode detector reads the whole file.
- `verify_chain` walks a file of two algorithms row by row.

A test of a writer's refusal also asserts that the file did not change.
"""
from __future__ import annotations

import json
import os

import pytest

from conftest import DOOR_WAIT_SECONDS
from proximo.core import ledger as L
from proximo.core.ledger import Ledger, LedgerConfig
from proximo.core.ledger_open import open_ledger


def _rows(path: str) -> list[dict]:
    with open(path, encoding="utf-8") as f:
        return [json.loads(x) for x in f if x.strip()]


def _keyed(tmp_path):
    config = LedgerConfig(ledger_log_path=str(tmp_path / "audit.log"))
    led = open_ledger(config)
    led.record("execute", path="/a", change=True)
    led.record("execute", path="/b", change=True)
    return config, led


# --- the writer looks at the chain it is appending to ---------------------------------------

def test_a_bare_ledger_on_a_keyed_chain_is_refused_and_the_chain_is_untouched(tmp_path):
    """A bare constructor on a keyed chain must refuse, not append."""
    config, led = _keyed(tmp_path)
    before = open(config.ledger_log_path, "rb").read()
    with pytest.raises(ValueError, match="open_ledger"):
        Ledger(config.ledger_log_path).record("execute", path="/c", change=True)
    assert open(config.ledger_log_path, "rb").read() == before
    assert led.verify().ok
    assert L.find_rotation_archive(config.ledger_log_path) is None


def test_a_keyed_writer_on_an_unkeyed_chain_is_refused_too(tmp_path):
    """The mirror direction. open_ledger migrates; a constructor never does."""
    path = str(tmp_path / "audit.log")
    Ledger(path).record("x", path="/a")
    before = open(path, "rb").read()
    with pytest.raises(ValueError, match="open_ledger"):
        Ledger(path, key=b"k" * 32).record("x", path="/b")
    assert open(path, "rb").read() == before


def test_a_matching_writer_still_appends(tmp_path):
    """The guard is about MISMATCH: the same-alg constructor path (reads, tests, tools that hold
    the key) keeps working, because refusing it would make every existing caller a migration."""
    config, led = _keyed(tmp_path)
    Ledger(config.ledger_log_path, key=led.key).record("execute", path="/c", change=True)
    assert led.verify().ok and len(_rows(config.ledger_log_path)) == 3


def test_an_empty_file_takes_either_writer(tmp_path):
    path = str(tmp_path / "audit.log")
    Ledger(path, key=b"k" * 32).record("x", path="/a")
    assert _rows(path)[0]["alg"] == "hmac-sha256"


# --- the detector reads the whole file, and says "mixed" when it is -------------------------

def _mixed(tmp_path) -> tuple[str, bytes]:
    """Keyed rows, then unkeyed rows chained onto them by hand. The writer refuses this, so the
    test forges the lines itself. A ledger on disk can have this shape from an older Proximo, and
    this code must read it."""
    config, led = _keyed(tmp_path)
    prev = led.head()
    with open(config.ledger_log_path, "a", encoding="utf-8") as f:
        for i in range(3):
            body = {"ts": "t", "action": "shell", "target": f"/u{i}", "mutation": True,
                    "outcome": "ok", "detail": {}}
            entry = {**body, "prev_hash": prev, "entry_hash": L._hash(body, prev, None)}
            f.write(json.dumps(entry, separators=(",", ":")) + "\n")
            prev = entry["entry_hash"]
    return config.ledger_log_path, led.key


def test_detect_mode_reports_mixed(tmp_path):
    path, _ = _mixed(tmp_path)
    assert L.detect_mode(path) == "mixed"


def test_open_ledger_seals_a_mixed_chain_and_the_custody_row_tells_the_truth(tmp_path):
    """A custody row that said `prev_alg: sha256` about a file with HMAC rows would be false. A seam
    must be recorded as what it is, with the line the algorithm changed on."""
    path, key = _mixed(tmp_path)
    with pytest.warns(UserWarning, match="mixed"):
        led = open_ledger(LedgerConfig(ledger_log_path=path))
    archive = L.find_rotation_archive(path)
    assert archive and archive.endswith(tuple("0123456789abcdef"))
    genesis = _rows(path)[0]
    assert genesis["action"] == "ledger_rotate"
    assert genesis["detail"]["prev_alg"] == "mixed"
    assert genesis["detail"]["seam_line"] == 3  # rows 1-2 keyed, row 3 is the first unkeyed
    assert led.verify().ok
    # the archive's seal is chained with the TAIL's alg (the only one that can extend the tail)
    assert _rows(archive)[-1]["action"] == "ledger_rotate" and "alg" not in _rows(archive)[-1]


# --- an archive is provable, not just intact --------------------------------------------------

def test_verify_chain_walks_a_mixed_archive_per_row(tmp_path):
    path, key = _mixed(tmp_path)
    v = L.verify_chain(path, key)
    assert v.ok and v.entries == 5
    assert v.segments == (("hmac-sha256", 2), ("sha256", 3))


def test_verify_chain_sees_its_own_failure(tmp_path):
    """CONTROL: an altered row in the keyed segment, and the wrong key, both go red at the row."""
    path, key = _mixed(tmp_path)
    rows = _rows(path)
    rows[1]["path"] = "/tampered"
    with open(path, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(r, separators=(",", ":")) + "\n" for r in rows)
    v = L.verify_chain(path, key)
    assert not v.ok and v.broken_at == 2
    assert not L.verify_chain(path, b"w" * 32).ok


def test_verify_chain_refuses_a_keyed_row_without_a_key(tmp_path):
    path, _ = _mixed(tmp_path)
    v = L.verify_chain(path, None)
    assert not v.ok and v.broken_at == 1 and "key" in v.reason


def test_the_door_can_verify_an_archive(tmp_path, monkeypatch):
    """proximo_ledger_verify(archive=<name>): older rows of an estate live in a sealed archive, and an
    operator can prove them only if the tool verifies that file too."""
    from proximo.core import tools as door
    path, key = _mixed(tmp_path)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", path)
    open_ledger(LedgerConfig(ledger_log_path=path))         # seals + rotates
    archive = L.find_rotation_archive(path)
    out = door.ledger_verify(archive=os.path.basename(archive))
    assert out["ok"] and out["segments"] == [["hmac-sha256", 2], ["sha256", 4]]
    assert door.ledger_verify()["ok"]                        # no archive named: the live log
    with pytest.raises(Exception, match="beside the ledger"):
        door.ledger_verify(archive="/etc/passwd")             # only siblings of the ledger


def test_verify_chain_refuses_a_row_after_the_seal(tmp_path):
    """The seal of an archive is its last row. A row appended after `ledger_rotate{sealed:true}` is
    not ok, however well it chains. Same rule as verify()."""
    path, key = _mixed(tmp_path)
    open_ledger(LedgerConfig(ledger_log_path=path))
    archive = L.find_rotation_archive(path)
    assert L.verify_chain(archive, key).ok
    rows = _rows(archive)
    prev = rows[-1]["entry_hash"]
    body = {"ts": "t", "action": "shell", "target": "/late", "mutation": True, "outcome": "ok", "detail": {}}
    with open(archive, "a", encoding="utf-8") as f:
        f.write(json.dumps({**body, "prev_hash": prev, "entry_hash": L._hash(body, prev, None)},
                           separators=(",", ":")) + "\n")
    v = L.verify_chain(archive, key)
    assert not v.ok and v.broken_at == len(rows) + 1 and "seal" in v.reason


def test_no_row_of_a_doors_session_follows_its_door_end(tmp_path):
    """`door_end` written as a door's last row (`last=True`): no row of that door's session is written after it.
    So a call still running when a door ends on SIGTERM never lands after its end. The end is the session's: a
    writer in the same process outside it (another thread, the door's caller once it returns) goes on writing."""
    import contextvars
    import threading

    from proximo.errors import ProximoError
    log = Ledger(str(tmp_path / "audit.log"))
    session = L.open_session()
    try:
        in_session = contextvars.copy_context()          # what a call the door runs carries (anyio copies it)
        log.record("door_end", part="door/mcp-stdio", last=True)
        with pytest.raises(ProximoError, match="no row is written after it"):
            log.record("execute", path="/late", change=True)
        with pytest.raises(ProximoError, match="no row is written after it"):
            in_session.run(log.record, "execute", path="/late-worker", change=True)
        other: list[BaseException | None] = []

        def elsewhere() -> None:          # a thread of the embedder's own: no session in its context
            try:
                log.record("embedder.row", path="/elsewhere")
                other.append(None)
            except ProximoError as e:     # the refusal, carried to the assert
                other.append(e)
        t = threading.Thread(target=elsewhere)
        t.start()
        t.join()
        assert other == [None], other
    finally:
        L.close_session(session)
    log.record("execute", path="/after-return")
    assert [L.subject(json.loads(x)) for x in open(tmp_path / "audit.log")] == [
        (None, "door/mcp-stdio"), ("/elsewhere", None), ("/after-return", None)]


def test_a_session_ended_from_another_thread_names_its_session(tmp_path):
    """SIGTERM's way out runs on a thread of its own, whose context carries no session: it names the session it
    ends, and the session's own calls are the ones held."""
    import threading

    from proximo.errors import ProximoError
    log = Ledger(str(tmp_path / "audit.log"))
    session = L.open_session()
    try:
        sid = L.current_session()
        t = threading.Thread(target=lambda: log.record("door_end", part="door/mcp-stdio", last=True, session=sid))
        t.start()
        t.join()
        with pytest.raises(ProximoError, match="no row is written after it"):
            log.record("execute", path="/late", change=True)
    finally:
        L.close_session(session)
    log.record("execute", path="/after-return")


def test_a_last_row_outside_any_session_is_refused(tmp_path):
    """`last=True` ends a session; with none to end it would end nothing, so it is refused, not ignored."""
    log = Ledger(str(tmp_path / "audit.log"))
    with pytest.raises(ValueError, match="no session"):
        log.record("door_end", part="door/mcp-stdio", last=True)


_BESIDE_THE_DOOR = r'''
import http.server, json, os, sys, threading, time
d = os.environ["BESIDE_DIR"]
TOKEN = "test@pam!t=00000000-0000-0000-0000-000000000000"


class Vendor(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"data": [{"node": "pve1"}]}'
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Vendor)
threading.Thread(target=server.serve_forever, daemon=True).start()
for name in ("token", "arm"):
    with open(os.path.join(d, name), "w") as f:
        f.write(TOKEN)
    os.chmod(os.path.join(d, name), 0o600)
with open(os.path.join(d, "sites.toml"), "w") as f:       # one remote: the loopback vendor
    f.write('[sites.lab.pve]\nproduct = "pve"\n'
            f'base_url = "http://127.0.0.1:{server.server_address[1]}/api2/json"\n'
            f'token_path = "{os.path.join(d, "token")}"\narm_source = "{os.path.join(d, "arm")}"\n')
os.chmod(os.path.join(d, "sites.toml"), 0o600)
os.environ.update(PROXIMO_SITES=os.path.join(d, "sites.toml"), PROXIMO_LEDGER_LOG=os.path.join(d, "audit.log"))
from proximo.doors.mcp import stdio
from proximo.core.ledger import LedgerConfig
from proximo.core.ledger_open import open_ledger
stdin_r, stdin_w = os.pipe()
os.dup2(stdin_r, 0)
refused, stop = [], threading.Event()


def beside():
    ledger = open_ledger(LedgerConfig.from_environment())
    while not stop.is_set():
        try:
            ledger.record("embedder.row", path="/beside")
        except Exception as e:
            refused.append(f"{type(e).__name__}: {e}")
        time.sleep(0.002)


writer = threading.Thread(target=beside)
writer.start()
threading.Timer(1.0, os.close, args=(stdin_w,)).start()     # stdin EOF: the door ends and returns
code = stdio.main([])
time.sleep(0.5)
stop.set()
writer.join()
with open(os.path.join(d, "said.json"), "w") as f:      # not stdout: the SDK's stdio server may close it on return
    json.dump({"code": code, "refused": refused}, f)
'''


@pytest.mark.parametrize("run", range(3))
def test_a_writer_beside_the_stdio_door_in_its_process_is_never_held_by_its_end(tmp_path, run):
    """The stdio door runs in a process where another thread writes ledger rows. The door ends on stdin EOF and
    returns: `door_end` is written, the other thread's rows are never refused, and they go on after it."""
    import subprocess
    import sys
    env = {k: v for k, v in os.environ.items() if not k.startswith("PROXIMO_") or k == "PROXIMO_ENV_FILE"}
    env["PROXIMO_LEDGER_LOG"] = str(tmp_path / "audit.log")    # the script sets the same path again
    env["BESIDE_DIR"] = str(tmp_path)
    p = subprocess.run([sys.executable, "-"], input=_BESIDE_THE_DOOR.encode(), env=env, capture_output=True,
                       timeout=DOOR_WAIT_SECONDS)   # the script on stdin; it then gives the door its own
    assert p.returncode == 0, p.stderr.decode(errors="replace")[-800:]
    said = json.loads((tmp_path / "said.json").read_text())
    assert said == {"code": 0, "refused": []}, said
    actions = [json.loads(x)["action"] for x in open(tmp_path / "audit.log", encoding="utf-8")]
    assert "door_end" in actions, actions[-5:]
    assert actions.index("door_end") < len(actions) - 1 and actions[-1] == "embedder.row", actions[-5:]


def test_seal_of_a_mixed_ledger_survives_a_row_torn_inside_a_multibyte_character(tmp_path):
    # `_algorithms` feeds `seam_line`. A row cut mid-character is no entry there, as it is none anywhere
    # else. It must not raise out of the seal (a read without errors="surrogateescape" would raise)
    path, key = _mixed(tmp_path)
    with open(path, "rb") as f:
        lines = f.read().splitlines(keepends=True)
    torn = b'{"ts":"t","action":"shell","path":"/caf\xc3\n'      # \xc3 opens a two-byte character, then ends
    lines.insert(len(lines) - 2, torn)                                  # inside the unkeyed tail
    with open(path, "wb") as f:
        f.write(b"".join(lines))
    assert L.detect_mode(path) == "mixed"
    archive, head = L.seal_and_rotate(path, key)
    assert archive and head
