"""PVE and PMG answer 2xx with a number JSON cannot write: every door hands the caller the vendor's own text.

PVE and PMG write their answers with Perl's JSON::XS, which spells an infinity and a NaN as the bare words `inf`,
`-inf` and `nan`. On PMG, that writer gives, byte for byte:

    {"big":inf,"inf":inf,"nan":nan,"ninf":-inf,"s":inf}

That is not JSON. Proximo reads such an answer: it reads the words only where a JSON value may stand, never inside a
string. No door writes NaN or an infinity, so every door says so and names the key path of the number. The door also
hands the caller the vendor's body text exactly as the vendor sent it. That text is one more fact (`text`) under the
word `ran_answer_unwritable`.

Nothing is made up in a number's place. When the answer holds a value Proximo withholds, the text is not handed over,
and the door says why. Any other body that is not JSON is unread.
"""
from __future__ import annotations

import json
from typing import Any

import pytest

import test_the_vendors_reason_reaches_every_door as rv
from conftest import DOOR_WAIT_SECONDS, door_line

vendor = rv.vendor
loopback = rv.loopback
DOORS = rv.DOORS

#: what the vendor's writer gives for these values, byte for byte, with two plain values beside them
ODD = b'{"data":{"big":inf,"inf":inf,"nan":nan,"ninf":-inf,"ok":1,"name":"a"}}'


def _ok(body: bytes, method: str = "GET") -> dict[str, Any]:
    return {"status": 200, "reason_phrase": "OK", "content_type": "application/json;charset=UTF-8",
            "method": method, "body": body}


def _facts(got: dict[str, Any]) -> dict[str, Any]:
    """The facts a door gave under `ran_answer_unwritable`: its structured copy, or MCP's fixed first line (and the
    sentence after it becomes `said`)."""
    if got["facts"] is not None:
        return got["facts"]
    first, _, rest = got["said"].partition("\n")
    word, _, facts = first.partition(" ")
    assert word == "ran_answer_unwritable" and rest, got["said"][:600]
    got["said"] = rest
    return {"code": word, **json.loads(facts)}


def _rows(path: str) -> list[dict[str, Any]]:
    return [json.loads(x) for x in open(path, encoding="utf-8") if x.strip()]


# --- the wire ----------------------------------------------------------------------------------------------------

def _wire_call(body: bytes, tmp_path) -> Any:
    from proximo.vendor import wire
    loop = rv._Vendor({**_ok(body), "path": "/nodes/pve1/status"}, "own")
    try:
        wire.ANSWER_TEXT.set(None)
        return wire.client("pve", rv._remote(loop, "pve", tmp_path)).call("GET", "/nodes/pve1/status", {})
    finally:
        loop.close()


@pytest.mark.parametrize("body,data", [
    (b'{"data":inf}', float("inf")),
    (b'{"data":[inf,-inf,1]}', [float("inf"), float("-inf"), 1]),
    (b'{"data":{"v":-inf}}', {"v": float("-inf")}),
    (b'{"data":{"s":"\\" inf ,","v":inf}}', {"s": '" inf ,', "v": float("inf")}),
], ids=["data", "list", "negative", "in-a-string"])
def test_the_bare_words_are_read_where_a_value_stands(body, data, tmp_path):
    from proximo.vendor import wire
    got = _wire_call(body, tmp_path)
    assert got == data
    assert wire.ANSWER_TEXT.get() == body.decode()


def test_nan_is_read_as_a_nan(tmp_path):
    from proximo.vendor import wire
    got = _wire_call(b'{"data":[nan]}', tmp_path)
    assert isinstance(got, list) and got[0] != got[0]
    assert wire.ANSWER_TEXT.get() == '{"data":[nan]}'


def test_the_words_inside_a_string_are_text_and_the_answer_is_json(tmp_path):
    from proximo.vendor import wire
    assert _wire_call(b'{"data":{"s":"inf nan"}}', tmp_path) == {"s": "inf nan"}
    assert wire.ANSWER_TEXT.get() is None


@pytest.mark.parametrize("word", ["infinity", "Inf", "NAN", "+inf", "-nan", "inf1", "nan_"])
def test_no_other_spelling_is_read(word, tmp_path):
    from proximo.vendor import wire
    with pytest.raises(wire.AnswerUnread) as caught:
        _wire_call(b'{"data":{"v":' + word.encode() + b'}}', tmp_path)
    assert caught.value.why == "it is not JSON (JSONDecodeError)"


def test_a_word_where_a_key_stands_is_not_read(tmp_path):
    from proximo.vendor import wire
    with pytest.raises(wire.AnswerUnread):
        _wire_call(b'{"data":{inf:1}}', tmp_path)


def _read(body: bytes) -> Any:
    """The wire's reading of a 2xx body, timed: (what it gave or the error it raised, seconds)."""
    import time

    import httpx

    from proximo.vendor import wire
    response = httpx.Response(200, content=body)
    started = time.monotonic()
    try:
        got: Any = wire._read_answer(response)
    except wire.AnswerUnread as exc:
        got = exc
    return got, time.monotonic() - started


@pytest.mark.parametrize("body", [b'\\"' * 1_000_000, b'"' + b"a" * 2_000_000],
                         ids=["escaped-quotes", "unclosed-string"])
@pytest.mark.timing
def test_a_long_body_that_is_not_json_is_unread_in_linear_time(body):
    """A string that never closes is scanned once: the reader does not start again two characters on."""
    from proximo.vendor import wire
    got, seconds = _read(body)
    assert isinstance(got, wire.AnswerUnread) and got.why == "it is not JSON (JSONDecodeError)", got
    assert seconds < 2, seconds


@pytest.mark.timing
def test_many_bare_words_are_read_in_linear_time():
    got, seconds = _read(b'{"data":[' + b"inf," * 200_000 + b"1]}")
    assert isinstance(got, dict) and len(got["data"]) == 200_001 and got["data"][0] == float("inf"), type(got)
    assert seconds < 2, seconds


# --- every door: a read ------------------------------------------------------------------------------------------

@pytest.mark.parametrize("door", DOORS)
def test_every_door_hands_the_vendors_text_for_a_read(door, loopback, tmp_path):
    loop = loopback(_ok(ODD), "read")
    got = rv._door(door, "read", loop, tmp_path)
    facts = _facts(got)
    text = facts.get("text")
    assert isinstance(text, str) and '"name":"a"' in text, (facts, got["said"][:600])
    for spelled in ('"ok":1', '"big":inf', '"inf":inf', '"nan":nan', '"ninf":-inf'):
        assert spelled in text, (spelled, text)
    assert text == ODD.decode()
    said = got["said"]
    assert "holds a number JSON cannot write" in said and "data.big" in said, said
    assert "not JSON" not in said and "could not be read" not in said, said
    assert facts == {"code": "ran_answer_unwritable", "ran": True, "text": ODD.decode()}, facts
    if door == "shell":
        assert got["exit"] == 0, said          # a read is 0 whatever it found
    if door == "rest":
        assert got["exit"] == 200, said


def test_the_five_doors_give_the_same_facts_for_a_read(loopback, tmp_path):
    loop = loopback(_ok(ODD), "read")
    facts = {}
    for door in DOORS:
        (tmp_path / door).mkdir()
        facts[door] = _facts(rv._door(door, "read", loop, tmp_path / door))
    assert all(f == facts["shell"] for f in facts.values()), facts
    assert facts["shell"]["text"] == ODD.decode()


# --- every door: a confirmed write -------------------------------------------------------------------------------

@pytest.mark.parametrize("door", DOORS)
def test_a_confirmed_write_answered_so_says_it_ran_and_hands_the_text(door, loopback, tmp_path):
    loop = loopback(_ok(ODD, "PUT"), "put")
    got = rv._door(door, "put", loop, tmp_path)
    facts = _facts(got)
    said = got["said"]
    assert said.find("the call ran") != -1 and said.find("the call ran") < said.find("holds a number"), said
    assert f"intent {facts['intent']}" in said and "do not send it again" in said, said
    assert facts["ran"] is True and facts["recorded"] is True and isinstance(facts["undo"], dict), facts
    assert facts["text"] == ODD.decode(), facts
    assert loop.writes == 1
    rows = _rows(got["ledger"])
    outcome = [r for r in rows if r.get("action") == "execute" and r.get("outcome") == "ok"
               and r["detail"].get("intent") == facts["intent"]]
    assert len(outcome) == 1, rows
    if door == "shell":
        assert got["exit"] == 0, said
    if door == "rest":
        assert got["exit"] == 200, said


def test_the_outcome_row_has_the_form_of_an_ordinary_answers(loopback, tmp_path):
    """The ledger's rows for a write answered so are the rows an ordinary answer leaves, in the same form."""
    def detail_keys(body: bytes, where: str) -> list[tuple[str, str, list[str]]]:
        (tmp_path / where).mkdir()
        got = rv._door("shell", "put", loopback(_ok(body, "PUT"), "put"), tmp_path / where)
        return [(r["action"], r.get("outcome"), sorted(r["detail"])) for r in _rows(got["ledger"])
                if "path" in r]                      # the rows of the call; a row about the door has `part`
    plain = detail_keys(b'{"data":null}', "plain")
    assert plain and detail_keys(ODD, "odd") == plain


def test_the_five_doors_give_the_same_facts_for_a_write(loopback, tmp_path):
    loop = loopback(_ok(ODD, "PUT"), "put")
    facts = {}
    for door in DOORS:
        (tmp_path / door).mkdir()
        f = _facts(rv._door(door, "put", loop, tmp_path / door))
        facts[door] = {k: v for k, v in f.items() if k not in ("intent", "undo")}   # each call its own intent
        assert set(f) == {"code", "ran", "intent", "undo", "recorded", "text"}, f
    assert all(f == facts["shell"] for f in facts.values()), facts


# --- a withheld value --------------------------------------------------------------------------------------------

#: the config's answer with the cloud-init password beside the odd number: `cipassword` is withheld on this path
MARK = b"held-" + b"marker-9c1"       # made up, written in two parts so no scanner reads it as a real one
HELD = b'{"data":{"cipassword":"' + MARK + b'","v":inf,"ok":1}}'


@pytest.mark.parametrize("door", DOORS)
def test_an_answer_holding_a_withheld_value_hands_no_text(door, loopback, tmp_path):
    loop = loopback(_ok(HELD, "PUT"), "put")
    got = rv._door(door, "put", loop, tmp_path)
    facts = _facts(got)
    assert MARK not in got["raw"], got["raw"][:600]
    assert facts["text"] is None, facts
    said = got["said"]
    assert "holds a withheld value, so its text is not shown" in said, said
    assert "the call ran" in said and "holds a number JSON cannot write" in said, said
    assert loop.writes == 1


# --- a key said twice ----------------------------------------------------------------------------------------------

#: `data` twice: the reader keeps the last, which holds nothing withheld, while the text holds the first, a password
TWICE = b'{"data":{"cipassword":"repeated key marker"},"data":{"v":inf}}'
#: the same key in two different objects is no repeat: the text is shown
NESTED = b'{"data":{"v":inf,"x":{"v":1,"data":2}}}'


def _objects(n: int) -> bytes:
    return b'{"data":[' + b'{"a":inf,"b":1,"c":"x"},' * n + b'{"a":1,"a":2}]}'


def _work(n: int) -> tuple[int, float]:
    """What reading `n` objects COSTS, not how long it took on a busy box. It gives two numbers:
    - The calls that the read made, Python's and C's. A repeated-key check that looks back over the earlier objects
      makes one more call for each of them.
    - The CPU seconds that this thread spent. A quadratic step inside one C call does not show in a call count, and
      a clock on the wall does not show it either."""
    import sys
    import time

    import httpx

    from proximo.vendor import wire
    response = httpx.Response(200, content=_objects(n))
    calls = [0]

    def count(frame, event, arg):
        if event in ("call", "c_call"):
            calls[0] += 1
    cpu = time.thread_time()
    sys.setprofile(count)
    try:
        got = wire._read_answer(response)
    finally:
        sys.setprofile(None)
    spent = time.thread_time() - cpu
    assert isinstance(got, dict) and len(got["data"]) == n + 1 and got["data"][-1] == {"a": 2}, type(got)
    return calls[0], spent


@pytest.mark.timing
def test_many_objects_are_read_for_a_repeated_key_in_linear_time():
    """Four times the objects cost about four times the work: the calls (counted, exact) and the CPU time (the least
    of three tries each, so a stall in one is not the answer). Quadratic work is sixteen times, far past the bounds."""
    calls_small, _ = _work(1_000)
    calls_large, _ = _work(4_000)
    assert calls_large < 4.4 * calls_small, (calls_small, calls_large)
    small, large = 5_000, 20_000
    cpu_small = min(_work(small)[1] for _ in range(3))
    cpu_large = min(_work(large)[1] for _ in range(3))
    assert cpu_large < 9 * max(cpu_small, 0.001), (cpu_small, cpu_large)


@pytest.mark.parametrize("door", DOORS)
def test_an_answer_that_repeats_a_key_hands_no_text(door, loopback, tmp_path):
    loop = loopback(_ok(TWICE, "PUT"), "put")
    got = rv._door(door, "put", loop, tmp_path)
    facts = _facts(got)
    assert b"repeated key marker" not in got["raw"], got["raw"][:600]
    assert facts["text"] is None, facts
    said = got["said"]
    assert "the answer repeats a key, so its text is not shown" in said, said
    assert "the call ran" in said and "holds a number JSON cannot write" in said, said
    assert loop.writes == 1


@pytest.mark.parametrize("door", DOORS)
def test_an_answer_with_no_repeated_key_still_hands_its_text(door, loopback, tmp_path):
    loop = loopback(_ok(NESTED), "read")
    got = rv._door(door, "read", loop, tmp_path)
    assert _facts(got)["text"] == NESTED.decode()
    assert "repeats a key" not in got["said"], got["said"]


# --- the text is the vendor's, byte for byte ---------------------------------------------------------------------

SPACED = b'{ "data" :{"z":  inf ,\n "a" : 1,"m":[ -inf,nan ] } , "x":"y" }'


@pytest.mark.parametrize("door", DOORS)
def test_the_text_is_the_vendors_own_spacing_and_order(door, loopback, tmp_path):
    loop = loopback(_ok(SPACED), "read")
    got = rv._door(door, "read", loop, tmp_path)
    assert _facts(got)["text"] == SPACED.decode()
    assert "data.z" in got["said"], got["said"]


# --- hidden characters -------------------------------------------------------------------------------------------

#: a raw U+202E inside a string, as JSON::XS with utf8 writes it, and an ESC, which it writes as its escape
HIDDEN = '{"data":{"s":"a\u202eb \\u001b[31m c","v":inf}}'.encode()


@pytest.mark.parametrize("door", DOORS)
def test_a_hidden_character_in_the_text_comes_out_escaped(door, loopback, tmp_path):
    loop = loopback(_ok(HIDDEN), "read")
    got = rv._door(door, "read", loop, tmp_path)
    for raw in ("\u202e".encode(), b"\x1b"):
        assert raw not in got["raw"], (raw, got["raw"][:600])
    assert _facts(got)["text"] == HIDDEN.decode()     # the value is the vendor's; only its writing is escaped


# --- the read taken before a write -------------------------------------------------------------------------------

@pytest.mark.parametrize("spelled", [b"inf", b"NaN"], ids=["inf", "NaN"])
def test_a_read_before_a_write_holding_such_a_number_is_held_as_a_nan_is(spelled, loopback, tmp_path):
    """The read before a write that holds the vendor's `inf` comes to what one holding `NaN` (Python's spelling) comes
    to: the undo row cannot be written, so the mutation does not run, and the sentence says why."""
    loop = loopback(_ok(b'{"data":{"description":"old","v":' + spelled + b"}}"), "readback")
    got = rv._door("shell", "put", loop, tmp_path)
    assert got["exit"] == 2, got["said"]
    assert "holds a number the undo record cannot keep" in got["said"], got["said"]
    assert "the mutation was not sent, and its approval is not spent" in got["said"], got["said"]
    assert loop.writes == 0


def test_a_read_back_holding_such_a_number_is_refused_before_the_approval_is_spent(
        armed_remote, monkeypatch, tmp_path):
    """The read-back is refused BEFORE anything is spent: no write, the grant still there, and the same grant runs the
    call once the record reads back whole, with no new approval."""
    import os

    import test_undo_writes_back_what_the_receipt_captured as cu
    from proximo.core import engine, gates, planner
    from proximo.errors import ProximoError
    grants = tmp_path / "grants"
    grants.mkdir()
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(grants))
    row = cu._row_of("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config")
    w = cu._wire(monkeypatch, cu.QEMU)
    args = {"memory": "8192", "digest": cu.QEMU["digest"]}          # the call as the plan names it, its lock with it
    planned = planner.plan(row, dict(args), cu.QEMU_PATH, config=armed_remote)
    grant = grants / os.path.basename(gates.grant_path(planned["consent_id"]) or "")
    grant.touch()
    w.records = [{**cu.QEMU, "balloon": float("inf")}]
    with pytest.raises(ProximoError) as caught:
        engine.execute(row, dict(args), config=armed_remote, path=cu.QEMU_PATH)
    assert w.mutations() == [] and grant.exists()
    said = str(caught.value)
    assert "holds a number the undo record cannot keep" in said, said
    assert "the mutation was not sent, and its approval is not spent" in said, said
    rows = cu._rows()
    assert not any(r["action"] == "undo_point" for r in rows), rows
    assert rows[-1]["action"] == "refuse" and rows[-1]["detail"]["needs"] == "undo", rows[-1]
    w.records = [cu.QEMU]
    out = engine.execute(row, dict(args), config=armed_remote, path=cu.QEMU_PATH)
    assert out["undo"]["captured"] is True and len(w.mutations()) == 1 and not grant.exists()


# --- nothing is cut for size -------------------------------------------------------------------------------------

LONG = b'{"data":{"v":inf,"s":"' + b"x" * 300_000 + b'"}}'


@pytest.mark.parametrize("door", ["shell", "mcp-http", "rest", "a2a"])
def test_a_long_text_is_handed_whole(door, loopback, tmp_path):
    loop = loopback(_ok(LONG), "read")
    got = rv._door(door, "read", loop, tmp_path)
    assert _facts(got)["text"] == LONG.decode()


def test_a_long_text_is_handed_whole_over_stdio(loopback, tmp_path):
    """The stdio door, its stderr drained to a file: the door logs each failed call there (never its text: the last
    assertion), and a pipe nobody reads would hold the door."""
    import subprocess
    import sys
    loop = loopback(_ok(LONG), "read")
    env = rv.deep._env(loop, tmp_path)
    with open(tmp_path / "stderr", "wb") as err:
        p = subprocess.Popen([sys.executable, "-m", "proximo.doors.mcp.stdio"], stdin=subprocess.PIPE,
                             stdout=subprocess.PIPE, stderr=err, env=env)
        assert p.stdin is not None and p.stdout is not None

        def said() -> str:
            return (tmp_path / "stderr").read_text(errors="replace")

        def send(message: dict[str, Any]) -> None:
            assert p.stdin is not None
            p.stdin.write(json.dumps(message).encode() + b"\n")
            p.stdin.flush()
        try:
            send({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                  "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                             "clientInfo": {"name": "test", "version": "0"}}})
            door_line(p, said)
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            tool, args = rv._tool("read")
            args = {k: v for k, v in args.items() if k != "remote"}   # this door has one remote
            send({"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {"name": tool, "arguments": args}})
            while "id" not in (frame := json.loads(door_line(p, said))):
                pass
        finally:
            p.stdin.close()
            p.wait(DOOR_WAIT_SECONDS)
    result = frame["result"]
    assert result.get("isError"), result
    got = {"said": result["content"][0]["text"], "facts": None}
    assert _facts(got)["text"] == LONG.decode()
    assert b"x" * 1000 not in (tmp_path / "stderr").read_bytes()
