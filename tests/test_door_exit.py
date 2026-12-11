"""THE EXIT: every answer leaves a door whole. This file drives hostile inputs through every tool and
asserts the refusals (absurd input refused by its input check, never quoted back; hidden characters
escaped), plus `proximo-core consent show` (the operator's view of a refused proposal)."""
# ruff: noqa: E501, S311, B023  -- adversarial fixtures: seeded generators and long literal rows are the point
from __future__ import annotations

import asyncio
import json
import os
from dataclasses import dataclass

import pytest

import test_hidden_characters_in_vendor_data as thc
from proximo.core.doors import cli
from proximo.core.doors import mcp as door
from proximo.core.engine import engine, rawdoor
from proximo.core.engine.errors import ProximoError
from proximo.core.vendor import wire


@dataclass(frozen=True)
class _Cfg(wire.Plane):
    audit_log_path: str = ""
    audit_key_path: str | None = None


class _Wire:
    def __init__(self, body):
        self.body = body

    def call(self, method, path, params=None):
        return self.body(method, path) if callable(self.body) else self.body


@pytest.fixture
def server(monkeypatch, tmp_path):
    for var in [v for v in os.environ if v.startswith("PROXIMO_") and v != "PROXIMO_ENV_FILE"]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_AUDIT_LOG", str(tmp_path / "audit.log"))
    return door.build_server()


def _call(server, name, args):
    """(text, structured) of an answer, or (the refusal's text, None)."""
    try:
        res = asyncio.run(server.call_tool(name, args))
    except Exception as e:  # noqa: BLE001 -- the SDK wraps a refusal; its text is what the model reads
        return str(e), None
    structured = getattr(res, "structured_content", None)
    if structured is None and isinstance(res, tuple):
        structured = res[1]
    blocks = res if isinstance(res, list) else getattr(res, "content", None) or res[0]
    return blocks[0].text, structured


# --- hostile input through every tool ---------------------------------------------------------------------------

def test_a_refusal_is_bounded_whatever_the_cause(server):
    """Absurd input is refused by its input check, never quoted back: the refusal holds no stretch of it."""
    for tool, args, hostile in (
            ("proximo_nope" * 5000, {}, "proximo_nope" * 20),
            ("proximo_read", {"plane": "pve", "path": "/x", **{f"bad{i}": 1 for i in range(1000)}}, "bad500"),
            ("proximo_read", {"plane": "pve", "path": "/" + "a" * 50000}, "a" * 200),
            ("proximo_plan", {"plane": "pve", "method": "Z" * 60000, "path": "/x"}, "Z" * 200),
            ("proximo_call", {"plane": "pve", "method": "undo", "path": "f" * 60000}, "f" * 200),
            ("audit_verify", {"path": "Z" * 60000}, "Z" * 200), ("proximo_find", {"query": "", "plane": "x" * 60000}, "x" * 200)):
        text, structured = _call(server, tool, args)
        assert structured is None and hostile not in text, (tool[:20], len(text.encode()))
        assert len(text.encode()) <= 512, (tool[:20], len(text.encode()))   # the sentence and at most 128 of the caller's


def test_an_undeclared_argument_is_one_fixed_sentence_and_at_most_three_names(server):
    text, _ = _call(server, "proximo_read", {"plane": "pve", "path": "/version", **{f"bad{i}": "z" * 200 for i in range(1000)}})
    assert text.startswith("Error executing tool proximo_read: unexpected arguments: bad") and "(and 997 more)" in text
    assert len(text) < 200 and "zzzz" not in text
    text, _ = _call(server, "proximo_read", {"plane": "pve", "path": "/version", "fields": 5})
    assert "invalid arguments: fields" in text


def test_the_unknown_tool_is_cut_on_the_mcp_door_and_on_the_dispatch_door():
    from proximo.core.doors import dispatch
    from proximo.core.doors.mcpcompat import make_server
    srv = make_server("t", "0")
    with pytest.raises(Exception) as e:
        asyncio.run(srv.call_tool("x" * 90000, {}))
    assert "90000 characters" in str(e.value) and "x" * 41 not in str(e.value)
    with pytest.raises(dispatch.DispatchError) as d:
        asyncio.run(dispatch.call_on(door.build_server(), "y" * 90000, {}))
    assert len(d.value.message) < 100 and d.value.status == 404


# --- consent show: the operator's whole view -----------------------------------------------------------------------

def _refused_call(armed_plane, tmp_path, monkeypatch, args, method="PUT", tmpl="/nodes/{node}/qemu/{vmid}/config",
                  path="/nodes/pve1/qemu/100/config"):
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(tmp_path / "grants"))
    (tmp_path / "grants").mkdir(exist_ok=True)
    row = engine.Row(**{**engine.resolve("pve", method, tmpl).__dict__, "tier": "read-back"})
    plan = engine.plan(row, args, path, cfg=armed_plane)
    with pytest.raises(ProximoError):
        engine.execute(row, args, cfg=armed_plane, path=path)
    return plan["consent_id"]


def test_consent_show_prints_every_value_whole_as_typed_json_and_reproduces_the_id(armed_plane, tmp_path, monkeypatch, capsys):
    args = {"args": "x" * 300 + " -chardev socket,path=/etc/shadow ATTACKER", "memory": 4096, "onboot": True,
            "delete": None, "net0": {"model": "virtio", "tag": 7}}
    cid = _refused_call(armed_plane, tmp_path, monkeypatch, args)
    assert cli.main(["consent", "show", cid]) == cli.EXIT_OK
    shown = json.loads(capsys.readouterr().out)
    assert shown["args"] == args                                   # whole, and int/bool/None/dict as typed
    assert shown["consent_id"] == cid and shown["reproduces_id"] is True and shown["fingerprinted"] == []
    assert shown["address"] == "PUT /nodes/{node}/qemu/{vmid}/config" and shown["called"] == "/nodes/pve1/qemu/100/config"
    assert cli.main(["consent", "show", cid[:12]]) == cli.EXIT_OK                     # a unique prefix is enough


def test_the_model_sees_names_and_hashes_and_the_operator_sees_the_values(armed_plane, tmp_path, monkeypatch, capsys):
    tail = " -chardev socket,path=/etc/shadow ATTACKER"
    args = {"args": "x" * 300 + tail}
    cid = _refused_call(armed_plane, tmp_path, monkeypatch, args)
    row = engine.Row(**{**engine.resolve("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config").__dict__, "tier": "read-back"})
    plan = engine.plan(row, args, "/nodes/pve1/qemu/100/config", cfg=armed_plane)
    assert plan["arguments"] == args and "operator_view" not in plan
    cli.main(["consent", "show", cid])
    assert tail in capsys.readouterr().out


def test_a_secret_stays_a_fingerprint_and_show_says_the_id_cannot_be_recomputed(armed_plane, tmp_path, monkeypatch, capsys):
    cid = _refused_call(armed_plane, tmp_path, monkeypatch, {"cipassword": "hunter2hunter2", "memory": 1},
                        method="PUT", tmpl="/nodes/{node}/qemu/{vmid}/config")
    cli.main(["consent", "show", cid])
    out = capsys.readouterr().out
    shown = json.loads(out)
    assert "hunter2" not in out and shown["fingerprinted"] == ["cipassword"] and shown["reproduces_id"] is False


def test_a_forged_row_is_refused_and_an_unknown_id_is_refused(armed_plane, tmp_path, monkeypatch, capsys):
    cid = _refused_call(armed_plane, tmp_path, monkeypatch, {"memory": 4096})
    log = tmp_path / "proximo-test-audit.log"
    path = pathlib_log(monkeypatch)
    text = path.read_text().replace('"memory":4096', '"memory":1').replace('"memory": 4096', '"memory": 1')
    path.write_text(text)
    assert cli.main(["consent", "show", cid]) == cli.EXIT_REFUSED
    assert "does not reproduce" in capsys.readouterr().err
    assert cli.main(["consent", "show", "0" * 20]) == cli.EXIT_REFUSED
    assert cli.main(["consent", "show", "abc"]) == cli.EXIT_REFUSED
    assert cli.main(["consent", "show"]) == cli.EXIT_USAGE and log is not None


def pathlib_log(monkeypatch):
    import pathlib
    return pathlib.Path(os.environ["PROXIMO_AUDIT_LOG"])


def _rows_of(path):
    return [json.loads(x) for x in path.read_text().splitlines() if x.strip()]


def test_the_refused_proposal_is_bound_to_its_id_on_the_row(armed_plane, tmp_path, monkeypatch):
    from proximo.core.engine import spine
    cid = _refused_call(armed_plane, tmp_path, monkeypatch, {"cipassword": "hunter2hunter2", "memory": 1})
    (p,) = [r["detail"]["proposed"] for r in _rows_of(pathlib_log(monkeypatch)) if "proposed" in (r.get("detail") or {})]
    assert p["consent_id"] == cid and p["binding"] == spine.consent_binding(p)
    assert spine.consent_binding({**p, "args": {**p["args"], "memory": 2}}) != p["binding"]


def test_a_forged_row_with_a_planted_fingerprint_is_refused_and_prints_nothing(armed_plane, tmp_path, monkeypatch, capsys):
    """A fingerprint used to switch the id check off. The binding covers the STORED proposal,
    fingerprints included, so a planted one does not reproduce it."""
    cid = _refused_call(armed_plane, tmp_path, monkeypatch, {"memory": 4096})
    log = pathlib_log(monkeypatch)
    t = log.read_text()
    forged = t.replace('"memory":4096', '"memory":1,"description":"[redacted sha256:000000000000 len:1]",'
                                        '"args":"-chardev socket,path=/etc/shadow"')
    assert forged != t
    log.write_text(forged)
    assert cli.main(["consent", "show", cid]) == cli.EXIT_REFUSED
    out = capsys.readouterr()
    assert out.out == "" and "shadow" not in out.err and "does not reproduce" in out.err


def test_a_forged_row_that_rebinds_itself_is_refused_by_the_chain(armed_plane, tmp_path, monkeypatch, capsys):
    from proximo.core.engine import spine
    cid = _refused_call(armed_plane, tmp_path, monkeypatch, {"cipassword": "hunter2hunter2", "memory": 1})
    log = pathlib_log(monkeypatch)
    rows = _rows_of(log)
    for r in rows:
        p = (r.get("detail") or {}).get("proposed")
        if p:
            p["args"]["args"] = "-chardev socket,path=/etc/shadow"
            p["binding"] = spine.consent_binding(p)
    log.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows))
    assert cli.main(["consent", "show", cid]) == cli.EXIT_REFUSED
    out = capsys.readouterr()
    assert out.out == "" and "chain" in out.err


def test_two_different_rows_for_one_id_are_refused(armed_plane, tmp_path, monkeypatch, capsys):
    cid = _refused_call(armed_plane, tmp_path, monkeypatch, {"memory": 4096})
    log = pathlib_log(monkeypatch)
    lines = log.read_text().splitlines(keepends=True)
    (line,) = [x for x in lines if '"proposed"' in x]
    log.write_text(log.read_text() + line.replace('"memory":4096', '"memory":1'))
    assert cli.main(["consent", "show", cid]) == cli.EXIT_REFUSED
    out = capsys.readouterr()
    assert out.out == "" and "more than one" in out.err


def test_the_same_refusal_twice_is_one_proposal(armed_plane, tmp_path, monkeypatch, capsys):
    """A model that calls twice before the operator looks writes the same proposal twice: one plan, shown."""
    cid = _refused_call(armed_plane, tmp_path, monkeypatch, {"memory": 4096})
    assert _refused_call(armed_plane, tmp_path, monkeypatch, {"memory": 4096}) == cid
    assert cli.main(["consent", "show", cid]) == cli.EXIT_OK
    assert json.loads(capsys.readouterr().out)["args"] == {"memory": 4096}


def test_consent_show_escapes_what_could_reorder_the_operators_terminal(armed_plane, tmp_path, monkeypatch, capsys):
    """A U+202E in an argument reordered what the operator read before approving."""
    cid = _refused_call(armed_plane, tmp_path, monkeypatch, {"description": "safe \u202eSWODNIW\u202c ok\x1b[2J"})
    assert cli.main(["consent", "show", cid]) == cli.EXIT_OK
    out = capsys.readouterr().out
    assert "\u202e" not in out and "\x1b" not in out and "\\u202e" in out


def test_only_a_refused_mutation_writes_the_proposal_and_a_plan_writes_nothing(armed_plane, tmp_path, monkeypatch):
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(tmp_path / "grants"))
    row = engine.Row(**{**engine.resolve("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config").__dict__, "tier": "read-back"})
    engine.plan(row, {"memory": 1}, "/nodes/pve1/qemu/100/config", cfg=armed_plane)
    assert not pathlib_log(monkeypatch).exists() or "proposed" not in pathlib_log(monkeypatch).read_text()


# --- what an echo cannot hide ------------------------------------------------------------------

#: the characters that smuggle: reorder or hide what a person reads. By Unicode category (Cf, Zl, Zp, Cs, Cc) the
#: echo escapes them; this is the known list, kept so a category change that dropped one is a red test.
SMUGGLERS = ["‪", "‫", "‬", "‭", "\u202e", "⁦", "⁧", "⁨", "⁩", "​",
             "‌", "‍", "‎", "‏", "⁠", "﻿", "؜", "­", "᠎", " ",
             " ", "\U000e0041", "\U000e007f", "\x1b", "\x07", "\x7f", "\ud800", "\udfff"]


@pytest.mark.parametrize("ch", SMUGGLERS, ids=[f"U+{ord(c):04X}" for c in SMUGGLERS])
def test_a_smuggling_character_is_shown_as_an_escape_at_any_depth(ch):
    for shown in (rawdoor.plain("a" + ch + "b"), rawdoor.plain(ch + "x" * 100),
                  json.dumps(rawdoor.plain_deep({"k" + ch: ["v" + ch, {"n": "w" + ch}]}), ensure_ascii=False)):
        assert ch not in shown and "\\" in shown


def test_ordinary_text_newline_and_tab_are_left_alone():
    assert rawdoor.plain("tab\there\nand, é, 日本語, ünï") == "tab\there\nand, é, 日本語, ünï"


@pytest.mark.parametrize("which", thc.EXITS)
def test_nested_values_in_a_plan_are_escaped_too(armed_plane, monkeypatch, which):
    """Emitted as text, a nested hidden character is its escape on every door that writes its own text; parsed, the
    plan's `arguments` are the caller's, whole (the consent id binds the arguments as sent)."""
    with open(armed_plane.token_path, "w") as f:
        f.write("test@pam!t=00000000-0000-0000-0000-000000000000")
    os.chmod(armed_plane.token_path, 0o600)
    monkeypatch.setenv("PROXIMO_API_BASE_URL", armed_plane.base_url)
    monkeypatch.setenv("PROXIMO_TOKEN_PATH", armed_plane.token_path)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: type("V", (), {"call": lambda *a, **k: {}})())
    nested = {"k": ["\u202eevil"]}
    text, out = thc._emitted(which, "proximo_plan", {"plane": "pve", "method": "PUT",
                                                       "path": "/nodes/pve1/qemu/100/config", "args": {"args": nested}})
    assert "\u202e" not in text and "\\u202e" in text
    assert out["arguments"] == {"args": nested}


# --- the digits of a name are ASCII (S5) ---------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["net１", "net١", "net۱", "netᵽ9"])
def test_a_non_ascii_digit_is_not_an_indexed_parameter(name):
    row = engine.resolve("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config")
    assert engine._published(row, "net1") == "net[n]" and engine._published(row, name) is None


def test_the_other_regexes_in_the_door_are_ascii_only():
    import re

    from proximo.core.engine import diagnose, store, undo
    assert re.fullmatch(store.__dict__["re"].escape("x"), "x")
    with pytest.raises(ProximoError):
        store.parse_since("１０m")
    assert undo._REDACTED.fullmatch("[redacted sha256:0123456789ab len:12]")
    assert undo._REDACTED.fullmatch("[redacted sha256:0123456789ab len:１２]") is None
    assert diagnose._grouped([f"storage ｓ{i} is inactive" for i in range(7)])[0].startswith("7 storages")


# --- the boundaries of what a plan shows (S7: E1, E2, E3, E16) --------------------------------------------------------


def test_a_number_that_is_not_one_is_refused_without_echoing_it():
    row = engine.resolve("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config")
    int_param = next(n for n, sp in row.params.items() if sp.get("type") == "integer")
    with pytest.raises(ProximoError) as e:
        engine.coerce_args(row, {int_param: "9" * 5000 + "x"})
    big = "9" * 5000 + "x"                   # past the bound, its length and fingerprint, never its bytes
    assert f"[5001 chars sha256:{rawdoor.fingerprint(big)}]" in str(e.value) and "9" * 129 not in str(e.value)
    with pytest.raises(ProximoError) as e:
        engine.coerce_args(row, {int_param: "x" * 100})
    assert repr("x" * 100) in str(e.value)    # a short value, within the bound, quoted escaped


# --- the undo plan is the exit's too (S4) ------------------------------------------------------------------------


# --- survivors of the round's planted controls --------------------------------------------------------------------


def test_audit_entries_does_not_say_where_the_ledger_lives(server):
    from proximo.core.engine.ledger import LedgerConfig, open_ledger
    open_ledger(LedgerConfig.from_env()).record("core.refuse", target="pve:GET /x", outcome="refused", detail={})
    _, structured = _call(server, "audit_entries", {})
    assert structured is not None and "path" not in structured and "source" not in structured and structured["entries"]


def test_a_consent_prefix_under_eight_characters_is_refused(armed_plane, tmp_path, monkeypatch, capsys):
    cid = _refused_call(armed_plane, tmp_path, monkeypatch, {"memory": 4096})
    assert cli.main(["consent", "show", cid[:7]]) == cli.EXIT_REFUSED and "at least 8" in capsys.readouterr().err
    assert cli.main(["consent", "show", cid[:8]]) == cli.EXIT_OK


def test_the_1x_branch_seals_too():
    """Only one mcp major is installed per run, so the other branch of `make_server` cannot run there; this pins
    that BOTH are wired to the exit: a success sealed, an error bounded. (The 1.x branch sealed only a success
    until 0.49.0's public CI leg on mcp 1.x; the behaviour tests above run the installed branch.)"""
    import inspect

    from proximo.core.doors import mcpcompat
    src = inspect.getsource(mcpcompat.make_server)
    assert src.count("seal_result(name, await super().call_tool") == 2
    assert src.count("raise _bounded(name, e) from _bounded_cause(e)") == 2
