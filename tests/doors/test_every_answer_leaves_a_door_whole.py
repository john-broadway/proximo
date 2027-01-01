"""THE EXIT: every answer leaves a door whole. This file drives hostile inputs through every tool and
asserts the refusals. The input check refuses absurd input, and the refusal never quotes it back. Hidden characters
are escaped. The file also tests `proximo-shell consent show` (the operator's view of a refused proposal)."""
# ruff: noqa: E501, S311, B023  -- adversarial fixtures: seeded generators and long literal rows are the point
from __future__ import annotations

import asyncio
import json
import os
from dataclasses import dataclass

import pytest

import test_hidden_characters_in_vendor_data as thc
from conftest import McpRefused, mcp_call, mcp_result
from proximo import echo
from proximo.core import arguments, engine, planner
from proximo.core.row import Row
from proximo.doors import shell as shell
from proximo.doors.mcp import server as door
from proximo.errors import ProximoError
from proximo.vendor import wire


@dataclass(frozen=True)
class _Config(wire.Remote):
    ledger_log_path: str = ""
    ledger_key_path: str | None = None


class _Wire:
    def __init__(self, body):
        self.body = body

    def call(self, method, path, params=None):
        return self.body(method, path) if callable(self.body) else self.body


@pytest.fixture
def server(monkeypatch, tmp_path):
    kept = ("PROXIMO_ENV_FILE", "PROXIMO_SITES")
    for var in [v for v in os.environ if v.startswith("PROXIMO_") and v not in kept]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    return door.build_server()


def _call(server, name, args):
    """(text, structured) of an answer, or (the refusal's text, None)."""
    res = asyncio.run(mcp_result(name, args, server=server))
    return res["content"][0]["text"], res.get("structuredContent")


# --- hostile input through every tool ---------------------------------------------------------------------------

def test_a_refusal_is_bounded_whatever_the_cause(server):
    """Absurd input is refused by its input check, never quoted back: the refusal holds no stretch of it."""
    for tool, args, hostile in (
            ("proximo_nope" * 5000, {}, "proximo_nope" * 20),
            ("proximo_read", {"remote": "pve", "path": "/x", **{f"bad{i}": 1 for i in range(1000)}}, "bad500"),
            ("proximo_read", {"remote": "pve", "path": "/" + "a" * 50000}, "a" * 200),
            ("proximo_plan", {"remote": "pve", "method": "Z" * 60000, "path": "/x"}, "Z" * 200),
            ("proximo_call", {"remote": "pve", "method": "undo", "path": "f" * 60000}, "f" * 200),
            ("proximo_ledger_verify", {"archive": "Z" * 60000}, "Z" * 200),
            ("proximo_find", {"query": "", "product": "x" * 60000}, "x" * 200)):
        text, structured = _call(server, tool, args)
        assert structured is None and hostile not in text, (tool[:20], len(text.encode()))
        assert len(text.encode()) <= 512, (tool[:20], len(text.encode()))   # the sentence and at most 128 of the caller's


def test_an_undeclared_argument_is_one_fixed_sentence_that_names_the_first(server):
    text, _ = _call(server, "proximo_read",
                    {"remote": "pve", "path": "/version", **{f"bad{i}": "z" * 200 for i in range(1000)}})
    assert text == ("proximo_read takes no argument named 'bad0'; it takes: remote, path, args, fields, "
                    "since, wait, diagnose")
    text, _ = _call(server, "proximo_read", {"remote": "pve", "path": "/version", "fields": 5})
    assert text == "proximo_read: fields must be a string, not a number"


def test_the_unknown_tool_is_cut_on_the_mcp_door_and_on_the_dispatch_door():
    from proximo.doors import dispatch
    from proximo.operator import sites
    with pytest.raises(McpRefused) as e:
        asyncio.run(mcp_call("x" * 90000, {}))
    assert "90000 characters" in str(e.value) and "x" * 41 not in str(e.value)
    with pytest.raises(dispatch.DispatchError) as d:
        asyncio.run(dispatch.call("y" * 90000, {}, estate=sites.at_start()))
    assert len(d.value.message) < 100 and d.value.status == 404


# --- consent show: the operator's whole view -----------------------------------------------------------------------

def _refused_call(armed_remote, tmp_path, monkeypatch, args, method="PUT", tmpl="/nodes/{node}/qemu/{vmid}/config",
                  path="/nodes/pve1/qemu/100/config"):
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(tmp_path / "grants"))
    (tmp_path / "grants").mkdir(exist_ok=True)
    row = Row(**{**engine.resolve("pve", method, tmpl).__dict__})
    plan = planner.plan(row, args, path, config=armed_remote)
    with pytest.raises(ProximoError):
        engine.execute(row, args, config=armed_remote, path=path)
    return plan["consent_id"]


def test_consent_show_prints_every_value_whole_as_typed_json_and_reproduces_the_id(armed_remote, tmp_path, monkeypatch, capsys):
    args = {"args": "x" * 300 + " -chardev socket,path=/etc/shadow ATTACKER", "memory": 4096, "onboot": True,
            "delete": None, "net0": {"model": "virtio", "tag": 7}}
    cid = _refused_call(armed_remote, tmp_path, monkeypatch, args)
    assert shell.main(["consent", "show", cid]) == shell.EXIT_OK
    shown = json.loads(capsys.readouterr().out)
    assert shown["args"] == args                                   # whole, and int/bool/None/dict as typed
    assert shown["consent_id"] == cid and shown["reproduces_id"] is True and shown["fingerprinted"] == []
    assert (shown["method"], shown["published_path"]) == ("PUT", "/nodes/{node}/qemu/{vmid}/config") and shown["path"] == "/nodes/pve1/qemu/100/config"
    assert shell.main(["consent", "show", cid[:12]]) == shell.EXIT_OK                     # a unique prefix is enough


def test_the_model_sees_names_and_hashes_and_the_operator_sees_the_values(armed_remote, tmp_path, monkeypatch, capsys):
    tail = " -chardev socket,path=/etc/shadow ATTACKER"
    args = {"args": "x" * 300 + tail}
    cid = _refused_call(armed_remote, tmp_path, monkeypatch, args)
    row = Row(**{**engine.resolve("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config").__dict__})
    plan = planner.plan(row, args, "/nodes/pve1/qemu/100/config", config=armed_remote)
    assert plan["arguments"] == args and "operator_view" not in plan
    shell.main(["consent", "show", cid])
    assert tail in capsys.readouterr().out


def test_a_secret_stays_a_fingerprint_and_show_says_the_id_cannot_be_recomputed(armed_remote, tmp_path, monkeypatch, capsys):
    cid = _refused_call(armed_remote, tmp_path, monkeypatch, {"cipassword": "hunter2hunter2", "memory": 1},
                        method="PUT", tmpl="/nodes/{node}/qemu/{vmid}/config")
    shell.main(["consent", "show", cid])
    out = capsys.readouterr().out
    shown = json.loads(out)
    assert "hunter2" not in out and shown["fingerprinted"] == ["cipassword"] and shown["reproduces_id"] is False


def test_a_forged_row_is_refused_and_an_unknown_id_is_refused(armed_remote, tmp_path, monkeypatch, capsys):
    cid = _refused_call(armed_remote, tmp_path, monkeypatch, {"memory": 4096})
    log = tmp_path / "proximo-test-audit.log"
    path = pathlib_log(monkeypatch)
    text = path.read_text().replace('"memory":4096', '"memory":1').replace('"memory": 4096', '"memory": 1')
    path.write_text(text)
    assert shell.main(["consent", "show", cid]) == shell.EXIT_REFUSED
    assert "does not reproduce" in capsys.readouterr().err
    assert shell.main(["consent", "show", "0" * 20]) == shell.EXIT_REFUSED
    assert shell.main(["consent", "show", "abc"]) == shell.EXIT_REFUSED
    assert shell.main(["consent", "show"]) == shell.EXIT_USAGE and log is not None


def pathlib_log(monkeypatch):
    import pathlib
    return pathlib.Path(os.environ["PROXIMO_LEDGER_LOG"])


def _rows_of(path):
    return [json.loads(x) for x in path.read_text().splitlines() if x.strip()]


def test_the_refused_proposal_is_bound_to_its_id_on_the_row(armed_remote, tmp_path, monkeypatch):
    from proximo.core import gates
    cid = _refused_call(armed_remote, tmp_path, monkeypatch, {"cipassword": "hunter2hunter2", "memory": 1})
    (p,) = [r["detail"]["proposed"] for r in _rows_of(pathlib_log(monkeypatch)) if "proposed" in (r.get("detail") or {})]
    assert p["consent_id"] == cid and p["binding"] == gates.consent_binding(p)
    assert gates.consent_binding({**p, "args": {**p["args"], "memory": 2}}) != p["binding"]


def test_a_forged_row_with_a_planted_fingerprint_is_refused_and_prints_nothing(armed_remote, tmp_path, monkeypatch, capsys):
    """A fingerprint does not switch the id check off. The binding covers the STORED proposal,
    fingerprints included, so a planted one does not reproduce it."""
    cid = _refused_call(armed_remote, tmp_path, monkeypatch, {"memory": 4096})
    log = pathlib_log(monkeypatch)
    t = log.read_text()
    forged = t.replace('"memory":4096', '"memory":1,"description":"[redacted sha256:000000000000 len:1]",'
                                        '"args":"-chardev socket,path=/etc/shadow"')
    assert forged != t
    log.write_text(forged)
    assert shell.main(["consent", "show", cid]) == shell.EXIT_REFUSED
    out = capsys.readouterr()
    assert out.out == "" and "shadow" not in out.err and "does not reproduce" in out.err


def test_a_forged_row_that_rebinds_itself_is_refused_by_the_chain(armed_remote, tmp_path, monkeypatch, capsys):
    from proximo.core import gates
    cid = _refused_call(armed_remote, tmp_path, monkeypatch, {"cipassword": "hunter2hunter2", "memory": 1})
    log = pathlib_log(monkeypatch)
    rows = _rows_of(log)
    for r in rows:
        p = (r.get("detail") or {}).get("proposed")
        if p:
            p["args"]["args"] = "-chardev socket,path=/etc/shadow"
            p["binding"] = gates.consent_binding(p)
    log.write_text("".join(json.dumps(r, separators=(",", ":")) + "\n" for r in rows))
    assert shell.main(["consent", "show", cid]) == shell.EXIT_REFUSED
    out = capsys.readouterr()
    assert out.out == "" and "chain" in out.err


def test_two_different_rows_for_one_id_are_refused(armed_remote, tmp_path, monkeypatch, capsys):
    cid = _refused_call(armed_remote, tmp_path, monkeypatch, {"memory": 4096})
    log = pathlib_log(monkeypatch)
    lines = log.read_text().splitlines(keepends=True)
    (line,) = [x for x in lines if '"proposed"' in x]
    log.write_text(log.read_text() + line.replace('"memory":4096', '"memory":1'))
    assert shell.main(["consent", "show", cid]) == shell.EXIT_REFUSED
    out = capsys.readouterr()
    assert out.out == "" and "more than one" in out.err


def test_the_same_refusal_twice_is_one_proposal(armed_remote, tmp_path, monkeypatch, capsys):
    """A model that calls twice before the operator looks writes the same proposal twice: one plan, shown."""
    cid = _refused_call(armed_remote, tmp_path, monkeypatch, {"memory": 4096})
    assert _refused_call(armed_remote, tmp_path, monkeypatch, {"memory": 4096}) == cid
    assert shell.main(["consent", "show", cid]) == shell.EXIT_OK
    assert json.loads(capsys.readouterr().out)["args"] == {"memory": 4096}


def test_consent_show_escapes_what_could_reorder_the_operators_terminal(armed_remote, tmp_path, monkeypatch, capsys):
    """A raw U+202E in an argument changes the order of what the operator reads before the approval."""
    cid = _refused_call(armed_remote, tmp_path, monkeypatch, {"description": "safe \u202eSWODNIW\u202c ok\x1b[2J"})
    assert shell.main(["consent", "show", cid]) == shell.EXIT_OK
    out = capsys.readouterr().out
    assert "\u202e" not in out and "\x1b" not in out and "\\u202e" in out


def test_only_a_refused_mutation_writes_the_proposal_and_a_plan_writes_nothing(armed_remote, tmp_path, monkeypatch):
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(tmp_path / "grants"))
    row = Row(**{**engine.resolve("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config").__dict__})
    planner.plan(row, {"memory": 1}, "/nodes/pve1/qemu/100/config", config=armed_remote)
    assert not pathlib_log(monkeypatch).exists() or "proposed" not in pathlib_log(monkeypatch).read_text()


# --- what an echo cannot hide ------------------------------------------------------------------

#: the characters that smuggle: reorder or hide what a person reads. The echo
#: escapes them by Unicode category (Cf, Zl, Zp, Cs, Cc). This is the known list, so a category change that drops
#: one fails the test.
SMUGGLERS = ["\u202a", "\u202b", "\u202c", "\u202d", "\u202e", "\u2066", "\u2067", "\u2068", "\u2069", "\u200b",
             "\u200c", "\u200d", "\u200e", "\u200f", "\u2060", "\ufeff", "\u061c", "\u00ad", "\u180e", "\u2028",
             "\u2029", "\U000e0041", "\U000e007f", "\x1b", "\x07", "\x7f", "\ud800", "\udfff"]


@pytest.mark.parametrize("ch", SMUGGLERS, ids=[f"U+{ord(c):04X}" for c in SMUGGLERS])
def test_a_smuggling_character_is_shown_as_an_escape_at_any_depth(ch):
    for shown in (echo.plain("a" + ch + "b"), echo.plain(ch + "x" * 100),
                  json.dumps(echo.plain_deep({"k" + ch: ["v" + ch, {"n": "w" + ch}]}), ensure_ascii=False)):
        assert ch not in shown and "\\" in shown


def test_ordinary_text_newline_and_tab_are_left_alone():
    assert echo.plain("tab\there\nand, é, 日本語, ünï") == "tab\there\nand, é, 日本語, ünï"


@pytest.mark.parametrize("which", thc.EXITS)
def test_nested_values_in_a_plan_are_escaped_too(armed_remote, monkeypatch, which):
    """In the text of an answer, a nested hidden character is its escape, on every door that writes its own text. When
    a client parses the text, the plan's `arguments` are the caller's, whole. The consent id binds the arguments as
    sent."""
    with open(armed_remote.token_path, "w") as f:
        f.write("test@pam!t=00000000-0000-0000-0000-000000000000")
    os.chmod(armed_remote.token_path, 0o600)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: type("V", (), {"call": lambda *a, **k: {}})())
    nested = {"k": ["\u202eevil"]}
    text, out = thc._emitted(which, "proximo_plan", {"remote": "pve", "method": "PUT",
                                                       "path": "/nodes/pve1/qemu/100/config", "args": {"args": nested}})
    assert "\u202e" not in text and "\\u202e" in text
    assert out["arguments"] == {"args": nested}


# --- the digits of a name are ASCII --------------------------------------------------------------------------------

@pytest.mark.parametrize("name", ["net１", "net١", "net۱", "netᵽ9"])
def test_a_non_ascii_digit_is_not_an_indexed_parameter(name):
    row = engine.resolve("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config")
    assert arguments.published_name(row, "net1") == "net[n]" and arguments.published_name(row, name) is None


def test_the_other_regexes_in_the_door_are_ascii_only():

    from proximo.core import diagnose, undo
    from proximo.estate import store
    with pytest.raises(ProximoError):
        store.parse_since("１０m")
    assert undo._REDACTED.fullmatch("[redacted sha256:0123456789ab len:12]")
    assert undo._REDACTED.fullmatch("[redacted sha256:0123456789ab len:１２]") is None
    assert diagnose._grouped([f"storage ｓ{i} is inactive" for i in range(7)])[0].startswith("7 storages")


# --- where the ledger is, and a short consent prefix --------------------------------------------------------------


def test_ledger_entries_does_not_say_where_the_ledger_lives(server):
    from proximo.core.ledger import LedgerConfig
    from proximo.core.ledger_open import open_ledger
    open_ledger(LedgerConfig.from_environment()).record("refuse", path="pve:GET /x", outcome="refused", detail={})
    _, structured = _call(server, "proximo_ledger_entries", {})
    assert structured is not None and "path" not in structured and "source" not in structured and structured["entries"]


def test_a_consent_prefix_under_eight_characters_is_refused(armed_remote, tmp_path, monkeypatch, capsys):
    cid = _refused_call(armed_remote, tmp_path, monkeypatch, {"memory": 4096})
    assert shell.main(["consent", "show", cid[:7]]) == shell.EXIT_REFUSED and "at least 8" in capsys.readouterr().err
    assert shell.main(["consent", "show", cid[:8]]) == shell.EXIT_OK
