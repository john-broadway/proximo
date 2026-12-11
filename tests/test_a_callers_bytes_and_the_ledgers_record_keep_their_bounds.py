"""A caller's own bytes and the ledger's own record keep their bounds.

The vendor's words reach every caller whole. Two things are not the vendor's words and keep their
controls: what a caller sent, echoed back in a refusal or an answer, holds at most
`rawdoor.MAX_INPUT["value"]` of the caller's bytes IN TOTAL, and past it a count and one fingerprint of the
whole list; and a ledger row's copy of free text (an exception's, a lane's refusal) holds at most
`secretfile.RECEIPT_TEXT`. Expected values are written here from that rule, never read from the code.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os

import pytest

import test_consult as tcon
from proximo.core.doors import cli
from proximo.core.doors import mcp as door
from proximo.core.engine import engine, rawdoor
from proximo.core.engine.errors import ProximoError
from proximo.core.engine.ledger import find_entry
from proximo.core.vendor import maynever

BOUND = 128                 # MAX_INPUT["value"]: the caller's bytes one refusal or answer field may hold
RECEIPT = 400               # RECEIPT_TEXT: what a ledger row keeps of free text
CONFIG = "/nodes/{node}/qemu/{vmid}/config"


def _rows() -> list[dict]:
    log = os.environ["PROXIMO_AUDIT_LOG"]
    return [json.loads(x) for x in open(log, encoding="utf-8") if x.strip()] if os.path.exists(log) else []


def _tail(names: list[str], shown: int) -> str:
    """How a list past the bound ends: the count of the rest and one fingerprint of the whole list. The
    fingerprint is the first 12 hex of the SHA-256 over the names in sorted order, each as its UTF-8 bytes
    (a lone surrogate passed through) after its byte length as eight big-endian bytes: no name can forge
    the boundary of another, and the order the caller gave them in changes nothing."""
    digest = hashlib.sha256()
    for name in sorted(names):
        data = name.encode("utf-8", "surrogatepass")
        digest.update(len(data).to_bytes(8, "big") + data)
    return f"and {len(names) - shown} more, sha256:{digest.hexdigest()[:12]}"


def _shell(argv: list[str]) -> str:
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
        cli.main(argv)
    return err.getvalue()


# --- the bound is per refusal, not per name ------------------------------------------------------

def test_an_unknown_argument_refusal_holds_the_bound_whatever_the_count(armed_plane):
    names = sorted(f"n{i:05d}" + "Q" * 100 for i in range(20_000))
    with pytest.raises(ProximoError) as e:
        engine.check_args(engine.resolve("pve", "PUT", CONFIG), dict.fromkeys(names, 1))
    said = str(e.value)
    shown = [n for n in names if n in said]
    assert sum(len(n) for n in shown) <= BOUND and _tail(names, len(shown)) in said
    with pytest.raises(ProximoError):                     # through the seam: the refusal's ledger row too
        engine.execute(engine.Row(**{**engine.resolve("pve", "PUT", CONFIG).__dict__, "tier": "read-back"}),
                       dict.fromkeys(names, 1), cfg=armed_plane, path="/nodes/pve1/qemu/100/config")
    row = json.dumps([r for r in _rows() if r["action"] == "core.refuse"][-1])
    assert row.count("Q" * 100) * 106 <= BOUND and _tail(names, row.count("Q" * 100)) in row


def test_a_plans_unknown_parameters_hold_the_bound(armed_plane):
    names = [f"nope{i:03d}" for i in range(50)]
    out = engine.plan(engine.resolve("pve", "POST", "/nodes/{node}/qemu"), {}, "/nodes/pve1/qemu", cfg=armed_plane,
                      detail=",".join(names))
    got = out["unknown_parameters"]
    shown = [n for n in got if n in names]
    assert sum(len(n) for n in shown) <= BOUND and got[len(shown):] == [_tail(names, len(shown))]


def test_a_plan_refuses_a_name_and_a_fields_list_past_the_bound_by_their_length(armed_plane):
    row = engine.resolve("pve", "POST", "/nodes/{node}/qemu")
    with pytest.raises(ProximoError, match="60000 characters") as e:
        engine.plan(row, {"Z" * 60_000: 1}, "/nodes/pve1/qemu", cfg=armed_plane)
    assert "Z" * 129 not in str(e.value)
    with pytest.raises(ProximoError, match="60000 characters") as e:
        engine.plan(row, {}, "/nodes/pve1/qemu", cfg=armed_plane, detail="x" * 60_000)
    assert "x" * 129 not in str(e.value)


def test_an_unknown_plane_is_said_by_its_length_and_fingerprint(env_free):
    big = "Z" * 60_000
    with pytest.raises(ProximoError) as e:
        engine.resolve(big, "GET", "/nodes")
    assert f"[60000 chars sha256:{rawdoor.fingerprint(big)}]" in str(e.value) and "Z" * 129 not in str(e.value)
    with pytest.raises(ProximoError) as e:
        door.find("nodes", plane=big)
    assert f"[60000 chars sha256:{rawdoor.fingerprint(big)}]" in str(e.value) and "Z" * 129 not in str(e.value)
    err = _shell([big, "GET", "/nodes"])
    assert "Z" * 129 not in err and f"sha256:{rawdoor.fingerprint(big)}" in err


def test_consent_shows_prefix_is_said_by_its_length_and_fingerprint(env_free):
    from proximo.core.engine.ledger import LedgerConfig, open_ledger
    open_ledger(LedgerConfig.from_env()).record("core.refuse", target="pve:GET /x", outcome="refused", detail={})
    big = "a" * 60_000
    err = _shell(["consent", "show", big])
    assert "a" * 129 not in err and f"[60000 chars sha256:{rawdoor.fingerprint(big)}]" in err


def test_find_entry_says_an_over_long_ref_by_its_length_and_fingerprint():
    big = "z" * 60_000
    with pytest.raises(ProximoError) as e:
        find_entry([], big, "log")
    assert f"[60000 chars sha256:{rawdoor.fingerprint(big)}]" in str(e.value) and "z" * 129 not in str(e.value)


def test_the_vendors_self_rule_says_an_over_long_value_by_its_length_and_fingerprint():
    big = "U" * 60_000
    why = maynever._self("userid", {"userid": big}, "root@pam").why
    assert f"[60000 chars sha256:{rawdoor.fingerprint(big)}]" in why and "U" * 129 not in why
    short = maynever._self("userid", {"userid": "a@pve"}, "root@pam").why
    assert short == "{userid} is a@pve, not the caller's own user"              # a short value: as it was


# --- the ledger's own record is bounded again ------------------------------------------------------

def test_a_client_that_fails_to_build_writes_a_bounded_reason_and_answers_whole(armed_plane, monkeypatch):
    def boom(product, c=None):
        raise RuntimeError("x" * 5000)
    monkeypatch.setattr(engine, "_client", boom)
    with pytest.raises(ProximoError) as e:
        engine.execute(engine.resolve("pve", "GET", "/version"), {}, cfg=armed_plane, path="/version")
    assert "x" * 5000 in str(e.value)                                    # the answer: whole
    reason = [r for r in _rows() if r["action"] == "core.refuse"][-1]["detail"]["reason"]
    assert reason.startswith("pve is not configured to be called: RuntimeError: x") and len(reason) <= 60 + RECEIPT


def test_the_executing_rows_consult_copy_cuts_a_guest_name_on_the_row_itself(armed_plane, monkeypatch):
    guests = [{"id": "qemu/101", "type": "qemu", "vmid": 101, "node": "pve1"}]
    tcon._serve(monkeypatch, tcon._estate_answers(guests=guests, configs={
        "/nodes/pve1/qemu/101/config": {"scsi0": "local-lvm:vm-101-disk-0", "name": "x" * 500}}))
    engine.execute(tcon._delete_row(), {}, cfg=armed_plane, path=tcon.VOL, wait=0)
    executing = [r for r in _rows() if r["outcome"] == "executing"][-1]
    assert executing["detail"]["consult"]["affects"][0]["name"] == "x" * 120



# --- the ledger bounds the review's plants left uncaught (A14 to A17), each on the real row ---------

def _longest(text: str, ch: str) -> int:
    run = best = 0
    for c in text:
        run = run + 1 if c == ch else 0
        best = max(best, run)
    return best


def test_a_safety_snapshot_that_fails_writes_a_bounded_reason_and_answers_whole(armed_plane, monkeypatch):
    """A14 (the ledger's copy) and A15 (the answer: the vendor's words, whole) in `_snapshot_first`."""
    import test_core_shell_snapshot as tss
    monkeypatch.setenv(tss.shell.TARGET_ENV, "pve")
    monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1")
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", tss.CT)
    monkeypatch.setattr(tss.spine, "_SLEEP", lambda s: None)
    api, sh = tss._wire(monkeypatch, fail=RuntimeError("x" * 5000))
    with pytest.raises(ProximoError) as e:
        tss._exec(armed_plane, snapshot=True)
    assert "x" * 5000 in str(e.value) and sh.calls == []              # the answer: whole; nothing ran
    row = [r for r in _rows() if r["action"] == "core.refuse" and r["detail"].get("needs") == "undo"][-1]
    assert 0 < _longest(row["detail"]["reason"], "x") < RECEIPT        # the row: the ledger's bounded copy


def test_a_closed_lanes_reason_is_bounded_on_the_diagnose_row_and_whole_in_the_answer(armed_plane, monkeypatch):
    """A16: core.diagnose's `skipped` reason."""
    import test_core_diagnose as tdg
    from proximo.core.engine import diagnose
    tdg._wire(monkeypatch, {"/status/current": tdg.FX["lxc_running"]})
    real = engine.govern

    def govern(row, **kw):
        got = real(row, **kw)
        return engine.Verdict(False, "x" * 5000, got.needs) if not got.allowed and got.needs == "shell" else got
    monkeypatch.setattr(engine, "govern", govern)
    out = diagnose.run("pve", tdg.LXC, cfg=armed_plane)
    assert "x" * 5000 in out["shell"]["skipped"]                         # the answer: whole
    row = [r for r in _rows() if r["action"] == "core.diagnose"][-1]
    assert 0 < _longest(json.dumps(row["detail"]["skipped"]), "x") <= RECEIPT


def test_an_arm_that_fails_writes_a_bounded_why_and_says_it_whole(monkeypatch, tmp_path, capsys):
    """A17: the arm row's `why` (`cli._arm_with_a_ticket`)."""
    import httpx

    import test_ticket_is_the_arm as tta
    from proximo.core.vendor import wire
    for var in [v for v in os.environ if v.startswith("PROXIMO_") and v != "PROXIMO_ENV_FILE"]:
        monkeypatch.delenv(var)
    served = tmp_path / "served.tok"
    served.write_text("op@pam!read=22222222-2222-2222-2222-222222222222")
    served.chmod(0o600)
    monkeypatch.setenv("PROXIMO_API_BASE_URL", tta.BOX)
    monkeypatch.setenv("PROXIMO_TOKEN_PATH", str(served))
    monkeypatch.setenv("PROXIMO_AUDIT_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setattr(cli.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(cli, "_prompt_secret", lambda label: "pw")

    def refused(*a, **kw):
        raise httpx.ConnectError("x" * 5000)
    monkeypatch.setattr(wire, "ticket_login", refused)
    assert cli.main(["arm"]) == cli.EXIT_REFUSED
    assert "x" * 5000 in capsys.readouterr().err                         # said to the operator whole
    row = [r for r in _rows() if r["action"] == "core.arm"][-1]
    assert 0 < _longest(row["detail"]["why"], "x") <= RECEIPT

# --- one fingerprint per list, whatever its order, and no two lists share one ---------

def test_two_lists_that_join_the_same_have_different_fingerprints():
    one, two = ["A" * 128, "a\nb", "c"], ["A" * 128, "a", "b\nc"]
    assert rawdoor.said_names(one)[-1] != rawdoor.said_names(two)[-1]
    assert rawdoor.said_names(one)[-1] == _tail(one, 1) and rawdoor.said_names(two)[-1] == _tail(two, 1)


def test_two_orders_of_one_list_have_one_fingerprint():
    names = ["x" * 100, "y" * 100, "z"]
    first, second = rawdoor.said_names(names), rawdoor.said_names([names[1], names[0], names[2]])
    assert first[-1].split("sha256:")[1] == second[-1].split("sha256:")[1] == _tail(names, 1).split("sha256:")[1]



# --- the MCP validation refusal says the caller's names within the bound ----

def _validation(args: dict) -> str:
    import asyncio
    try:
        asyncio.run(door.build_server().call_tool("proximo_read", {"plane": "pve", "path": "/version", **args}))
    except Exception as e:  # noqa: BLE001 -- the SDK wraps the refusal; its text is what a caller reads
        return str(e)
    raise AssertionError("the call was not refused")


def test_three_undeclared_names_of_128_hold_128_of_the_callers_characters_in_all(env_free, tmp_path, monkeypatch):
    monkeypatch.setenv("PROXIMO_AUDIT_LOG", str(tmp_path / "audit.log"))
    names = [c * 128 for c in "PQR"]
    text = _validation(dict.fromkeys(names, 1))
    assert "unexpected arguments" in text
    assert sum(len(n) for n in names if n in text) <= BOUND and sum(text.count(c) for c in "PQR") <= BOUND


def test_six_short_undeclared_names_show_three_and_count_the_rest(env_free, tmp_path, monkeypatch):
    monkeypatch.setenv("PROXIMO_AUDIT_LOG", str(tmp_path / "audit.log"))
    names = [f"undeclared{i}" for i in range(6)]
    text = _validation(dict.fromkeys(names, 1))
    assert sum(n in text for n in names) == 3 and "(and 3 more)" in text

@pytest.fixture
def env_free(monkeypatch):
    """No box configured: what is judged here is said before any box is needed."""
    for var in [v for v in os.environ if v.startswith("PROXIMO_")
                and v not in ("PROXIMO_ENV_FILE", "PROXIMO_AUDIT_LOG")]:     # the pin on the real file stays
        monkeypatch.delenv(var)
