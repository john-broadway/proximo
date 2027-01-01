"""A caller's own bytes and the ledger's own record keep their bounds.

The vendor's words reach every caller whole. Two things are not the vendor's words and keep their
controls:

- What a caller sent, echoed back in a refusal or an answer. It holds at most `echo.MAX_INPUT["value"]`
  of the caller's bytes IN TOTAL. Past that bound it holds a count and one fingerprint of the whole list.
- A ledger row's copy of free text (an exception's, a lane's refusal). It holds at most
  `secret_file.RECEIPT_TEXT`.

Expected values are written here from that rule, never read from the code.
"""
from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os

import pytest

from conftest import McpRefused, mcp_call
from proximo import echo
from proximo.core import arguments, engine, governance, planner, task_wait, tools
from proximo.core.ledger import find_entry
from proximo.core.row import Row, Verdict
from proximo.doors import shell as shell
from proximo.errors import ProximoError

BOUND = 128                 # MAX_INPUT["value"]: the caller's bytes one refusal or answer field may hold
RECEIPT = 400               # RECEIPT_TEXT: what a ledger row keeps of free text
CONFIG = "/nodes/{node}/qemu/{vmid}/config"


def _rows() -> list[dict]:
    log = os.environ["PROXIMO_LEDGER_LOG"]
    return [json.loads(x) for x in open(log, encoding="utf-8") if x.strip()] if os.path.exists(log) else []


def _tail(names: list[str], shown: int) -> str:
    """How a list past the bound ends: the count of the rest and one fingerprint of the whole list. The
    fingerprint is the first 12 hex of the SHA-256 over the names in sorted order. Each name goes in as its
    byte length in eight big-endian bytes, then its UTF-8 bytes (a lone surrogate passed through). So no
    name can forge the boundary of another, and the order the caller gave them in changes nothing."""
    digest = hashlib.sha256()
    for name in sorted(names):
        data = name.encode("utf-8", "surrogatepass")
        digest.update(len(data).to_bytes(8, "big") + data)
    return f"and {len(names) - shown} more, sha256:{digest.hexdigest()[:12]}"


def _shell(argv: list[str]) -> str:
    err = io.StringIO()
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(err):
        shell.main(argv)
    return err.getvalue()


# --- the bound is per refusal, not per name ------------------------------------------------------

def test_an_unknown_argument_refusal_holds_the_bound_whatever_the_count(armed_remote):
    names = sorted(f"n{i:05d}" + "Q" * 100 for i in range(20_000))
    with pytest.raises(ProximoError) as e:
        arguments.check_args(engine.resolve("pve", "PUT", CONFIG), dict.fromkeys(names, 1))
    said = str(e.value)
    shown = [n for n in names if n in said]
    assert sum(len(n) for n in shown) <= BOUND and _tail(names, len(shown)) in said
    with pytest.raises(ProximoError):                     # through the seam: the refusal's ledger row too
        engine.execute(Row(**{**engine.resolve("pve", "PUT", CONFIG).__dict__}),
                       dict.fromkeys(names, 1), config=armed_remote, path="/nodes/pve1/qemu/100/config")
    row = json.dumps([r for r in _rows() if r["action"] == "refuse"][-1])
    assert row.count("Q" * 100) * 106 <= BOUND and _tail(names, row.count("Q" * 100)) in row


def test_a_plans_unknown_parameters_hold_the_bound(armed_remote):
    names = [f"nope{i:03d}" for i in range(50)]
    out = planner.plan(engine.resolve("pve", "POST", "/nodes/{node}/qemu"), {}, "/nodes/pve1/qemu",
                       config=armed_remote,
                      detail=",".join(names))
    got = out["unknown_parameters"]
    shown = [n for n in got if n in names]
    assert sum(len(n) for n in shown) <= BOUND and got[len(shown):] == [_tail(names, len(shown))]


def test_a_plan_refuses_a_name_and_a_fields_list_past_the_bound_by_their_length(armed_remote):
    row = engine.resolve("pve", "POST", "/nodes/{node}/qemu")
    with pytest.raises(ProximoError, match="60000 characters") as e:
        planner.plan(row, {"Z" * 60_000: 1}, "/nodes/pve1/qemu", config=armed_remote)
    assert "Z" * 129 not in str(e.value)
    with pytest.raises(ProximoError, match="60000 characters") as e:
        planner.plan(row, {}, "/nodes/pve1/qemu", config=armed_remote, detail="x" * 60_000)
    assert "x" * 129 not in str(e.value)


def test_an_unknown_product_site_or_remote_is_said_by_its_length_and_fingerprint(env_free):
    big = "Z" * 60_000
    with pytest.raises(ProximoError) as e:
        engine.resolve(big, "GET", "/nodes")
    assert f"[60000 chars sha256:{echo.fingerprint(big)}]" in str(e.value) and "Z" * 129 not in str(e.value)
    with pytest.raises(ProximoError) as e:
        tools.find("nodes", product=big)
    assert f"unknown product [60000 chars sha256:{echo.fingerprint(big)}]" in str(e.value)
    assert "Z" * 129 not in str(e.value)
    for flag, what in (("--remote", "unknown remote"), ("--site", "unknown site")):
        err = _shell(["GET", "/nodes", flag, big])
        assert "Z" * 129 not in err and f"{what} [60000 chars sha256:{echo.fingerprint(big)}]" in err, err[:300]


def test_consent_shows_prefix_is_said_by_its_length_and_fingerprint(env_free):
    from proximo.core.ledger import LedgerConfig
    from proximo.core.ledger_open import open_ledger
    open_ledger(LedgerConfig.from_environment()).record("refuse", path="pve:GET /x", outcome="refused", detail={})
    big = "a" * 60_000
    err = _shell(["consent", "show", big])
    assert "a" * 129 not in err and f"[60000 chars sha256:{echo.fingerprint(big)}]" in err


def test_find_entry_says_an_over_long_ref_by_its_length_and_fingerprint():
    big = "z" * 60_000
    with pytest.raises(ProximoError) as e:
        find_entry([], big, "log")
    assert f"[60000 chars sha256:{echo.fingerprint(big)}]" in str(e.value) and "z" * 129 not in str(e.value)


# --- the ledger's own record is bounded ------------------------------------------------------------

def test_a_client_that_fails_to_build_writes_a_bounded_reason_and_answers_whole(armed_remote, monkeypatch):
    def boom(product, c=None):
        raise RuntimeError("x" * 5000)
    monkeypatch.setattr(engine, "_client", boom)
    with pytest.raises(ProximoError) as e:
        engine.execute(engine.resolve("pve", "GET", "/version"), {}, config=armed_remote, path="/version")
    assert "x" * 5000 in str(e.value)                                    # the answer: whole
    reason = [r for r in _rows() if r["action"] == "refuse"][-1]["detail"]["reason"]
    assert reason.startswith("pve is not configured to be called: RuntimeError: x") and len(reason) <= 60 + RECEIPT


# --- the ledger's bound on a snapshot refusal, a diagnose row and an arm row, each on the real row ---

def _longest(text: str, ch: str) -> int:
    run = best = 0
    for c in text:
        run = run + 1 if c == ch else 0
        best = max(best, run)
    return best


def test_a_safety_snapshot_that_fails_writes_a_bounded_reason_and_answers_whole(
        armed_remote, monkeypatch, estate):
    """The ledger's copy is bounded and the answer holds the vendor's words whole, in `_take_snapshot_first`."""
    import test_a_container_command_takes_a_snapshot_first as tss
    estate.change("pve", nodes={tss.NODE: "pve"})          # the SSH destination of the node
    monkeypatch.setenv("PROXIMO_ENABLE_EXEC", "1")
    monkeypatch.setenv("PROXIMO_CT_ALLOWLIST", tss.CT)
    monkeypatch.setattr(task_wait, "_SLEEP", lambda s: None)
    api, sh = tss._wire(monkeypatch, fail=RuntimeError("x" * 5000))
    with pytest.raises(ProximoError) as e:
        tss._exec(estate.remote("pve"), snapshot=True)
    assert "x" * 5000 in str(e.value) and sh.calls == []              # the answer: whole; nothing ran
    row = [r for r in _rows() if r["action"] == "refuse" and r["detail"].get("needs") == "undo"][-1]
    assert 0 < _longest(row["detail"]["reason"], "x") < RECEIPT        # the row: the ledger's bounded copy


def test_a_closed_lanes_reason_is_bounded_on_the_diagnose_row_and_whole_in_the_answer(armed_remote, monkeypatch):
    """The bound on diagnose's `skipped` reason."""
    import test_diagnose_reads_health_with_advisory_flags as tdg
    from proximo.core import diagnose
    tdg._wire(monkeypatch, {"/status/current": tdg.FX["lxc_running"]})
    real = governance.govern

    def govern(row, **kw):
        got = real(row, **kw)
        return Verdict(False, "x" * 5000, got.needs) if not got.allowed and got.needs == "shell" else got
    monkeypatch.setattr(governance, "govern", govern)
    out = diagnose.run("pve", tdg.LXC, config=armed_remote)
    assert "x" * 5000 in out["shell"]["skipped"]                         # the answer: whole
    row = [r for r in _rows() if r["action"] == "diagnose"][-1]
    assert 0 < _longest(json.dumps(row["detail"]["skipped"]), "x") <= RECEIPT


def test_an_arm_that_fails_writes_a_bounded_why_and_says_it_whole(monkeypatch, tmp_path, capsys, estate):
    """The bound on the arm row's `why` (`shell._arm_with_a_ticket`)."""
    import httpx

    import test_ticket_is_the_arm as tta
    from proximo.vendor import wire
    for var in [v for v in os.environ if v.startswith("PROXIMO_") and v not in ("PROXIMO_ENV_FILE", "PROXIMO_SITES")]:
        monkeypatch.delenv(var)
    served = tmp_path / "served.tok"
    served.write_text("op@pam!read=22222222-2222-2222-2222-222222222222")
    served.chmod(0o600)
    estate.one("pve", base_url=tta.URL, token_path=str(served))
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    monkeypatch.setattr(shell.sys.stdin, "isatty", lambda: True)
    monkeypatch.setattr(shell, "_prompt_secret", lambda label: "pw")

    def refused(*a, **kw):
        raise httpx.ConnectError("x" * 5000)
    monkeypatch.setattr(wire, "ticket_login", refused)
    assert shell.main(["arm"]) == shell.EXIT_REFUSED
    assert "x" * 5000 in capsys.readouterr().err                         # said to the operator whole
    row = [r for r in _rows() if r["action"] == "arm"][-1]
    assert 0 < _longest(row["detail"]["why"], "x") <= RECEIPT

# --- one fingerprint per list, whatever its order, and no two lists share one ---------

def test_two_lists_that_join_the_same_have_different_fingerprints():
    one, two = ["A" * 128, "a\nb", "c"], ["A" * 128, "a", "b\nc"]
    assert echo.said_names(one)[-1] != echo.said_names(two)[-1]
    assert echo.said_names(one)[-1] == _tail(one, 1) and echo.said_names(two)[-1] == _tail(two, 1)


def test_two_orders_of_one_list_have_one_fingerprint():
    names = ["x" * 100, "y" * 100, "z"]
    first, second = echo.said_names(names), echo.said_names([names[1], names[0], names[2]])
    assert first[-1].split("sha256:")[1] == second[-1].split("sha256:")[1] == _tail(names, 1).split("sha256:")[1]


# --- the refusal of an argument that a tool does not declare says one name, within the bound ----

def _validation(args: dict) -> str:
    import asyncio
    try:
        asyncio.run(mcp_call("proximo_read", {"remote": "pve", "path": "/version", **args}))
    except McpRefused as e:
        return str(e)
    raise AssertionError("the call was not refused")


def test_three_undeclared_names_of_128_hold_128_of_the_callers_characters_in_all(env_free, tmp_path, monkeypatch):
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    names = [c * 128 for c in "PQR"]
    text = _validation(dict.fromkeys(names, 1))
    assert text.startswith("proximo_read takes no argument named 'PPP")
    assert sum(len(n) for n in names if n in text) <= BOUND and sum(text.count(c) for c in "PQR") <= BOUND
    longer = _validation({"P" * 129: 1})
    assert longer == "the name is 129 characters; the longest this door takes is 128"


def test_six_undeclared_names_show_the_first_one(env_free, tmp_path, monkeypatch):
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    names = [f"undeclared{i}" for i in range(6)]
    text = _validation(dict.fromkeys(names, 1))
    assert [n for n in names if n in text] == ["undeclared0"]

@pytest.fixture
def env_free(monkeypatch):
    """No variable of Proximo is set but the pins, and the sites file is the default estate: what is judged
    here is said before a call reaches a remote."""
    for var in [v for v in os.environ if v.startswith("PROXIMO_")
                and v not in ("PROXIMO_ENV_FILE", "PROXIMO_LEDGER_LOG", "PROXIMO_SITES")]:   # the pins stay
        monkeypatch.delenv(var)
