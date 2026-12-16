"""Four frictions a local model met driving Proximo over stdio, held on every door.

1. A path with no leading slash that, with one in front, is EXACTLY one published address (a template counts)
   is that address; any other words are still words to find.
2. A value outside an `enum` the vendor's own published corpus carries for a parameter is refused before the
   wire, naming the published values, on a read, on a mutation's plan and on a call; where the corpus publishes
   no enum nothing is refused. The shell says it as the caller's own mistake (3).
3. The `fields=` refusal on an untrusted address names how many keys the rows carry and never which: the build
   publishes no response keys, so what a row carries is data a guest may have authored.
4. A /cluster/resources-sized answer comes back whole on every door (door contract 7).
All names and values below are invented.
"""
from __future__ import annotations

import asyncio
import contextlib
import io
import json
import uuid
from typing import Any

import pytest

import test_hidden_characters_in_vendor_data as thc
import test_safety_holds_at_every_door as seam
import test_the_library_exits_escape_hidden_characters as lib

vendor = thc.vendor

RESOURCES = "/cluster/resources"
STATUS = "/nodes/pve1/status"
CONFIG = "/nodes/pve1/qemu/101/config"
DOORS = ["rest", "mcp-stdio", "mcp-http", "a2a", "shell"]


def _rows(n: int = 45) -> list[dict[str, Any]]:
    """A /cluster/resources-sized answer, every field the vendor sends and invented names."""
    return [{"id": f"qemu/{100 + i}", "type": "qemu" if i % 2 else "lxc", "node": "pve1", "vmid": 100 + i,
             "name": f"guest-{i}-with-a-longish-invented-name", "status": "running", "maxcpu": 4, "maxmem": 8 << 30,
             "mem": i << 20, "disk": 0, "maxdisk": 32 << 30, "uptime": 1000 + i, "template": 0, "tags": "a;b"}
            for i in range(n)]


def _a2a(tool: str, args: dict[str, Any]) -> tuple[bool, Any]:
    """(completed, the answer's JSON text part when it did, else the failure's sentence)."""
    from proximo.core.doors.a2a import door as a2a
    app = a2a.build_app(f"{seam.BASE}/", token=seam.NET_BEARER)
    body = {"jsonrpc": "2.0", "id": "f", "method": "SendMessage",
            "params": {"message": {"messageId": str(uuid.uuid4()), "role": "ROLE_USER",
                                   "parts": [{"data": {"tool": tool, "params": args}}]}}}
    task = asyncio.run(lib._a2a_post(app, body)).json()["result"]["task"]
    if task["status"]["state"] == "TASK_STATE_COMPLETED":
        (text,) = [p for p in task["artifacts"][0]["parts"] if p.get("mediaType") == "application/json"]
        return True, json.loads(text["text"])
    return False, task["status"]["message"]["parts"][0]["text"]


def _shell(argv: list[str]) -> tuple[int, str, str]:
    from proximo.core.doors import cli
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        rc = cli.main(argv)
    return rc, out.getvalue(), err.getvalue()


def _drive(which: str, tool: str, plane: str, method: str, path: str, args: dict[str, Any] | None = None,
           fields: str | None = None) -> tuple[bool, Any]:
    """The same call on one door: (it answered, the answer's JSON, or the refusal's sentence)."""
    args = args or {}
    if which == "shell":
        argv = [plane, method, path, *[f"{k}={v}" for k, v in args.items()]]
        argv += ["--plan"] if tool == "proximo_plan" else []
        argv += ["--fields", fields] if fields else []
        rc, out, err = _shell(argv)
        if rc == 0 or (tool == "proximo_plan" and out.strip().startswith("{")):
            return True, json.loads(out)
        return False, err
    params: dict[str, Any] = {"plane": plane, "path": path, **({"args": args} if args else {})}
    if tool != "proximo_read":
        params["method"] = method
    if fields:
        params["fields"] = fields
    if tool == "proximo_call":
        params.update(confirm=True, wait=0)
    if which == "a2a":
        return _a2a(tool, params)
    if which == "rest":
        from proximo.core.doors import http
        status, text = asyncio.run(seam._asgi_post(http.build_app(token=seam.NET_BEARER), f"/tools/{tool}", params))
        body = json.loads(text)
        return ("error" not in body), body if "error" not in body else body["error"]
    if which == "mcp-http":
        r = asyncio.run(lib._mcp_post(lib.MODES["json"], tool, params))
        result = json.loads(r.text)["result"]
        text = result["content"][0]["text"]
        return (not result.get("isError")), json.loads(text) if not result.get("isError") else text
    try:
        result = asyncio.run(seam.door.build_server().call_tool(tool, params))
    except Exception as e:                                  # the SDK's ToolError: a refusal, as its text
        return False, str(e)
    blocks = result[0] if isinstance(result, tuple) else getattr(result, "content", result)
    (text,) = [b.text for b in blocks if getattr(b, "text", None) is not None]
    try:
        return True, json.loads(text)
    except ValueError:
        return False, text


@pytest.fixture
def sent(vendor):
    """Every call the vendor was dialled with, reads too."""
    calls: list[tuple[str, str, Any]] = []
    inner = vendor.call

    def call(method, path, params=None):
        calls.append((method, path, params))
        return inner(method, path, params)

    vendor.call = call
    vendor.answers[RESOURCES] = _rows()
    vendor.answers[STATUS] = {"uptime": 7, "kversion": "invented"}
    return calls


# ---- 1. a path with no leading slash -------------------------------------------------------------------------

@pytest.mark.parametrize("which", DOORS)
@pytest.mark.parametrize("words,wanted", [("cluster/resources", RESOURCES), ("nodes/pve1/status", STATUS)])
def test_an_exact_address_without_its_slash_is_read(sent, which, words, wanted):
    ok, out = _drive(which, "proximo_read", "pve", "GET", words)
    assert ok, out
    assert "matches" not in out and out["data"], str(out)[:300]
    assert [c[1] for c in sent] == [wanted]


@pytest.mark.parametrize("which", DOORS)
def test_an_exact_address_without_its_slash_is_planned(sent, which):
    ok, out = _drive(which, "proximo_plan", "pve", "GET", "cluster/resources")
    assert ok, out
    assert out["address"] == "GET /cluster/resources", str(out)[:300]


@pytest.mark.parametrize("which", ["rest", "mcp-stdio", "mcp-http", "a2a"])
def test_ordinary_words_still_find(sent, which):
    ok, out = _drive(which, "proximo_read", "pve", "GET", "cluster resources")
    assert ok, out
    assert "matches" in out and "data" not in out, str(out)[:300]
    assert sent == []


@pytest.mark.parametrize("which", ["rest", "mcp-stdio", "mcp-http", "a2a"])
def test_a_word_that_is_no_address_with_a_slash_in_front_is_still_words(sent, which):
    ok, out = _drive(which, "proximo_read", "pve", "GET", "cluster/nonesuch")
    assert not ok and "no published address matched" in str(out), str(out)[:300]
    assert sent == []


SLASHLESS_WRITE = "nodes/pve1/lxc/100/status/stop"


@pytest.mark.parametrize("which", DOORS)
@pytest.mark.parametrize("method,tool", [("POST", "proximo_plan"), ("POST", "proximo_call"),
                                         ("PUT", "proximo_plan"), ("DELETE", "proximo_call")])
def test_a_write_without_its_leading_slash_is_refused_as_malformed_on_every_door(sent, which, method, tool):
    """A slashless path is the address for READS and finding only: a write names its exact path, slash and all,
    on every door, the shell included, and the refusal is the same sentence."""
    path = {"POST": SLASHLESS_WRITE, "PUT": "nodes/pve1/qemu/101/config", "DELETE": "nodes/pve1/qemu/101"}[method]
    ok, out = _drive(which, tool, "pve", method, path, {"description": "x"} if method == "PUT" else None)
    assert not ok and "malformed path" in str(out) and path in str(out), (which, str(out)[:300])
    assert [c for c in sent if c[0] != "GET"] == []


def test_the_shell_refuses_a_slashless_write_with_the_exit_of_a_malformed_path(sent):
    rc, out, err = _shell(["pve", "POST", "/nodes//pve1/lxc/100/status/stop", "--confirm", "--wait", "0"])
    rc2, out2, err2 = _shell(["pve", "POST", SLASHLESS_WRITE, "--confirm", "--wait", "0"])
    assert rc2 == rc and rc2 != 0 and out2 == "" and "malformed path" in err2, (rc, rc2, err2)
    assert [c for c in sent if c[0] != "GET"] == []


def test_the_shell_still_reads_a_slashless_exact_address(sent):
    rc, out, err = _shell(["pve", "GET", "cluster/resources"])
    assert rc == 0 and [c[1] for c in sent] == [RESOURCES], (rc, err)


# ---- 2. a value outside the vendor's published enum -----------------------------------------------------------

def _enum(plane: str, method: str, path: str, name: str) -> list[str]:
    from proximo.core.vendor import apitree
    (row,) = [r for r in apitree.published()["rows"]
              if (r["product"], r["method"], r["path"]) == (plane, method, path)]
    return row["params"][name]["enum"]


def test_the_corpus_publishes_the_enums_the_tests_stand_on():
    assert _enum("pve", "GET", RESOURCES, "type") == ["vm", "storage", "node", "sdn"]
    assert _enum("pve", "PUT", "/nodes/{node}/qemu/{vmid}/config", "bios") == ["seabios", "ovmf"]


@pytest.mark.parametrize("which", DOORS)
def test_a_read_value_outside_the_published_enum_is_refused_before_the_wire(sent, which):
    ok, out = _drive(which, "proximo_read", "pve", "GET", RESOURCES, {"type": "qemu"})
    assert not ok, out
    assert "'qemu'" in str(out) and "vm, storage, node, sdn" in str(out), str(out)[:400]
    assert sent == []


@pytest.mark.parametrize("which", DOORS)
def test_a_value_inside_the_published_enum_goes_through(sent, which):
    ok, out = _drive(which, "proximo_read", "pve", "GET", RESOURCES, {"type": "vm"})
    assert ok, out
    assert [c[1] for c in sent] == [RESOURCES] and sent[0][2] == {"type": "vm"}


@pytest.mark.parametrize("which", DOORS)
def test_a_mutations_plan_refuses_a_value_outside_the_published_enum(sent, which):
    ok, out = _drive(which, "proximo_plan", "pve", "PUT", CONFIG, {"bios": "uefi"})
    assert ok, out                           # a plan is an answer; the shell prints it and exits 3 (the caller's value)
    assert out["allowed"] is False and out["needs"] == "arguments", str(out)[:400]
    assert out["refusal"] == "argument-value", str(out)[:400]      # the kind, on every door: not read from the words
    text = out["reason"]
    assert "'uefi'" in text and "seabios, ovmf" in text, text
    assert [c for c in sent if c[0] != "GET"] == []


@pytest.mark.parametrize("which", ["rest", "mcp-stdio", "mcp-http", "a2a"])
def test_a_confirmed_call_refuses_a_value_outside_the_published_enum_and_sends_nothing(vendor, sent, which):
    ok, out = _drive(which, "proximo_call", "pve", "PUT", CONFIG, {"bios": "uefi"})
    assert not ok and "seabios, ovmf" in str(out), str(out)[:300]
    assert vendor.sent == []


def test_the_shell_says_a_value_outside_the_published_enum_as_the_callers_own_mistake(sent):
    rc, out, err = _shell(["pve", "GET", RESOURCES, "type=qemu"])
    assert rc == 3 and out == "" and "vm, storage, node, sdn" in err and err.startswith("usage:"), (rc, err)
    assert sent == []
    rc, out, err = _shell(["pve", "PUT", CONFIG, "bios=uefi", "--confirm", "--wait", "0"])
    assert rc == 3 and "seabios, ovmf" in err, (rc, err)
    assert [c for c in sent if c[0] != "GET"] == []
    rc, out, err = _shell(["pve", "PUT", CONFIG, "bios=uefi"])      # a mutation's plan: one mistake, one code
    assert rc == 3 and "seabios, ovmf" in err and err.startswith("usage:"), (rc, err)
    rc, out, err = _shell(["pve", "PUT", CONFIG, "bios=uefi", "--plan"])
    assert rc == 3 and "seabios, ovmf" in err, (rc, err)
    assert json.loads(out)["refusal"] == "argument-value"           # the plan is still printed whole
    assert [c for c in sent if c[0] != "GET"] == []


def test_the_other_plan_refusals_keep_exit_2(sent):
    """Only the value outside a published enum is the caller's mistake by kind: a plan refused for another
    reason (a path placeholder given twice with different values) stays a refused plan, 2, and carries no kind."""
    rc, out, err = _shell(["pve", "POST", "/nodes/pve1/lxc/100/status/stop", "vmid=999", "--plan"])
    plan = json.loads(out)
    assert plan["allowed"] is False and plan["needs"] == "arguments" and "refusal" not in plan, plan
    assert rc == 2, (rc, err)


def test_a_parameter_with_no_published_enum_is_never_refused_for_its_value(sent):
    """`description` publishes no enum: any text goes to the vendor, which is the vendor's to judge."""
    ok, out = _drive("mcp-stdio", "proximo_plan", "pve", "PUT", CONFIG, {"description": "anything at all"})
    assert ok and out["allowed"] is True, str(out)[:300]


def test_a_refusal_for_an_enum_is_in_the_ledger_with_the_argument_reason(vendor, sent):
    from proximo.core.engine import engine
    row = engine.resolve("pve", "GET", RESOURCES)
    with pytest.raises(engine.ArgumentRefused, match="vm, storage, node, sdn"):
        engine.execute(row, {"type": "lxc"}, path=RESOURCES)
    assert sent == []


def test_an_integer_enum_is_compared_as_the_vendor_reads_it():
    from proximo.core.engine import engine
    row = engine.resolve("pve", "POST", "/storage")
    assert _enum("pve", "POST", "/storage", "saferemove-stepsize") == ["1", "2", "4", "8", "16", "32"]
    assert engine.enum_refusal(row, {"saferemove-stepsize": "04"}) is None
    assert engine.enum_refusal(row, {"saferemove-stepsize": 4}) is None
    assert "1, 2, 4, 8, 16, 32" in (engine.enum_refusal(row, {"saferemove-stepsize": "3"}) or "")


# ---- 3. the fields refusal on an untrusted address -----------------------------------------------------------

@pytest.mark.parametrize("which", ["rest", "mcp-stdio"])
def test_a_fields_refusal_on_an_untrusted_address_counts_the_keys_and_never_names_them(sent, which):
    ok, out = _drive(which, "proximo_read", "pve", "GET", RESOURCES, fields="nonesuch")
    assert not ok, out
    text = str(out)
    assert "no row carries 'nonesuch'" in text and "14 keys" in text and "fields='all'" in text, text
    assert "maxdisk" not in text and "uptime" not in text, text


# ---- 4. the answer is whole on every door ---------------------------------------------------------------------

@pytest.mark.parametrize("which", DOORS)
def test_a_cluster_resources_sized_answer_comes_back_whole_on_every_door(sent, which):
    rows = _rows()
    assert len(json.dumps(rows)) > 10_000
    ok, out = _drive(which, "proximo_read", "pve", "GET", RESOURCES)
    assert ok, out
    assert out["data"] == rows
