#!/usr/bin/env python3
"""The door contract: the MCP door's public interface, frozen so it changes only on purpose.

Any client of the door (an agent, an integration, a script) depends on two things:

- the six tools as `tools/list` hands them over (name, description, input schema, read-only hint);
- the shapes of the answers (the keys of a plan, a read, a find, a refusal's words, every `needs` a
  refusal can carry).

THIS file, `docs/door-contract.json`, is that interface, and the suite holds the door to it. A door
that drifts from the file is red until the change is made on purpose, with `--bump`, which raises
`contract`. The suite then asks for the CHANGELOG line that tells every client the interface moved.
Values that move with an authored record (`why`) are not the contract; their keys are.

A door offers `site`, `remote` and `product` only where its sites file gives a choice. So
the contract is built for a sites file that gives each choice (`sample_sites`): two sites, more
than one remote in each, all four products. That is the door with each argument. A door with
a smaller sites file has the same tools with fewer arguments.

Built in process, a scratch ledger, the operator's env file pointed at nothing. The one read that
needs rows is served two synthetic rows by a stand-in client, so nothing dials.

    uv run python scripts/generate_door_contract.py           # refuses if the door drifted
    uv run python scripts/generate_door_contract.py --bump    # a deliberate change: contract + 1
"""
from __future__ import annotations

import argparse
import ast
import asyncio
import json
import os
import re
import sys
import tempfile
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "docs" / "door-contract.json"
# The keys whose VALUES are protocol a client acts on; every other value is content.
PROTOCOL = ("status", "allowed", "needs", "access", "ok")
_ROWS = [{"id": "qemu/101", "type": "qemu", "node": "n1", "vmid": 101, "name": "a", "status": "running", "mem": 1},
         {"id": "lxc/102", "type": "lxc", "node": "n1", "vmid": 102, "name": "b", "status": "stopped", "mem": 2}]
# (tool, arguments, env): each answer a client meets, and each refusal lane the door can say no in.
# "ARMED" is the synthetic estate with its served token equal to its arm source. Each sample sets
# its own switches over the base env; the one order that matters is the rate pair: the first call
# under a cap of one takes the slot, the second is over the budget.
_MAIN = {"site": "home", "remote": "main"}
_STOP = {**_MAIN, "method": "POST", "path": "/nodes/n1/qemu/101/status/stop"}
_CONFIG = {**_MAIN, "method": "PUT", "path": "/nodes/n1/qemu/101/config", "args": {"memory": "2048"}}
SAMPLES: list[tuple[str, dict[str, Any], dict[str, str]]] = [
    ("proximo_find", {"query": "stop a vm"}, {}),
    ("proximo_plan", dict(_STOP), {}),
    # a restore without `unique`: the plan carries a note (notes.toml), a key no other sample fires
    ("proximo_plan", {**_MAIN, "method": "POST", "path": "/nodes/n1/qemu",
                      "args": {"vmid": "103", "archive": "local:backup/vzdump-qemu-101.vma.zst"}}, {}),
    ("proximo_call", dict(_STOP), {}),
    ("proximo_call", dict(_STOP, confirm=True), {}),
    ("proximo_read", {**_MAIN, "path": "/cluster/resources"}, {}),
    ("proximo_read", {**_MAIN, "path": "/no/such/address"}, {}),
    ("proximo_call", dict(_CONFIG, confirm=True), {"ARMED": "1"}),
    ("proximo_call", dict(_STOP, confirm=True), {"ARMED": "1"}),
    ("proximo_call", dict(_STOP, confirm=True), {"ARMED": "1", "PROXIMO_RATE_MAX": "1"}),
    ("proximo_call", dict(_STOP, confirm=True), {"ARMED": "1", "PROXIMO_RATE_MAX": "1"}),
    ("proximo_call", dict(_STOP, confirm=True), {"ARMED": "1", "PROXIMO_FORBID": "pve:POST /nodes"}),
    ("proximo_call", dict(_STOP, confirm=True), {"ARMED": "1", "CONSENT": "1"}),
    ("proximo_call", dict(_STOP, confirm=True), {"ARMED": "1", "TRIP": "1"}),
    ("proximo_call", {**_MAIN, "method": "PUT", "path": "/nodes/n1/qemu/101/config",
                      "args": {"no-such-argument": "1"}, "confirm": True}, {"ARMED": "1"}),
    ("proximo_call", {"site": "home", "remote": "backup", "method": "POST", "path": "/access/ticket",
                      "confirm": True}, {"ARMED": "1"}),
    ("proximo_read", {**_MAIN, "path": "/nodes/n1/lxc/101/probe", "args": {"probe": "disk"}}, {}),
    # a name that the sites file does not have: the refusal does not give the names that exist
    ("proximo_read", {"site": "home", "remote": "nowhere", "path": "/version"}, {}),
    # a site with more than one remote, and the call names none
    ("proximo_read", {"site": "home", "path": "/version"}, {}),
    ("proximo_ledger_entries", {"limit": 1}, {}),
    ("proximo_ledger_verify", {}, {}),
]
# Keys whose values are the vendor's content (its parameters, its records), not the door's shape.
_VENDOR = frozenset({"arguments", "before", "current", "data", "params", "published_parameters"})


def needs_vocabulary() -> list[str]:
    """Every `needs` the core can put on a refusal, swept from the code (tests/core/test_needs_are_documented.py
    holds the docs to the same sweep):

    - the first argument of a `Refusal(...)`;
    - the third argument of a `Verdict(...)`;
    - the second argument of a `refuse(...)`;
    - a `needs=` keyword;
    - a `"needs":` dict key;
    - the opt-in lanes, which refuse under their own name."""
    from proximo.core import gates
    found = set(gates._LANES)
    for py in (ROOT / "src" / "proximo").rglob("*.py"):
        for n in ast.walk(ast.parse(py.read_text())):
            if isinstance(n, ast.Call):
                fn = getattr(n.func, "id", getattr(n.func, "attr", ""))
                pos = {"Refusal": 0, "Verdict": 2, "refuse": 1}.get(fn)
                if pos is not None and len(n.args) > pos and isinstance(n.args[pos], ast.Constant):
                    found.add(n.args[pos].value)
                found |= {k.value.value for k in n.keywords
                          if k.arg == "needs" and isinstance(k.value, ast.Constant)}
            elif isinstance(n, ast.Dict):
                found |= {v.value for k, v in zip(n.keys, n.values, strict=True)
                          if isinstance(k, ast.Constant) and k.value == "needs" and isinstance(v, ast.Constant)}
    return sorted(v for v in found if isinstance(v, str) and v)


def _shape(answer: Any, depth: int = 2) -> Any:
    """The keys of an answer two levels down, but not under the vendor's own content. The protocol
    values are kept, and a list of records is shown by its first."""
    if not isinstance(answer, dict):
        return type(answer).__name__
    out: dict[str, Any] = {"keys": sorted(answer)}
    out |= {k: answer[k] for k in PROTOCOL if k in answer}
    for k, v in sorted(answer.items()):
        if isinstance(v, list) and v and isinstance(v[0], dict):
            out[f"{k}[]"] = sorted(v[0])
        elif isinstance(v, dict) and v and depth > 1 and k not in _VENDOR:
            out[f"{k}."] = _shape(v, depth - 1)
    return out


def _authored() -> list[str]:
    """Every authored sentence a refusal can quote (a held line), longest first."""
    from proximo.core import governance
    said = {s for row in governance.table().values() for s in (row.held,) if s}
    return sorted(said, key=len, reverse=True)


def _words(text: str, scratch: str) -> str:
    """A refusal's words with what is not the door's taken out: an authored sentence (content, as
    a held sentence is), the scratch dir, ids, times."""
    for said in _authored():
        text = text.replace(said, "<why>")
    text = text.replace(scratch, "<scratch>")
    text = re.sub(r"\d{4}-\d\d-\d\dT[\d:.]+(?:\+00:00|Z)?", "<time>", text)
    return re.sub(r"\b[0-9a-f]{12,}\b", "<id>", text)


def _answer(call: Any, name: str, args: dict[str, Any], scratch: str) -> Any:
    result = asyncio.run(call(name, args))
    if result.get("isError"):          # a refusal reaches the client as its own words
        return {"refused": _words("\n".join(block["text"] for block in result["content"]), scratch)}
    raw = result["structuredContent"]
    shape = _shape(raw)
    if isinstance(raw, dict) and isinstance(raw.get("reason"), str):   # a plan's refusal, in words
        shape["reason"] = _words(raw["reason"], scratch)
    return shape


class _Estate:
    """The synthetic estate behind the one wire client: a POST answers a task id, a task's status
    says it finished, any other GET answers the rows (a list) or one record (a dict)."""
    def call(self, method: str, path: str, params: Any = None) -> Any:
        if method != "GET":
            return "UPID:n1:00000001:00000002:00000003:qmstop:101:root@pam:"
        if path.endswith("/status") and "/tasks/" in path:
            return {"status": "stopped", "exitstatus": "OK"}
        if path.endswith("/config") or path.endswith("/current"):
            return {"memory": "1024", "name": "a", "status": "running"}
        return [dict(r) for r in _ROWS]


def build() -> dict[str, Any]:
    """The contract as the door serves it now (everything but the `contract` number). The process
    environment is put back as it was found, so a suite's own pins survive the run."""
    saved = dict(os.environ)
    try:
        # The scratch folder is removed with the run: /tmp can be memory-backed, and one folder left per run
        # fills it.
        with tempfile.TemporaryDirectory(prefix="door-contract-") as scratch:
            return _build(scratch)
    finally:
        os.environ.clear()
        os.environ.update(saved)


#: The sample sites file: (site, remote, product, base URL). Each site has more than one
#: remote and the file has all four products, so a door built for it offers each argument.
SAMPLE_SITES = (
    ("home", "main", "pve", "https://pve.example.invalid:8006/api2/json"),
    ("home", "backup", "pbs", "https://pbs.example.invalid:8007"),
    ("home", "mail", "pmg", "https://pmg.example.invalid:8006/api2/json"),
    ("edge", "main", "pve", "https://edge.example.invalid:8006/api2/json"),
    ("edge", "dc", "pdm", "https://pdm.example.invalid:8443"),
)


def sample_sites(scratch: str, *, armed: bool = False) -> str:
    """Write the sample sites file under `scratch`, and give its path. Each remote is served
    `served.token`. `armed` gives each one an arm source with the same bytes, so each reads armed.
    The two forms have different paths: the names are the same, so a door that started with one
    reads the other with no new start."""
    served, arm = os.path.join(scratch, "served.token"), os.path.join(scratch, "arm.token")
    for path, text in ((served, "PVEAPIToken=door@pve!contract=00000000-0000-0000-0000-000000000000\n"),
                       (arm, "PVEAPIToken=door@pve!contract=00000000-0000-0000-0000-000000000000\n")):
        if not os.path.exists(path):
            with open(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600), "w") as f:
                f.write(text)
    lines = []
    for site, name, product, url in SAMPLE_SITES:
        secret = "credential_path" if product == "pmg" else "token_path"
        lines += [f"[sites.{site}.{name}]", f'product = "{product}"', f'base_url = "{url}"',
                  f'{secret} = "{served}"']
        if armed:
            lines.append(f'arm_source = "{arm}"')
        lines.append("")
    out = os.path.join(scratch, "sites-armed.toml" if armed else "sites.toml")
    with open(os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w") as f:
        f.write("\n".join(lines))
    return out


def _sample_env(env: dict[str, str], scratch: str) -> dict[str, str]:
    """A sample's switches as the process environment. Each `PROXIMO_*` switch goes in as written.

    - ARMED names the sites file where the served token has the bytes of the arm source.
    - CONSENT points at an empty grant directory.
    - TRIP points at a tripped file."""
    out = {k: v for k, v in env.items() if k.startswith("PROXIMO_")}
    out["PROXIMO_SITES"] = sample_sites(scratch, armed=bool(env.get("ARMED")))
    if env.get("CONSENT"):
        out["PROXIMO_CONSENT_DIR"] = os.path.join(scratch, "consent")
    if env.get("TRIP"):
        out["PROXIMO_CONTAIN_TRIP_PATH"] = os.path.join(scratch, "trip")
    return out


def _build(scratch: str) -> dict[str, Any]:
    for var in list(os.environ):
        if var.startswith("PROXIMO_"):
            del os.environ[var]
    base = {"PROXIMO_ENV_FILE": os.path.join(scratch, "absent.env"),
            "PROXIMO_LEDGER_LOG": os.path.join(scratch, "audit.log")}
    os.environ.update(base | {"PROXIMO_SITES": sample_sites(scratch)})
    os.mkdir(os.path.join(scratch, "consent"), 0o700)
    with open(os.path.join(scratch, "trip"), "w") as f:
        f.write("tripped by the door contract's sample\n")
    from proximo.core import engine
    from proximo.doors.mcp import server as door
    from proximo.operator import sites

    estate = sites.at_start()
    call = door.caller(estate=estate)
    tools = [{"name": t["name"], "description": t["description"], "inputSchema": t["inputSchema"],
              "readOnlyHint": t["annotations"]["readOnlyHint"]} for t in door.tools_listed(estate)]
    real = engine._client
    # Each wire is the synthetic estate, so nothing dials.
    engine._client = lambda product, c: _Estate()
    answers = []
    try:
        for name, args, env in SAMPLES:
            for var in [v for v in os.environ if v.startswith("PROXIMO_")]:
                del os.environ[var]
            os.environ.update(base | _sample_env(env, scratch))
            answers.append({"tool": name, "arguments": args, "env": sorted(env),
                            "answer": _answer(call, name, args, scratch)})
    finally:
        engine._client = real
    if scratch in json.dumps(answers):
        raise SystemExit(f"generate_door_contract: an answer carries the scratch path {scratch}; it is not a contract")
    return {"tools": tools, "answers": answers, "needs": needs_vocabulary()}


def render(contract: int, body: dict[str, Any]) -> str:
    head = {"contract": contract,
            "about": ("Proximo's MCP door as any client meets it: the six tools and the shapes their "
                      "answers take. Generated by scripts/generate_door_contract.py; a change raises `contract` "
                      "and the CHANGELOG says so. A release that leaves the number alone leaves the door alone.")}
    return json.dumps(head | body, indent=2, sort_keys=False) + "\n"


def committed() -> dict[str, Any] | None:
    return json.loads(OUT.read_text()) if OUT.exists() else None


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    p.add_argument("--bump", action="store_true", help="the door changed on purpose: write it as contract + 1")
    a = p.parse_args(argv)
    body, old = build(), committed()
    if old is not None and {k: old[k] for k in body} == body:
        print(f"door contract {old['contract']}: unchanged")
        return 0
    if old is not None and not a.bump:
        print(f"generate_door_contract: the door no longer matches contract {old['contract']} "
              "(re-run with --bump if the change is on purpose, and add the CHANGELOG line)", file=sys.stderr)
        return 1
    n = old["contract"] + 1 if old is not None else 1
    OUT.write_text(render(n, body))
    print(f"wrote {OUT.name}: door contract {n}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
