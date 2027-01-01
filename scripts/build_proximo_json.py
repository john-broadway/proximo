#!/usr/bin/env python3
"""Build the one JSON: every path Proxmox publishes, one row each, with everything Proximo judges.

    records/vendor.json.gz   the vendor's paths, generated (scripts/build_governance_table.py)
    records/*.toml           the authored judgments: held paths, taint, secrets, undo creates, shell rows,
                             DIAGNOSE's battery, find's vocabulary, PLAN's notes
              |
              v
    src/proximo/vendor/proximo.json.gz   the one file the engine reads

THE CHECKS RUN HERE. Every line that would do nothing refuses the build by name, so a record that
lies to its reader never ships. Examples of such a line:

- a held line that matches no path;
- a taint line on a tunnel;
- a create without the twins its undo needs;
- a shell row the vendor also publishes;
- a net naming a snapshot the door does not serve.

THE COLUMNS ARE COMPUTED HERE TOO:

- which lane a gated row is served on;
- the read that shows a mutation's target (`twin`, `state`, `expect`);
- where its task is reported (`task_status`);
- the secret rule merged with the read twin's.

The engine asks the row, never "which command is this?".
`tests/vendor/test_what_ships_is_what_the_records_build.py` rebuilds from the records and holds the
committed file to it.

    uv run python scripts/build_proximo_json.py           # write the file
    uv run python scripts/build_proximo_json.py --check   # refuse if the committed file is stale
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import pathlib
import re
import sys
import tomllib
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
# The file is built from THIS checkout's code, never from a Proximo installed in the environment: an
# installed older copy would judge the records by its own rules and write them into the shipped file.
# So src/ goes first on the path, and the imports below come after it (E402 is that order, on purpose).
sys.path.insert(0, str(ROOT / "src"))

from proximo.core import diagnose, ledger_row, search  # noqa: E402
from proximo.core.arguments import placeholders  # noqa: E402
from proximo.core.row import MUTATE, READ, row_of  # noqa: E402
from proximo.errors import ProximoError  # noqa: E402
from proximo.vendor import api_tree, pct  # noqa: E402

RECORDS = ROOT / "records"
VENDOR = RECORDS / "vendor.json.gz"
OUT = ROOT / "src" / "proximo" / "vendor" / "proximo.json.gz"
SCHEMA = 1
#: The authored inputs, by the name their refusals use.
AUTHORED = ("held.toml", "taint.toml", "secrets.toml", "undo.toml", "shell.toml", "diagnose.toml", "vocab.toml",
            "notes.toml")


def _toml(name: str, text: str | None) -> dict:
    if text is None:
        return {}
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise ProximoError(f"{name} is not a readable TOML table ({type(exc).__name__}); the build "
                           "refuses until the record parses") from exc


def held(text: str | None) -> dict[str, str]:
    """`held.toml`'s `[held]` table: the paths that Proximo refuses, each with its sentence.

    A line is `"product:METHOD /path" = { why = "..." }`. The engine refuses the path with this sentence
    before arm is asked. Every other published change is open to an armed operator.
    An absent file or an empty table refuses the build: with no line, each held path would be open.
    """
    whole = _toml("held.toml", text)
    if set(whole) - {"held"} or not isinstance(whole.get("held", {}), dict):
        raise ProximoError("held.toml holds the [held] table and nothing else")
    out = {}
    for key, value in whole.get("held", {}).items():
        if not isinstance(value, dict) or set(value) != {"why"}:
            raise ProximoError(f"held.toml: held line {key!r} takes exactly why")
        sentence = value["why"]
        if not isinstance(sentence, str) or len(sentence.split()) < 4:
            raise ProximoError(f"held.toml: held line {key!r} is without a why; the sentence is the judgement")
        out[key] = sentence.strip()
    if not out:
        raise ProximoError("held.toml holds no path: an armed operator would run each path that the "
                           "record refuses; the build refuses until the record has its lines")
    return out



def untrusted(text: str | None) -> dict[str, str]:
    """The untrusted-channel record: path -> the sentence that classifies it. Absent file =
    nothing classified. A line is `"product:METHOD /path" = { why = "the sentence" }`; a line
    without a why, or a file that does not parse, refuses the build by name: a record that cannot
    be read cannot say which reads taint, and a taint model must never guess."""
    parsed = _toml("taint.toml", text).get("untrusted", {})
    if not isinstance(parsed, dict):
        raise ProximoError("taint.toml: `untrusted` must be a table of path lines")
    out, bad = {}, {}
    for key, value in parsed.items():
        why = value.get("why") if isinstance(value, dict) else None
        if not isinstance(why, str) or not why.strip():
            bad[key] = value
            continue
        out[key] = why.strip()
    if bad:
        raise ProximoError(f"taint.toml carries lines without a why: {bad}. Every line is a classification "
                           "and the sentence is the classification.")
    return out


def secrets(text: str | None) -> tuple[dict[str, dict], dict[str, list[str]]]:
    """The secret record, both halves. One half gives, for each path, the ARGUMENT names a mutation's
    ledger row fingerprints. The other half gives, for each path, the READ rule:

    - the fields withheld;
    - the URL fields whose userinfo is masked;
    - the `key` names of `{key, value}` rows whose values are withheld;
    - whether a text body's `password:` lines are masked;
    - the bearer sentence.

    FAILS CLOSED where taint.toml fails open. An absent taint record marks nothing, but an absent secret
    record would serve every credential it names. So absence, a parse failure, or a line without a field
    refuses the build by name. A `bearer` line carries `why`: the sentence that the caller is shown."""
    if text is None:
        raise ProximoError("secrets.toml cannot be read (absent): the door would serve the credentials "
                           "the record exists to withhold")
    try:
        parsed = tomllib.loads(text).get("secret")
    except tomllib.TOMLDecodeError as exc:
        raise ProximoError(f"secrets.toml cannot be read ({type(exc).__name__}): the door would serve the "
                           "credentials the record exists to withhold") from exc
    if not isinstance(parsed, dict) or not parsed:
        raise ProximoError("secrets.toml: `secret` must be a non-empty table of path lines")
    reads, bad = {}, {}
    for key, value in parsed.items():
        v = value if isinstance(value, dict) else {}
        drop, urls, rows, text_ = v.get("drop", []), v.get("userinfo", []), v.get("rows", []), v.get("text", False)
        why, bearer = v.get("why"), v.get("bearer", False)
        if (isinstance(v.get("args"), list) or isinstance(v.get("public"), list)) and not (
                drop or urls or rows or text_ is True or bearer is True):
            continue  # an ARG line (fingerprinted, or judged not secret); the passes below own it
        if ((bearer is True and (not isinstance(why, str) or not why.strip()))
                or not (drop or urls or rows or text_ is True or bearer is True)
                or not isinstance(text_, bool) or not isinstance(bearer, bool)
                or not all(isinstance(f, str) and f for f in [*drop, *urls, *rows])):
            bad[key] = value
            continue
        reads[key] = {"drop": sorted(drop), "userinfo": sorted(urls), "rows": sorted(rows), "text": text_,
                      "bearer": why if bearer else None}
    if bad:
        raise ProximoError(f"secrets.toml carries lines without a field, or bearer lines without a why: {bad}")
    # Argument names a mutation's ledger row must fingerprint: a line carrying an `args` list. The
    # READ rule withholds a credential the vendor SENDS. This rule fingerprints a credential the caller
    # SENDS (a guest exec's argv and stdin, a file-write's content), which the name rule does not match.
    args, bad = {}, {}
    for key, value in parsed.items():
        v = value if isinstance(value, dict) else {}
        if "args" not in v:
            continue
        names = v.get("args")
        if not isinstance(names, list) or not names or not all(isinstance(a, str) and a for a in names):
            bad[key] = value
            continue
        args[key] = sorted(names)
    if bad:
        raise ProximoError(f"secrets.toml carries arg-secret lines without field names: {bad}")
    return reads, args


def arg_public(text: str | None) -> dict[str, list[str]]:
    """path -> the argument names the NAME rule would fingerprint that are NOT secret values (an identifier, a
    public key, a path, a boolean): a `public` list on a line of `secrets.toml`. Parsed
    after `secrets` has accepted the file."""
    parsed = tomllib.loads(text or "").get("secret") or {}
    out, bad = {}, {}
    for key, value in parsed.items():
        v = value if isinstance(value, dict) else {}
        if "public" not in v:
            continue
        names = v.get("public")
        if not isinstance(names, list) or not names or not all(isinstance(a, str) and a for a in names):
            bad[key] = value
            continue
        out[key] = sorted(names)
    if bad:
        raise ProximoError(f"secrets.toml carries public-argument lines without names: {bad}")
    return out


def refuse_inert_public(rows: dict, public: dict) -> None:
    """A `public` name the path does not publish, or that the name rule would not fingerprint,
    does nothing and tells its reader it did."""
    inert = []
    for key, names in public.items():
        row = next((r for r in rows.values() if r.key == key and r.access == MUTATE and not r.excluded), None)
        for n in names:
            if row is None or n not in row.params or not ledger_row.name_looks_secret(n):
                inert.append(f"{key}: {n}")
    if inert:
        raise ProximoError(f"secrets.toml names public argument(s) that do nothing (not a parameter of a live "
                           f"mutation, or not hidden by the name rule): {', '.join(inert[:5])}")


def shell_rows(text: str | None, vendor: set[tuple[str, str, str]]) -> list[dict]:
    """The container shell lane's AUTHORED rows (shell.toml), in the table's own row shape. The
    build refuses, among others:

    - a row the vendor also publishes, because it would shadow the vendor;
    - a method whose access is not the one declared;
    - a row without params for its path placeholders."""
    if text is None:
        raise ProximoError("shell.toml is absent; the shell lanes have no rows to serve")
    doc = _toml("shell.toml", text)
    default_gate = doc.get("gate")
    if not isinstance(default_gate, str) or not default_gate.strip():
        raise ProximoError("shell.toml carries no gate sentence; its rows would read as ungated")
    out, seen = [], set()
    for r in doc.get("row", []):
        if not isinstance(r.get("method"), str) or not isinstance(r.get("path"), str):
            raise ProximoError(f"shell.toml: a row needs a method and a path, got {sorted(r)}")
        key = ("pve", r["method"], r["path"])
        sample = r["path"].replace("{node}", "n").replace("{vmid}", "1")
        if r["method"] not in ("GET", "POST") or not pct.dialable(sample):
            raise ProximoError(f"shell.toml: {r['method']} {r['path']} is not a call the ssh wire can dial "
                               "(GET or POST, /nodes/{node}/lxc/{vmid}/<exec|psql|logs|probe>, "
                               "/nodes/{node}/probe)")
        gate = r.get("gate", default_gate)     # a row on another lane says its own words
        if not isinstance(gate, str) or not gate.strip():
            raise ProximoError(f"shell.toml: {r['method']} {r['path']} carries an empty gate sentence")
        if key in seen:
            raise ProximoError(f"shell.toml names {r['method']} {r['path']} twice")
        seen.add(key)
        if key in vendor:
            raise ProximoError(f"shell.toml: the vendor now publishes {r['method']} {r['path']}; the "
                               "authored row must move, it never shadows the vendor's")
        want = READ if r["method"] == "GET" else MUTATE
        if (r.get("access") != want or not set(placeholders(r["path"])) <= set(r.get("params", {}))
                or not str(r.get("description", "")).strip()):
            raise ProximoError(f"shell.toml: {r['method']} {r['path']} must declare access {want!r} and "
                               "publish every path placeholder as a param and a description")
        net = r.get("net")
        if net is not None and (not isinstance(net, dict) or set(net) != {"snapshot", "rollback"}
                                or not all(isinstance(v, str) and v for v in net.values())):
            raise ProximoError(f"shell.toml: {r['method']} {r['path']} net must name a snapshot and a rollback path")
        out.append({"product": "pve", "method": r["method"], "path": r["path"], "access": want,
                    "excluded": False, "gate": gate, "params": r["params"], "wire": "ssh",
                    "description": r["description"], "net": net})
    return out


def refuse_bad_net(rows: list[dict], index: dict[tuple[str, str, str], dict]) -> None:
    """A row's `net` promises UNDO a snapshot before the act and a rollback after. It is refused unless
    all of these are true:

    - Both are POSTs the door serves on the act's OWN guest (the same `{node}`/`{vmid}` or
      `{remote}`/`{vmid}` path).
    - The snapshot publishes `snapname` without naming one in its path.
    - The path of the rollback names `{snapname}`.

    On the ssh wire (shell.toml), a row's `snapshot` parameter and a net come together. One without the
    other promises an undo the engine will not take. The vendor's own `snapshot` parameters are not this
    parameter: they name a snapshot to read, not a net to take. On the API wire (undo.toml [net]) a net
    is exactly a rollback's own, `api_tree.rollback_net`."""
    for r in rows:
        key, net, snap = f'{r["product"]}:{r["method"]} {r["path"]}', r["net"], r["params"].get("snapshot")
        ssh = r.get("wire", "http") == "ssh"
        if ssh and (net is None) != (snap is None):
            raise ProximoError(f"{key}: a `snapshot` parameter and a `net` come together; "
                               "one without the other promises an undo the engine will not take")
        if net is None:
            continue
        if ssh:
            if snap.get("type") != "boolean":
                raise ProximoError(f"{key}: `snapshot` must be a boolean parameter")
            own = r["path"].rpartition("/")[0] + "/"
        else:
            if net != api_tree.rollback_net(r):
                raise ProximoError(f"{key}: a net on the API wire is the snapshot and rollback of its own guest")
            own = r["path"].partition("/snapshot/")[0] + "/"
        for what, api_path in net.items():
            method, _, path = api_path.partition(" ")
            t = index.get((r["product"], method, path))
            if (t is None or t["excluded"] or t["gate"] or method != "POST" or not path.startswith(own)
                    or (what == "snapshot" and ("snapname" not in t["params"] or "{snapname}" in path))
                    or (what == "rollback" and "{snapname}" not in path)):
                raise ProximoError(f"{key}: net {what} {api_path!r} is not a mutation the door serves "
                                   "on the command's own container")


def nets(text: str | None, rows: dict[tuple[str, str, str], dict]) -> dict[str, dict[str, str]]:
    """`undo.toml`'s `[net]` table: the snapshot rollbacks that take a safety snapshot first.
    Proxmox publishes no read of a guest to capture before a rollback discards
    what happened since the snapshot. So the only net is another snapshot. The engine waits for that
    snapshot, and does not run the rollback when the snapshot does not succeed. The line
    is its path and `true`: the snapshot and the rollback are derived from the path
    (`api_tree.rollback_net`), so no line can name a net the path does not support. Refused unless the
    path is a published, ungated POST rollback on the API wire whose guest publishes a snapshot create
    the door serves. Absent file = none."""
    parsed = _toml("undo.toml", text).get("net", {})
    if not isinstance(parsed, dict):
        raise ProximoError("undo.toml: `net` names the [net] table")
    out: dict[str, dict[str, str]] = {}
    for key, value in parsed.items():
        product, _, api_path = key.partition(":")
        method, _, path = api_path.partition(" ")
        row = rows.get((product, method, path))
        if row is None or row["excluded"]:
            raise ProximoError(f"undo.toml: net line {key!r} matches no published path")
        if value is not True:
            raise ProximoError(f"undo.toml: net line {key!r} takes `true` and nothing else")
        derived = api_tree.rollback_net(row)
        if (derived is None or row["access"] != MUTATE or row["gate"] or row.get("wire", "http") != "http"):
            raise ProximoError(f"undo.toml: net line {key!r} is not a snapshot rollback the door serves on the "
                               "API wire; a net is a snapshot taken first and this rollback after")
        snap = rows.get((product, "POST", derived["snapshot"].partition(" ")[2]))
        if snap is None or snap["excluded"] or snap["gate"] or "snapname" not in snap["params"]:
            raise ProximoError(f"undo.toml: net line {key!r} has no snapshot create the door serves on the "
                               "same guest; without it UNDO has no net to take")
        out[key] = derived
    return out


def lane(r: dict) -> str | None:
    """The opt-in lane a GATED row is served on when its operator switch and allowlist say so
    (gates.opt_in_refusal): the shell lanes by the row's own shape, the download lane for the
    byte streams, the guest agent's subtree (one definition, path_check's). None = ungated, or a
    hard gate the door never serves."""
    if not r["gate"]:
        return None
    if r.get("wire", "http") == "ssh":
        return pct.lane_of(r["path"])
    if api_tree.is_stream(r["product"], r["path"]):
        return "download"
    return "agent" if r["product"] == "pve" and r["path"].startswith(api_tree.AGENT_PREFIX) else None


#: What a power action aims at: `start` means `running`, `stop` means `stopped`, ...
EXPECTED = {"start": "running", "stop": "stopped", "shutdown": "stopped", "resume": "running"}


def reads_of(r: dict, index: dict[tuple[str, str, str], dict]) -> dict[str, Any]:
    """A mutation's reads. All are null on a read.

    - `twin` is the GET the vendor publishes at the same path, for UNDO's capture and the plan's current.
      A gated or tunnelled twin is named, not read.
    - `state` is the parent's `/current`. An action with no served twin is read through it (13 guest
      power actions, 2 HA).
    - `expect` is the status four of those actions aim at."""
    out: dict[str, Any] = {"twin": None, "state": None, "expect": None}
    if r["access"] != MUTATE:
        return out
    same = index.get((r["product"], "GET", r["path"]))
    out["twin"] = r["path"] if same is not None else None
    if same is None or same["excluded"]:
        parent, _, action = r["path"].rpartition("/")
        cur = index.get((r["product"], "GET", parent + "/current"))
        if cur is not None and not cur["excluded"] and not cur["gate"]:
            out["state"] = parent + "/current"
            out["expect"] = {"status": EXPECTED[action]} if action in EXPECTED else None
    return out


def task_status(r: dict, index: dict[tuple[str, str, str], dict]) -> str | None:
    """Where the product reports a task this mutation submits: PDM's remote form under a remote's own
    tree (the remote from the path the operator was allowed), else the node's, which every product
    publishes. Refused when the product does not publish it: a wait on a path the product lacks
    never closes."""
    if r["access"] != MUTATE or r["excluded"]:
        return None
    m = re.match(r"^/(pve|pbs)/remotes/\{remote\}/", r["path"])
    t = f"/{m.group(1)}/remotes/{{remote}}/tasks/{{upid}}/status" if m else "/nodes/{node}/tasks/{upid}/status"
    if (r["product"], "GET", t) not in index:
        raise ProximoError(f'{r["product"]} publishes no GET {t}; if {r["method"]} {r["path"]} submits a task '
                           "it could not be polled")
    return t


def merged_secret(own: dict | None, twin: dict | None) -> dict | None:
    """A mutation's answer is governed by its OWN line merged with its read twin's. The twin's drops
    still withhold a mutation that echoes its resource. The bearer sentence comes from the own line
    alone, and an own bearer line does not replace the twin's drops. A read's rule is its own line; a
    mutation with no own line is governed by the twin's."""
    if own is None or twin is None:
        return twin if own is None else own
    return {"drop": sorted(set(own["drop"]) | set(twin["drop"])),
            "userinfo": sorted(set(own["userinfo"]) | set(twin["userinfo"])),
            "rows": sorted(set(own["rows"]) | set(twin["rows"])),
            "text": own["text"] or twin["text"], "bearer": own["bearer"]}


def creates(text: str | None, rows: dict[tuple[str, str, str], dict]) -> set[str]:
    """`undo.toml`'s `[create]` table: the POSTs at an item path that CREATE the record the path
    names. A line promises an undo the engine will deliver. So it is
    refused unless these three are published and ungated at the same path:

    - the POST itself;
    - a GET, to read the record back;
    - a DELETE, to put absence back.

    Keyed on the path, never the shape. A POST at an item path with both twins can still be an action
    (a restore, a copy, a rule added to a group). The "absent" of such an action would delete what was
    there. Absent file = none judged = every create at an item path keeps its refusal when its read-back
    fails."""
    parsed = _toml("undo.toml", text).get("create", {})
    if not isinstance(parsed, dict):
        raise ProximoError("undo.toml: `create` names the [create] table")
    out: set[str] = set()
    for key, value in parsed.items():
        if value is not True:
            raise ProximoError(f"undo.toml: create line {key!r} takes `true` and nothing else")
        product, _, api_path = key.partition(":")
        method, _, path = api_path.partition(" ")
        row = rows.get((product, method, path))
        if row is None or row["excluded"]:
            raise ProximoError(f"undo.toml: create line {key!r} matches no published path")
        if method != "POST" or row["access"] != MUTATE or row["gate"]:
            raise ProximoError(f"undo.toml: create line {key!r} is not a POST the door serves; a create is a POST")
        for twin in ("GET", "DELETE"):
            t = rows.get((product, twin, path))
            need = "read the record back" if twin == "GET" else "put absence back"
            if t is None or t["excluded"] or t["gate"]:
                raise ProximoError(f"undo.toml: create line {key!r} has no {twin} {path} the door serves; "
                                   f"without it UNDO cannot {need}")
            # THE TWIN IS CALLED WITH THE PATH ALONE: the capture's read and the restore's delete
            # send no arguments. A twin that requires one would refuse at check_args every time, and
            # the line would promise an undo the engine never delivers.
            asks = sorted(k for k, v in t["params"].items()
                          if not v.get("optional") and k not in placeholders(t["path"]))
            if asks:
                raise ProximoError(f"undo.toml: create line {key!r}: {twin} {path} requires {', '.join(asks)} beyond "
                                   f"the path, and UNDO calls it with the path alone; it cannot {need}")
        out.add(key)
    return out


def notes(text: str | None, rows: dict[tuple[str, str, str], dict]) -> dict[str, list[dict]]:
    """`notes.toml`'s `[note]` table: per path, the consequences the plan prints when the call's
    own arguments meet a line's condition (`given`, `not_given`), each with what it says and why.
    A note is advice and gates nothing. A line that could never show is refused here. So is a line that
    could show a name the path does not take. The loader uses the same words (`api_tree.note_problem`).
    Absent file = no notes."""
    parsed = _toml("notes.toml", text).get("note", {})
    if not isinstance(parsed, dict):
        raise ProximoError("notes.toml: `note` names the [note] table")
    out: dict[str, list[dict]] = {}
    for key, value in parsed.items():
        product, _, api_path = key.partition(":")
        method, _, path = api_path.partition(" ")
        row = rows.get((product, method, path))
        if row is None or row["excluded"]:
            raise ProximoError(f"notes.toml: note line {key!r} matches no published path")
        if not isinstance(value, list) or not value:
            raise ProximoError(f"notes.toml: note line {key!r} is not a list of notes")
        if wrong := api_tree.notes_problem(value, row):
            raise ProximoError(f"notes.toml: note line {key!r} {wrong}")
        out[key] = [{k: n[k] for k in api_tree.note_keys(n)} for n in value]
    return out


def battery(text: str | None) -> list[dict[str, Any]]:
    """`records/diagnose.toml` as the one JSON's `diagnose` list: a subject per entry (`key`, `is`,
    `shell`), its probes a list (`name` first), so the authored order rides through sorted keys.
    The words are checked by `diagnose.compile` in `build`, against the judged rows."""
    if text is None:
        raise ProximoError("diagnose.toml is absent; DIAGNOSE has no battery and the build refuses")
    raw = _toml("diagnose.toml", text).get("subject") or {}
    if not isinstance(raw, dict) or not raw:
        raise ProximoError("diagnose.toml: `subject` must be a non-empty table of subjects")
    out = []
    for key, spec in raw.items():
        probes = spec.get("probe") or {}
        # THE TABLE KEY IS THE NAME. An authored `key` or `name` field would win the merge and
        # rename the subject or probe silently; it is refused instead.
        if "key" in spec or any(isinstance(p, dict) and "name" in p for p in probes.values()):
            raise ProximoError(f"diagnose.toml: subject {key} carries a `key`, or one of its probes a `name`; "
                               "the table key is the name and nothing renames it")
        out.append({"key": key, **{k: v for k, v in spec.items() if k != "probe"},
                    "probe": [{"name": name, **p} for name, p in probes.items()]})
    return out


def vocab(text: str | None) -> list[dict[str, Any]]:
    """`records/vocab.toml` as the one JSON's `vocab` list (`word`, `means`), authored order
    kept. The words are checked by `search.compile_vocabulary` in `build`."""
    if text is None:
        raise ProximoError("vocab.toml is absent; find has no vocabulary and the build refuses")
    raw = _toml("vocab.toml", text).get("synonym") or {}
    if not isinstance(raw, dict) or not raw:
        raise ProximoError("vocab.toml: `synonym` must be a non-empty table of words")
    if bad := sorted(w for w, spec in raw.items() if not isinstance(spec, dict) or set(spec) != {"means"}):
        raise ProximoError(f"vocab.toml: a line takes `means` and nothing else: {bad}")
    return [{"word": word, "means": spec["means"]} for word, spec in raw.items()]


def refuse_inert_keys(rows: dict, held: dict) -> None:
    """A held line that matches no path is refused, never silently ignored.

    The vendor table spells placeholders `{node}` and `{monid}`. A key with a different spelling
    (`{n}`, `{mid}`) matches nothing, so the path stays open and the author believes that it is
    held. An authored line that does nothing tells its reader a false thing.
    """
    # A held line reaches a row only where a call could run: a held tunnel or gated row refuses nothing
    # that the engine does not refuse without it, and tells its reader it judged something. A GET can be
    # held: Proxmox publishes a GET that destroys, and the engine takes a GET for a read.
    openable = {r.key for r in rows.values() if not r.gate and not r.excluded}
    inert = sorted(k for k in held if k not in openable)
    if inert:
        raise ProximoError(
            f"held.toml names {len(inert)} key(s) that match no published path: "
            f"{', '.join(inert[:5])}{' ...' if len(inert) > 5 else ''}. "
            f"Check the placeholder spelling against the table (the vendor says {{node}}, not {{n}})."
        )


def refuse_inert_untrusted(rows: dict, record: dict[str, str]) -> None:
    """A taint line that matches no path does nothing and tells the reader it did. So does a line that
    matches a path the engine refuses before any pillar (a HARD `gate`d or excluded row). Both are
    refused. An OPT-IN gated row (the guest-agent lane) is served when the operator opts in, so a taint
    line on one is live, not inert."""
    live = {f"{r.product}:{r.method} {r.path}": r for r in rows.values()}
    inert = sorted(k for k in record if k not in live
                   or (live[k].gate and live[k].lane is None)
                   or live[k].excluded)
    if inert:
        raise ProximoError(
            f"taint.toml names {len(inert)} key(s) that match no path the engine serves: "
            f"{', '.join(inert[:5])}{' ...' if len(inert) > 5 else ''}. "
            f"A gated or tunnelled row is refused before taint is read; a line for it is inert."
        )


def refuse_inert_secrets(rows: dict, reads: dict) -> None:
    """A secret line that names no published path the door serves withholds nothing and would tell the
    reader it did. An example is a placeholder spelled `{section}` where the vendor says `{profile}`.
    A line is live on a read the door serves, or on a mutation it may open (a token mint's one-time
    answer). It is never live on a tunnel or a hard-gated byte stream."""
    live = {r.key for r in rows.values() if not r.excluded and not r.held
            and ((r.method == "GET" and not r.gate)
                 or (r.access == MUTATE and (not r.gate or r.lane is not None)))}
    inert = sorted(k for k in reads if k not in live)
    if inert:
        raise ProximoError(f"secrets.toml names {len(inert)} key(s) that match no path the door answers "
                           f"(a read it serves, or a mutation it may open; never a held, gated or tunnelled one): "
                           f"{', '.join(inert[:5])}{' ...' if len(inert) > 5 else ''}")


def refuse_inert_arg_secrets(rows: dict, args: dict) -> None:
    """An arg-secret line that names no mutating path the door serves fingerprints nothing and
    tells its reader it did. The path must be a live, non-excluded mutation (gated or not: the
    guest-agent lane is gated-opt-in and its exec/file-write are exactly these lines)."""
    live = {r.key for r in rows.values() if r.access == MUTATE and not r.excluded}
    inert = sorted(k for k in args if k not in live)
    if inert:
        raise ProximoError(f"secrets.toml names arg-secret key(s) that match no mutation the door serves: "
                           f"{', '.join(inert[:5])}{' ...' if len(inert) > 5 else ''}")


def build(vendor: list[dict], texts: dict[str, str | None]) -> dict[str, Any]:
    """The one JSON from the vendor's rows and the authored records' text (`None` = absent).
    Pure: reads nothing, writes nothing, so a test can plant a record and watch it refuse."""
    rows = [dict(r) for r in vendor]
    for r in rows:   # the map's rule rides verbatim; a hand-edited stage is refused like any record
        if wrong := api_tree.rule_problem(r.get("permissions"), r["product"]):
            raise ProximoError(f"vendor.json.gz: the rule on {r['product']}:{r['method']} {r['path']}: {wrong}")
    rows += [{**s, "permissions": None, "row": None}   # a shell lane row is Proximo's, not the vendor's: neither
             for s in shell_rows(texts.get("shell.toml"), {(r["product"], r["method"], r["path"]) for r in rows})]
    refused, taint = held(texts.get("held.toml")), untrusted(texts.get("taint.toml"))
    reads, args = secrets(texts.get("secrets.toml"))
    public = arg_public(texts.get("secrets.toml"))
    index = {(r["product"], r["method"], r["path"]): r for r in rows}
    safety = nets(texts.get("undo.toml"), index)
    for r in rows:
        addr = f'{r["product"]}:{r["method"]} {r["path"]}'   # Row.key, before the Row exists
        openable = not r["gate"] and not r["excluded"]        # a GET also: see `refuse_inert_keys`
        r.update(
            held=refused.get(addr) if openable else None,
            untrusted=addr in taint, channel=taint.get(addr), wire=r.get("wire", "http"),
            secret=merged_secret(reads.get(addr),
                                 reads.get(f'{r["product"]}:GET {r["path"]}') if r["method"] != "GET" else None),
            arg_secrets=args.get(addr, []), arg_public=public.get(addr, []), lane=lane(r),
            net=r.get("net") or safety.get(addr),
            task_status=task_status(r, index),
            **reads_of(r, index))
    refuse_bad_net(rows, index)
    made = creates(texts.get("undo.toml"), index)
    said = notes(texts.get("notes.toml"), index)
    for r in rows:
        key = f'{r["product"]}:{r["method"]} {r["path"]}'
        r["creates"] = key in made
        r["notes"] = said.get(key, [])
    judged = {key: row_of(r) for key, r in index.items()}
    refuse_inert_keys(judged, refused)
    refuse_inert_untrusted(judged, taint)
    refuse_inert_secrets(judged, reads)
    refuse_inert_arg_secrets(judged, args)
    refuse_inert_public(judged, public)
    bat, voc = battery(texts.get("diagnose.toml")), vocab(texts.get("vocab.toml"))
    diagnose.compile(bat, {row.key: row for row in judged.values()})   # refuses here, with its words
    search.compile_vocabulary(voc)
    return {"schema": SCHEMA, "rows": rows, "diagnose": bat, "vocab": voc}


def dumps(doc: dict) -> bytes:
    """THE ONE SERIALISATION: sorted keys, no spaces, no mtime in the gzip, so a rebuild's JSON is
    byte-equal. The gzip WRAPPER is not: two zlib builds of the same version deflate differently
    (those of two Python versions on one machine), so a comparison reads `inside`, never the gz."""
    return gzip.compress(json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(), mtime=0)


def inside(gz: bytes) -> bytes:
    """The JSON bytes a built file carries: what a drift comparison holds, the wrapper aside."""
    return gzip.decompress(gz)


def read_inputs(root: pathlib.Path = RECORDS) -> tuple[list[dict], dict[str, str | None], dict[str, str]]:
    """The vendor rows, the authored texts (None where a file is absent), and every input's sha256."""
    vendor_bytes = (root / VENDOR.name).read_bytes()
    texts = {n: (root / n).read_text() if (root / n).exists() else None for n in AUTHORED}
    sums = {VENDOR.name: hashlib.sha256(vendor_bytes).hexdigest()}
    sums |= {n: hashlib.sha256(t.encode()).hexdigest() for n, t in texts.items() if t is not None}
    return json.loads(gzip.decompress(vendor_bytes)), texts, sums


def assemble(root: pathlib.Path = RECORDS) -> bytes:
    vendor, texts, sums = read_inputs(root)
    return dumps({**build(vendor, texts), "built": {"inputs": sums}})


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    p.add_argument("--check", action="store_true", help="refuse if the committed file is not what the records build")
    a = p.parse_args(argv)
    blob = assemble()
    if a.check:
        if not OUT.exists() or inside(OUT.read_bytes()) != inside(blob):
            print(f"build_proximo_json: {OUT.name} is not what records/ builds; run scripts/build_proximo_json.py",
                  file=sys.stderr)
            return 1
        print(f"{OUT.name}: current")
        return 0
    OUT.write_bytes(blob)
    print(f"wrote {OUT.name}: {len(json.loads(gzip.decompress(blob))['rows'])} rows, {len(blob):,} B gz")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
