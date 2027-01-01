"""The four Proxmox API trees, and each judgement of Proximo about them, in one file: `proximo.json.gz`.

The file has one row for each method of each path that the official api-viewer publishes, plus the authored rows
of the shell lane.
`scripts/build_proximo_json.py` builds it from `records/`. This module reads it one time.
It refuses the whole file if the shape is not exactly the shape that the engine governs.
Each reader shares this one load: the table of the engine, the check of a path (`proximo.core.path_check`)
and `find` (`proximo.core.search`).

A placeholder segment (`{node}`, `{vmid}`) matches any segment. A literal segment matches only itself.
"""

from __future__ import annotations

import gzip
import json
import re
import zlib
from functools import cache
from importlib import metadata, resources
from typing import Any

from proximo.errors import ProximoError
from proximo.vendor import pct

SCHEMA = 1
#: Each column of a row and the types that it can hold. A row with a missing or an extra column shows a damaged file.
#: The loader refuses the whole file and never reads a default. A row without `untrusted` is not a clean row.
#: A row without `secret` can still hold a field to withhold.
_COLUMNS: dict[str, tuple[type, ...]] = {
    "product": (str,), "method": (str,), "path": (str,), "params": (dict,), "access": (str,),
    "excluded": (bool,), "gate": (str, type(None)),
    "held": (str, type(None)), "untrusted": (bool,), "channel": (str, type(None)), "wire": (str,),
    "description": (str,), "secret": (dict, type(None)), "arg_secrets": (list,), "arg_public": (list,),
    "creates": (bool,),
    "lane": (str, type(None)), "twin": (str, type(None)), "state": (str, type(None)), "expect": (dict, type(None)),
    "net": (dict, type(None)), "task_status": (str, type(None)), "notes": (list,),
    "permissions": (dict, type(None)),   # the vendor's rule, verbatim; None = none published
    "row": (list, type(None)),   # the fields that the vendor publishes for each row of a list read; None = none
}
_SECRET = {"drop": list, "userinfo": list, "rows": list, "text": bool, "bearer": (str, type(None))}
#: The opt-in lanes of a gated row (`gates.opt_in_refusal`). None is a row with no gate or with a hard gate.
LANES = (None, "agent", "shell", "node", "download")


@cache
def published() -> dict[str, Any]:
    """The content of `proximo.json.gz`, after each check.

    The checks are:

    - the schema;
    - the columns of each row and their types;
    - no method of a path two times in one product;
    - each row that another row names is in the file;
    - each computed column has the value that the build writes from the rows of the file.
    """
    try:
        doc = json.loads(gzip.decompress(
            resources.files("proximo.vendor").joinpath("proximo.json.gz").read_bytes()))
    # zlib.error: damaged bytes in the stream. RecursionError: JSON that nests deeper than the stack of the parser,
    # which fails before the check of any column.
    except (OSError, EOFError, ValueError, zlib.error, RecursionError) as exc:
        raise ProximoError(f"proximo.json.gz cannot be read ({type(exc).__name__}): every path is refused "
                           "until the package carries a readable one") from exc
    rows = doc.get("rows") if isinstance(doc, dict) else None
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or not isinstance(rows, list) or not rows:
        raise ProximoError(f"proximo.json.gz is not schema {SCHEMA} with rows; every path is refused")
    # The file has two authored sections beside the rows:
    # - the battery of DIAGNOSE, a list of subjects, each with a list of probes in the authored order;
    # - the vocabulary of `find`.
    # `diagnose.compile` and `search.compile_vocabulary` check their words. This code checks their shape.
    # A damaged section thus gets a refusal with a sentence, not a KeyError in a reader.
    bat, voc = doc.get("diagnose"), doc.get("vocab")
    if not (isinstance(bat, list) and bat and all(isinstance(s, dict) and isinstance(s.get("key"), str)
                                                   and isinstance(s.get("probe"), list)
                                                   and all(isinstance(p, dict) and isinstance(p.get("name"), str)
                                                           for p in s["probe"]) for s in bat)):
        raise ProximoError("proximo.json.gz carries no diagnose battery; every path is refused")
    if not (isinstance(voc, list) and voc and all(isinstance(v, dict) and isinstance(v.get("word"), str) for v in voc)):
        raise ProximoError("proximo.json.gz carries no find vocabulary; every path is refused")
    seen = set()
    for i, r in enumerate(rows):
        bad = (not isinstance(r, dict) or set(r) != set(_COLUMNS)
               or any(not isinstance(r[k], t) for k, t in _COLUMNS.items())
               or (r["secret"] is not None and (set(r["secret"]) != set(_SECRET)
                                                or any(not isinstance(r["secret"][k], t) for k, t in _SECRET.items())))
               or r["product"] not in PRODUCTS or r["access"] not in ("read", "mutate")
               or r["wire"] not in ("http", "ssh") or r["lane"] not in LANES
               or rule_problem(r["permissions"], r["product"]) is not None
               or (r["wire"] == "ssh" and r["permissions"] is not None)   # an authored row has no vendor rule
               or (r["row"] is not None and (r["method"] != "GET" or r["wire"] == "ssh"   # only a list read of Proxmox
                                             or len(set(r["row"])) != len(r["row"])
                                             or any(not isinstance(f, str) or not f for f in r["row"])))
               or (r["net"] is not None and (set(r["net"]) != {"snapshot", "rollback"}
                                             or any(not isinstance(v, str) for v in r["net"].values())))
               or (r["expect"] is not None and any(not isinstance(v, str) for v in r["expect"].values())))
        if bad:
            raise ProximoError(f"proximo.json.gz row {i} is not the shape the engine governs; every path is refused")
        key = (r["product"], r["method"], r["path"])
        if key in seen:
            raise ProximoError(f"proximo.json.gz names {r['method']} {r['path']} on {r['product']} twice; "
                               "every path is refused")
        seen.add(key)
    # Each column that names another row must name a row of the file. This applies to a twin, a state,
    # a task-status path and a net. The engine reads them with no guard, because the build proves them.
    # A name of an absent row would give a KeyError in a plan or a call, not a refusal.
    index = {(r["product"], r["method"], r["path"]): r for r in rows}
    for r in rows:
        named = [(r["product"], "GET", a) for a in (r["twin"], r["state"], r["task_status"]) if a]
        named += [(r["product"], a.partition(" ")[0], a.partition(" ")[2]) for a in (r["net"] or {}).values()]
        if missing := [n for n in named if n not in index]:
            raise ProximoError(f"proximo.json.gz row {r['method']} {r['path']} on {r['product']} names "
                               f"{' '.join(missing[0][1:]).strip() or 'nothing'}, which the file does not carry; "
                               "every path is refused")
        if wrong := _wrong_column(r, index):
            raise ProximoError(f"proximo.json.gz row {r['method']} {r['path']} on {r['product']} {wrong}; "
                               "every path is refused")
    # The file must hold each of these judgements. A file with none of one kind still has the right shape.
    # With such a file, the engine would open each held path, serve each credential, or read each answer
    # that a guest wrote as clean.
    for column, what in (
            ("held", "holds no path: an armed operator would run each path that the record exists to refuse"),
            ("secret", "withholds no field: the door would serve the credentials the record exists to withhold"),
            ("untrusted", "marks no answer untrusted: every guest-written byte would read as clean"),
            ("arg_secrets", "fingerprints no argument: a secret sent in would reach the ledger raw")):
        if not any(r[column] for r in rows):
            raise ProximoError(f"proximo.json.gz {what}; every path is refused")
    return doc


# ---- The gated paths and the byte streams ------------------------------------------------------------
# AGENT_PREFIX is the one definition of the guest-agent subtree. `GATED` and `_wrong_column` use it,
# so no second copy of the prefix is necessary. The gate of this subtree is an opt-in, as that of the download
# paths is.
# The engine serves these paths when PROXIMO_ENABLE_AGENT is set and PROXIMO_AGENT_ALLOWLIST holds the vmid
# (`gates.opt_in_refusal`). The gate string marks each row that the opt-in governs.
#: The two values of a row's `access` column.
READ, MUTATE = "read", "mutate"

AGENT_PREFIX = "/nodes/{node}/qemu/{vmid}/agent"

_DOWNLOAD_GATE = ("the download lane: opt-in, PROXIMO_ENABLE_DOWNLOAD "
                  "(the bytes land on disk under a cap, never in an answer)")
# The gated path prefixes of each product. Each entry is a prefix and the text of its gate.
# The build writes the text in the `gate` column, and the engine refuses a row that has a gate and no lane.
GATED: dict[str, tuple[tuple[str, str], ...]] = {
    "pve": (
        (
            # The engine serves this subtree through the opt-in (`gates.opt_in_refusal`), so the operator sees
            # the sentence of the opt-in, not this text. The committed `records/vendor.json.gz` holds this text.
            AGENT_PREFIX,
            "the guest agent lane: opt-in, PROXIMO_ENABLE_AGENT and PROXIMO_AGENT_ALLOWLIST",
        ),
        (
            "/nodes/{node}/storage/{storage}/file-restore/download",
            _DOWNLOAD_GATE,
        ),
    ),
    "pbs": (
        ("/admin/datastore/{store}/pxar-file-download", _DOWNLOAD_GATE),
        (
            "/admin/datastore/{store}/download",
            _DOWNLOAD_GATE,
        ),
        (
            "/admin/datastore/{store}/download-decoded",
            _DOWNLOAD_GATE,
        ),
    ),
    "pmg": (("/quarantine/download", _DOWNLOAD_GATE),),
    "pdm": (),
}
#: The download lane: the gated paths that answer bytes, not JSON. The engine refuses them by default.
#: When the operator sets PROXIMO_ENABLE_DOWNLOAD, the engine serves them through `proximo.vendor.download`.
#: It writes the bytes to disk, up to a maximum size.
STREAMS: frozenset[tuple[str, str]] = frozenset(
    (product, path) for product, entries in GATED.items() for path, _tool in entries if path != AGENT_PREFIX)


def is_stream(product: str, path: str) -> bool:
    return (product, path) in STREAMS


#: The status that each power action gives, as in the table of the build. PLAN uses it for `noop` and `change`.
_EXPECTED = {"start": "running", "stop": "stopped", "shutdown": "stopped", "resume": "running"}


def _wrong_column(r: dict[str, Any], index: dict[tuple[str, str, str], dict[str, Any]]) -> str | None:
    """The first computed column that is not what the build writes from the rows of the file, else None.

    The engine reads each column with no guard. This function derives each value exactly as the build does,
    and compares it with the value in the row."""

    product, path, mutate = r["product"], r["path"], r["access"] == "mutate"
    parent, _, action = path.rpartition("/")
    same, cur = index.get((product, "GET", path)), index.get((product, "GET", parent + "/current"))
    state = (parent + "/current" if mutate and (same is None or same["excluded"])
             and cur is not None and not cur["excluded"] and not cur["gate"] else None)
    remote = re.match(r"^/(pve|pbs)/remotes/\{remote\}/", path)
    want = {
        "access": "read" if r["method"] == "GET" else "mutate",   # by method: a POST marked "read" skips every gate
        "twin": path if mutate and same is not None else None,
        "state": state,
        "expect": {"status": _EXPECTED[action]} if state and action in _EXPECTED else None,
        "task_status": (None if not mutate or r["excluded"]
                        else f"/{remote.group(1)}/remotes/{{remote}}/tasks/{{upid}}/status" if remote
                        else "/nodes/{node}/tasks/{upid}/status"),
        "lane": (None if not r["gate"] else pct.lane_of(path) if r["wire"] == "ssh"
                 else "download" if is_stream(product, path)
                 else "agent" if product == "pve" and path.startswith(AGENT_PREFIX) else None),
    }
    for column, value in want.items():
        if r[column] != value:
            return f"carries {column} {r[column]!r} where the file's own rows give {value!r}"
    if r["creates"] and not _is_create(r, index):
        return "carries a create that is not an ungated POST with ungated GET and DELETE twins at its path"
    if wrong := notes_problem(r["notes"], r):
        return f"carries a note the build would not write: it {wrong}"
    return _wrong_net(r, index)


#: The three keys of a conditional note (`records/notes.toml`), no more.
NOTE_KEYS = ("given", "not_given", "says")
#: The two keys of a note with no condition. Its author writes `always = true`,
#: so an empty condition cannot make a note that holds for every call.
ALWAYS_KEYS = ("always", "says")


def note_keys(n: dict[str, Any]) -> tuple[str, ...]:
    """The keys that a note must have: `ALWAYS_KEYS` if it says `always`, else `NOTE_KEYS`."""
    return ALWAYS_KEYS if "always" in n else NOTE_KEYS


def note_problem(n: Any, r: dict[str, Any]) -> str | None:
    """Why a note on row `r` would do nothing or mislead, else None when the engine can judge it.

    The build and the loader refuse with these words: the build refuses the record line, the loader the file.
    A correct note:

    - is on a mutation that Proximo serves;
    - names only parameters that the path publishes;
    - has a condition, or says `always = true`;
    - says something.
    """
    if not isinstance(n, dict) or set(n) != set(note_keys(n) if isinstance(n, dict) else NOTE_KEYS):
        return "takes exactly given, not_given and says, or exactly always and says"
    if r["access"] != "mutate" or r["gate"] or r["excluded"]:
        return "is not a mutation the door serves"
    if "always" in n:
        if n["always"] is not True:
            return "says always but not `always = true`"
    else:
        given, not_given = n["given"], n["not_given"]
        if not (isinstance(given, list) and isinstance(not_given, list)
                and all(isinstance(k, str) for k in (*given, *not_given))):
            return "given and not_given are lists of parameter names"
        if not given and not not_given:
            return "has no condition; a note that holds for every call says `always = true`, written out"
        for k in (*given, *not_given):
            if k not in r["params"]:
                return f"names {k}, which the path does not publish"
        if both := sorted(set(given) & set(not_given)):
            return f"names {both[0]} in both given and not_given"
        if len(set(given)) != len(given) or len(set(not_given)) != len(not_given):
            return "names a parameter twice"
        for k in (*given, *not_given):
            if f"{{{k}}}" in r["path"]:
                return f"names {k}, which the path binds; it is never an argument"
    if not isinstance(n["says"], str) or len(n["says"].split()) < 4:
        return "is without a says; the sentence is the judgement"
    if n["says"] != n["says"].strip():
        return "carries a says with space around it"
    return None


def notes_problem(notes: list[Any], r: dict[str, Any]) -> str | None:
    """The first `note_problem` of the notes on a row, or two notes with one condition, else None."""
    for n in notes:
        if wrong := note_problem(n, r):
            return wrong
    conds = [("always",) if "always" in n else (tuple(sorted(n["given"])), tuple(sorted(n["not_given"])))
             for n in notes]
    if len(set(conds)) != len(conds):
        return "carries two notes with one condition"
    return None


#: The grammar of the permission rules of Proxmox, for each product, as the four api-viewers write them.
#: The grammar is exact: another form stops the build. A new option of Proxmox thus goes here first,
#: before an answer can read it wrong.
_TOP_KEYS = {"pve": frozenset({"check", "user", "description"}), "pmg": frozenset({"check", "user", "description"}),
             "pbs": frozenset({"check", "user", "description", "or", "and"}),
             "pdm": frozenset({"check", "user", "description", "or", "and"})}
_PMG_ROLES = frozenset({"admin", "audit", "qmanager", "quser"})
_CHECK_DICT_KEYS = frozenset({"path", "privs", "partial"})


def rule_problem(rule: Any, product: str) -> str | None:
    """None when `rule` is a permission rule in the grammar that `product` publishes, else why not.

    The file holds each rule verbatim. The forms of `check` are:

    - PVE: a list with a head (perm, or, and, userid-param, userid-group, perm-modify), with exact operands.
    - PMG: a list of roles (admin, audit, qmanager, quser).
    - PBS and PDM: {path, privs, partial}. The rule can instead be a top-level `or` of {check} and {userParam},
      or an `and` of {check}. A `description` can stand beside the `or` or the `and`.

    A rule can also have `user` ("all" or "world") and the `description` of Proxmox.
    The build refuses another form and never guesses."""
    if rule is None:
        return None
    if not isinstance(rule, dict):
        return f"a rule is a mapping or nothing, not {type(rule).__name__}"
    if not rule:
        return "an empty rule: the vendor publishes nothing or a rule, never {}"
    if product not in _TOP_KEYS:
        return f"no rule grammar for product {product!r}"
    if extra := sorted(set(rule) - _TOP_KEYS[product]):
        return f"unknown key(s) {', '.join(extra)} for {product}"
    if "user" in rule and rule["user"] not in ("all", "world"):
        return f"user is {rule['user']!r}, not 'all' or 'world'"
    if "description" in rule and not (isinstance(rule["description"], str) and rule["description"]):
        return "description is not text"
    # These are exactly the forms of the data:
    # - a `description` is beside a rule, never alone;
    # - only PVE puts a `check` and a `user` together;
    # - a top-level `or` or `and` of PBS and PDM is alone, or has only a `description` beside it.
    # The grammar reads the shape only. It accepts any parameter name and any path. A PMG role must be one of the
    # four known roles.
    if set(rule) == {"description"}:
        return "description alone, with no check or user"
    if "check" in rule and "user" in rule and product != "pve":
        return f"check and user together: only PVE writes that, not {product}"
    if ("or" in rule or "and" in rule) and len(set(rule) - {"description"}) != 1:
        return "a top-level or/and stands alone, or with a description"
    if "check" in rule and (wrong := _check_problem(rule["check"], product)):
        return f"check {wrong}"
    for op, parts_ok in (("or", ("check", "userParam")), ("and", ("check",))):
        if op not in rule:
            continue
        parts = rule[op]
        if not (isinstance(parts, list) and parts):
            return f"{op} is not a list of rules"
        for part in parts:
            if not (isinstance(part, dict) and len(part) == 1 and next(iter(part)) in parts_ok):
                return f"{op}: a part is not one of {{{', '.join(parts_ok)}}}"
            if "userParam" in part and not (isinstance(part["userParam"], str) and part["userParam"]):
                return f"{op}: userParam is not a parameter name"
            if "check" in part and (wrong := _check_problem(part["check"], product)):
                return f"{op}: check {wrong}"
        # Each part has one key here. An `and` holds one or more checks: PDM writes an `and` with one check
        # on migrate calls. Proxmox writes only one form of `or`: one check and one userParam.
        if op == "or" and sorted(next(iter(p)) for p in parts) != ["check", "userParam"]:
            return "or is one check and one userParam (the vendor's only or)"
    return None


def _strings(x: Any) -> bool:
    """True for a list that is not empty, of strings that are not empty."""
    return isinstance(x, list) and bool(x) and all(isinstance(v, str) and v for v in x)


def _check_problem(c: Any, product: str) -> str | None:
    if product in ("pbs", "pdm"):
        if not isinstance(c, dict):
            return f"is {type(c).__name__}; {product} writes {{path, privs, partial}}"
        if set(c) != _CHECK_DICT_KEYS:
            return "is not exactly {path, privs, partial}"
        # `path: []` is the root, "/". For example, `GET /admin/metrics` needs `Sys.Audit` on `[]`.
        if not (isinstance(c["path"], list) and all(isinstance(v, str) and v for v in c["path"])):
            return "path is not a list of path parts"
        if not _strings(c["privs"]):
            return "privs is not a non-empty list of privileges"
        if not isinstance(c["partial"], bool):
            return "partial is not true or false"
        return None
    if not isinstance(c, list):
        return f"is {type(c).__name__}; {product} writes a list"
    if product == "pmg":
        return None if c and all(isinstance(v, str) for v in c) and set(c) <= _PMG_ROLES and \
            len(set(c)) == len(c) else \
            f"is not a list of PMG roles ({', '.join(sorted(_PMG_ROLES))})"
    return _pve_check_problem(c)


#: The maximum depth of a PVE `or` or `and`. The data is 2 deep. A very deep file would overflow the stack.
_MAX_DEPTH = 8


def _pve_check_problem(c: list[Any], depth: int = 0) -> str | None:
    """Why a PVE check list is not in the grammar, else None.

    The function reads each operand. The options at the end of a list are those of Proxmox:

    - for `perm`: ("any", 1) and ("require_param", <param>);
    - for `userid-group`: ("groups_param", create | update)."""
    if depth > _MAX_DEPTH:
        return f"nests deeper than {_MAX_DEPTH}"
    if not c or not isinstance(c[0], str):
        return "is not a headed PVE check"
    head, rest = c[0], c[1:]
    if head in ("or", "and"):
        if len(rest) < 2 or not all(isinstance(x, list) for x in rest):
            return f"{head} does not hold checks (two or more)"
        for x in rest:
            if wrong := _pve_check_problem(x, depth + 1):
                return f"{head}: {wrong}"
        return None
    if head == "perm":
        # A privilege can occur two times: Proxmox writes VM.GuestAgent.Unrestricted two times on POST .../agent.
        if len(rest) < 2 or not (isinstance(rest[0], str) and rest[0]) or not _strings(rest[1]):
            return "perm is not [perm, path, [privs]]"
        tail = rest[2:]
        any_one = len(tail) == 2 and tail[0] == "any" and type(tail[1]) is int and tail[1] == 1   # not True, 1.0
        if not (tail == [] or any_one or (len(tail) == 2 and tail[0] == "require_param"
                                                     and isinstance(tail[1], str) and tail[1])):
            return f"perm has an option the map does not know: {tail!r}"
        return None
    if head == "userid-param":
        return None if len(rest) == 1 and isinstance(rest[0], str) and rest[0] else \
            "userid-param is not [userid-param, self | <privilege>]"
    if head == "userid-group":
        if not rest or not _strings(rest[0]):
            return "userid-group is not [userid-group, [privs], ...]"
        tail = rest[1:]
        if not (tail == [] or (len(tail) == 2 and tail[0] == "groups_param" and tail[1] in ("create", "update"))):
            return f"userid-group has an option the map does not know: {tail!r}"
        return None
    if head == "perm-modify":
        return None if len(rest) == 1 and isinstance(rest[0], str) and rest[0] else \
            "perm-modify is not [perm-modify, path]"
    return f"has a head the map does not know: {head!r}"


def _is_create(r: dict[str, Any], index: dict[tuple[str, str, str], dict[str, Any]]) -> bool:
    """True when a row agrees with the rule of the build for `creates`.

    Such a row is a published POST with no gate and no exclusion. Its GET and DELETE twins are at the same path,
    have no gate and no exclusion, and need only the path. UNDO sends them no arguments: GET reads the record back,
    and DELETE removes it."""
    if r["method"] != "POST" or r["gate"] or r["excluded"]:      # the loader checked `access` against the method
        return False
    for twin in ("GET", "DELETE"):
        t = index.get((r["product"], twin, r["path"]))
        if (t is None or t["excluded"] or t["gate"]
                or any(not v.get("optional") and f"{{{k}}}" not in t["path"] for k, v in t["params"].items())):
            return False
    return True


def rollback_net(r: dict[str, Any]) -> dict[str, str] | None:
    """The net of a snapshot rollback on the API wire (`records/undo.toml`, `[net]`), from the path of the row.

    The net is the snapshot create of the same guest, and this same rollback: the rollback of Proxmox puts a safety
    snapshot back. Any other path gets None, so a record line cannot name a net that the path does not support."""
    snap, _, name = r["path"].rpartition("/")[0].rpartition("/")
    if r["method"] != "POST" or not r["path"].endswith("/rollback") or name != "{snapname}" \
            or not snap.endswith("/snapshot"):
        return None
    return {"snapshot": f"POST {snap}", "rollback": f"POST {r['path']}"}


def _wrong_net(r: dict[str, Any], index: dict[tuple[str, str, str], dict[str, Any]]) -> str | None:
    """Why the net of a row is wrong, else None. The rules are those of `refuse_bad_net` in the build.

    On the ssh wire, a boolean `snapshot` parameter and a net come together. Both paths of the net are POSTs
    with no gate and no exclusion, on the container of the command. On the API wire, a net is exactly the result of
    `rollback_net`. On both wires, the snapshot publishes `snapname` but its path does not name it.
    The path of the rollback names it."""
    net, snap = r["net"], r["params"].get("snapshot")
    ssh = r["wire"] == "ssh"
    if ssh and (net is None) != (snap is None):
        return "carries a snapshot parameter without a net, or a net without the parameter"
    if net is None:
        return None
    if ssh:
        if not isinstance(snap, dict) or snap.get("type") != "boolean":
            return "carries a net beside no boolean snapshot parameter on the ssh wire"
        own = r["path"].rpartition("/")[0] + "/"
    else:
        if net != rollback_net(r):
            return "carries a net that is not the snapshot and rollback of its own guest"
        own = r["path"].partition("/snapshot/")[0] + "/"
    for what, method_and_path in net.items():
        method, _, path = method_and_path.partition(" ")
        t = index[(r["product"], method, path)]        # present: the loader checks each named row first
        if (t["excluded"] or t["gate"] or method != "POST" or not path.startswith(own)
                or (what == "snapshot" and ("snapname" not in t["params"] or "{snapname}" in path))
                or (what == "rollback" and "{snapname}" not in path)):
            return f"carries a net {what} that is not a mutation the door serves on its own container"
    return None


#: The four products that Proxmox has.
ALL_PRODUCTS = ("pve", "pbs", "pmg", "pdm")


def _in_this_package() -> tuple[str, ...]:
    """The products that have a folder in `proximo/vendor/`.

    The package with each product has four folders. A product package (`proximo-pve`) has one
    (`docs/NAMES.md`, section 3)."""
    here = resources.files("proximo.vendor")
    return tuple(p for p in ALL_PRODUCTS if here.joinpath(p, "__init__.py").is_file())


#: The products of this install. Each list of products in Proximo is this list or `ALL_PRODUCTS`.
PRODUCTS = _in_this_package()
#: The package that holds one product alone, and the package that holds each product.
PACKAGE_OF = {product: f"proximo-{product}" for product in ALL_PRODUCTS}
WHOLE_PACKAGE = "proximo-proxmox"
#: The package of this install. An install line that a door gives names this package.
PACKAGE = PACKAGE_OF[PRODUCTS[0]] if len(PRODUCTS) == 1 else WHOLE_PACKAGE


def not_installed(product: str) -> str:
    """The sentence for a product of Proxmox that is not in this install."""
    return (f"the product {product} is not in this install, which holds {', '.join(PRODUCTS)}: install "
            f"{PACKAGE_OF[product]} for that product alone, or {WHOLE_PACKAGE} for each product")


def two_packages() -> str | None:
    """The sentence for an environment that holds two packages of Proximo, else None.

    Each package puts the same files in the same place, so one package replaces the files of the other.
    The products of the install are then not known (`docs/NAMES.md`, section 3)."""
    found = []
    for name in (WHOLE_PACKAGE, *PACKAGE_OF.values()):
        try:
            metadata.version(name)
        except metadata.PackageNotFoundError:
            continue
        found.append(name)
    if len(found) < 2:
        return None
    return (f"this environment holds {len(found)} packages of Proximo ({', '.join(found)}), and each one "
            f"puts the same files in the same place: remove each of them, then install one package "
            f"({WHOLE_PACKAGE} holds each product)")


SOURCES = {
    "pve": "https://pve.proxmox.com/pve-docs/api-viewer/apidoc.js",
    "pbs": "https://pbs.proxmox.com/docs/api-viewer/apidoc.js",
    "pmg": "https://pmg.proxmox.com/pmg-docs/api-viewer/apidoc.js",
    "pdm": "https://pdm.proxmox.com/docs/api-viewer/apidoc.js",
}
# These paths are wire protocols, or an old name of another path. Each count leaves them out, and Proximo
# refuses them.
EXCLUDED_PREFIXES: dict[str, tuple[str, ...]] = {
    "pve": (),
    "pbs": ("/backup/_upgrade_", "/reader/_upgrade_"),  # the backup/reader wire protocols
    "pmg": ("/config/whitelist",),  # deprecated alias of /config/welcomelist
    "pdm": (),
}
# These exact paths are roots of a protocol, not reads. GET /backup and GET /reader are the HTTP/2 upgrade
# handshakes of the two wire protocols above.
EXCLUDED_EXACT: dict[str, tuple[str, ...]] = {"pve": (), "pbs": ("/backup", "/reader"), "pmg": (), "pdm": ()}
EXCLUDED_TAILS = (  # console and migration tunnels: a ticket, then a websocket
    "vncproxy",
    "spiceproxy",
    "termproxy",
    "vncwebsocket",
    "mtunnel",
    "mtunnelwebsocket",
    "vncshell",
    "spiceshell",
)


def normalized(path: str) -> str:
    """A path with no query, each `{...}` as `{}`, each run of slashes as one, and no slash at the end."""
    path = path.split("?")[0]
    path = re.sub(r"\{[^}]*\}", "{}", path)
    return re.sub(r"/+", "/", path).rstrip("/") or "/"


def matches(lit: str, api_path: str) -> bool:
    """True when two paths are equal segment by segment. A `{}` on one side matches any one segment."""
    a, b = lit.split("/"), api_path.split("/")
    return len(a) == len(b) and all(x == y or x == "{}" or y == "{}" for x, y in zip(a, b, strict=True))


def excluded(product: str, path: str) -> bool:
    return (
        path in EXCLUDED_EXACT[product]
        or path.startswith(EXCLUDED_PREFIXES[product])
        or path.rsplit("/", 1)[-1] in EXCLUDED_TAILS
    )


@cache
def raw_tree(product: str) -> tuple[tuple[str, str], ...]:
    """The `(path, method)` pairs of Proxmox, exactly as published, with names in the placeholders, in order."""
    return tuple((p, m) for p, m, w in _rows(product) if w == "http")


@cache
def _rows(product: str) -> tuple[tuple[str, str, str], ...]:
    """The `(path, method, wire)` of each row of `product`: first the http rows, then the authored ssh rows.

    A match thus tries the paths of Proxmox before an authored row. The sort uses the wire, not the order of
    the file, because a forged file can put an ssh row first."""
    rows = [(r["path"], r["method"], r["wire"]) for r in published()["rows"] if r["product"] == product]
    return tuple(sorted(rows, key=lambda t: t[2] != "http"))


@cache
def tree(product: str) -> frozenset[tuple[str, str]]:
    """The normalized http operations without the exclusions: the paths that Proximo counts and permits."""
    return frozenset((normalized(p), m) for p, m in raw_tree(product) if not excluded(product, normalized(p)))


def find(product: str, path: str, method: str = "GET", wires: tuple[str, ...] = ("http",)) -> str | None:
    """The published path, with names in its placeholders, that `path` reaches with `method`, else None.

    By default, only the http rows match. The engine asks for both wires."""
    want = normalized(path)
    for raw, m, w in _rows(product):
        if m == method and w in wires and not excluded(product, normalized(raw)) and matches(want, normalized(raw)):
            return raw
    return None


def nearest(product: str, path: str, method: str = "GET", limit: int = 5) -> list[str]:
    """The published `method` paths that share the most leading segments with `path`.

    A refusal gives them, so the reader sees which paths exist."""
    want = normalized(path).split("/")
    scored: list[tuple[int, str]] = []
    for raw, m in raw_tree(product):
        if m != method or excluded(product, normalized(raw)):
            continue
        have = normalized(raw).split("/")
        common = 0
        for x, y in zip(want, have, strict=False):
            if x == y or x == "{}" or y == "{}":
                common += 1
            else:
                break
        if common > 1:
            scored.append((-common, raw))
    return [raw for _, raw in sorted(scored)[:limit]]
