"""DIAGNOSE: the health reads of a node or a guest through the engine, with advisory flags.

A diagnosis is a fixed battery of the reads that the vendor publishes about a subject. Each read runs through
`engine.execute`, so it is recorded, its secrets are hidden, it is tainted and it has a limit, as each read.
The flags are thresholds on fields that the vendor publishes. The battery is a record (`diagnose.toml`). A
subject is a published index path (`/nodes/{node}`, `/nodes/{node}/lxc/{vmid}`, `/nodes/{node}/qemu/{vmid}`),
so a concrete path resolves to it and binds the placeholders of the probes. The build and the load refuse a
probe whose path is not a published GET that is ungated or on an opt-in lane.

Nothing in the answer comes from memory, and the answer says what is incomplete:
- A probe that the vendor fails or the core refuses is a section with the reason and a flag. The battery goes
  on, because Proximo runs it on a broken box.
- Each read is judged whole.
- A probe with an untrusted path keeps the label on its section and on the answer. If the fence wraps it,
  Proximo does not check it for flags and says so.
- An empty flag list does not mean healthy if a read did not run.
- The answer has `derived: true`: Proximo made it from governed reads, not from the bytes of the vendor.
- It names a half that is not here (the in-guest reads of a VM) or a lane that is closed.
- Proximo writes its one ledger row after the battery, with the outcome of each section.

The shell batteries are five fixed commands in a container (`GET .../lxc/{vmid}/probe`, the container shell
lane) and seven on the host (`GET /nodes/{node}/probe`, the node shell lane). Each is an authored read with the
governance of a probe. A lane is opt-in and needs no arm, so Proximo can diagnose a broken box when it is not
armed. `governance.govern` judges a closed lane once, because for a read the lane is the whole verdict. Its
probes are named and not run. `shell` and the ledger row hold the refusal of the lane, and one flag says that
the diagnosis is incomplete. A command that does not exit with its expected code keeps its output and is not
checked for flags. Each section has the read as the vendor answered it (`data`, hidden secrets, fenced if
untrusted), the rows that it judged and the verdict.

If a read ran and its row could not be written, its section has the `receipt` of that read. If the row of the
diagnosis is absent, the answer has its own `receipt`. A failed read has only its error.

Flags are signals, not a root cause. The thresholds are:
- memory and storage over 90 percent
- an inactive storage (named, not called full)
- a guest that does not run
- a root disk of a guest over 90 percent
- a task whose exit text is not OK, not `unknown` and not a WARNINGS line
"""
from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass
from functools import cache
from typing import Any

from proximo import echo
from proximo.core import arguments, engine, envelope, gates, governance, ledger_row, path_check
from proximo.core.row import READ, Row
from proximo.errors import ProximoError
from proximo.secret_file import RECEIPT_TEXT, safe_exception_text, safe_text
from proximo.vendor import api_tree, pct, wire
from proximo.vendor.wire_error import wire_error

NOTE = ("DIAGNOSE gathers read-only evidence; flags are advisory signals (some heuristic), not a "
        "root-cause diagnosis. Verify before acting.")
_SHAPES = ("over", "off", "is", "failed", "lines")
_INCOMPLETE = "{name} read failed; diagnosis incomplete"


@dataclass(frozen=True)
class Probe:
    name: str
    path: str                       # the published template, with the placeholders of the subject
    keep: tuple[str, ...] | None    # a record: the fields that the answer keeps
    rows: tuple[str, ...] | None    # a list: the fields that each row keeps (the projection of the read)
    params: dict[str, Any]
    flags: tuple[dict[str, Any], ...]
    exits: int | None = None        # for a command probe: the exit code of a complete read


@dataclass(frozen=True)
class Subject:
    key: str                        # `product:GET /path`, as the table writes it
    is_: str                        # what the subject is, in the words of the operator
    shell: str | None               # the name of the half that is not here; None if nothing is missing
    probes: Mapping[str, Probe]


def _check_flag(flag: Any, key: str, probe: str) -> None:
    where = f"diagnose.toml: flag on probe {probe} of {key}"
    if not isinstance(flag, dict) or not isinstance(flag.get("says"), str) or not flag["says"]:
        raise ProximoError(f"{where} has no `says` sentence")
    shapes = [s for s in _SHAPES if s in flag]
    if len(shapes) != 1:
        raise ProximoError(f"{where} must have exactly one shape of {', '.join(_SHAPES)}, has {shapes or 'none'}")
    if "over" in flag and not (isinstance(flag["over"], list) and len(flag["over"]) == 2
                               and all(isinstance(f, str) for f in flag["over"])
                               and isinstance(flag.get("at"), (int, float))):
        raise ProximoError(f"{where}: `over` takes [used, total] and a numeric `at`")
    if "is" in flag and ("expect" in flag) == ("never" in flag):
        raise ProximoError(f"{where}: `is` takes an `expect` value or a `never` value, one of them")
    if "never" in flag and "is" not in flag:
        raise ProximoError(f"{where}: `never` is a value on an `is` flag")
    if "absent" in flag:
        if "over" not in flag or not isinstance(flag["absent"], str) or not flag["absent"]:
            raise ProximoError(f"{where}: `absent` is a sentence on an `over` flag")
        try:
            flag["absent"].format_map(_Words())
        except Exception as exc:  # noqa: BLE001 -- as `says` below
            raise ProximoError(f"{where}: `absent` does not render ({safe_exception_text(exc)})") from exc
    try:                                   # a sentence that cannot render would stop a battery at run time
        flag["says"].format_map(_Words())
    except Exception as exc:  # noqa: BLE001 -- `{a.b}` raises AttributeError, `{a[x]}` TypeError: each is a refusal
        raise ProximoError(f"{where}: `says` does not render ({safe_exception_text(exc)})") from exc


@cache
def subjects() -> Mapping[str, Subject]:
    """The battery from the one JSON file, checked against the table by `compile` (as the build checks
    `records/diagnose.toml`), in the order of the record."""
    return compile(api_tree.published()["diagnose"], {r.key: r for r in governance.table().values()})


def compile(section: list[dict[str, Any]], live: Mapping[str, Any]) -> Mapping[str, Subject]:
    """Check the record against the table. Each subject and each probe is a published GET, ungated or on an
    opt-in lane (`lane` of the row). Else the build refuses, because an authored line that matches nothing
    misleads the reader. A lane that is off is judged at run time as a refused section. `section` is the
    `diagnose` list of the one JSON file. Each entry is a subject with a list of probes, so sorted keys keep the
    authored order. `live` is the table by `Row.key`. The function has no side effects, so the build and the load
    both use it."""
    out: dict[str, Subject] = {}
    inert: list[str] = []
    for spec in section:
        key = spec["key"]
        product, _, _method_and_path = key.partition(":")
        if key not in live or live[key].method != "GET" or live[key].gate or live[key].excluded:
            inert.append(key)
        if not isinstance(spec.get("is"), str) or not isinstance(spec.get("shell", ""), str):
            raise ProximoError(f"diagnose.toml: subject {key} must say what it `is`; `shell`, if given, "
                               f"is a sentence")
        probes: dict[str, Probe] = {}
        own = set(arguments.placeholders(_method_and_path.split(" ", 1)[1])) if " " in _method_and_path else set()
        for p in spec.get("probe") or []:
            name = p["name"]
            if not isinstance(p.get("path"), str) or not p["path"]:
                raise ProximoError(f"diagnose.toml: probe {name} of {key} names no path")
            pkey = f"{product}:GET {p['path']}"
            row = live.get(pkey)
            if (row is None or (row.gate and row.lane is None) or row.excluded
                    or row.access != READ):
                inert.append(pkey)
            # Only the path of the subject binds a probe. A placeholder that the subject does not have would
            # reach the request as a literal `{storage}`, so the load refuses it. It also refuses a parameter
            # that the probe does not publish, because `check_args` would refuse it at each run.
            extra = set(arguments.placeholders(p["path"])) - own
            if extra:
                raise ProximoError(f"diagnose.toml: probe {name} of {key} names placeholders the subject cannot "
                                   f"bind: {', '.join(sorted(extra))}")
            if row is not None:
                unpublished = sorted(k for k in (p.get("params") or {}) if not arguments.published_name(row, k))
                if unpublished:
                    raise ProximoError(f"diagnose.toml: probe {name} of {key} sends parameters {pkey} does not "
                                       f"publish: {', '.join(unpublished)}")
            if ("keep" in p) == ("rows" in p):
                raise ProximoError(f"diagnose.toml: probe {name} of {key} must say `keep` (a record) "
                                   f"or `rows` (a list)")
            flags = tuple(p.get("flag") or ())
            for f in flags:
                _check_flag(f, key, name)
            exits = p.get("exits")
            if exits is not None and (isinstance(exits, bool) or not isinstance(exits, int) or "keep" not in p
                                      or "returncode" not in p["keep"]):
                raise ProximoError(f"diagnose.toml: probe {name} of {key}: `exits` is a whole number, on a record "
                                   f"probe that keeps `returncode`")
            probes[name] = Probe(name, p["path"], tuple(p["keep"]) if "keep" in p else None,
                                 tuple(p["rows"]) if "rows" in p else None, dict(p.get("params") or {}), flags,
                                 exits)
        out[key] = Subject(key, spec["is"], spec.get("shell"), probes)
    if inert:
        raise ProximoError(
            f"diagnose.toml names {len(inert)} key(s) that match no published ungated GET: "
            f"{', '.join(inert[:5])}{' ...' if len(inert) > 5 else ''}. "
            f"Check the placeholder spelling against the table (the vendor says {{node}}, not {{n}}).")
    return out


def task_outcome(row: Any) -> str:
    """Classify a task row by two fields that the task row of each product has, by text only. With no `endtime`,
    the task runs. A finished row has an exit text in `status`: `OK`, a `WARNINGS: n` line or the message of the
    failure. A finished row with no status is unknown."""
    if not isinstance(row, dict):
        return "unknown"
    if "endtime" not in row:
        return "running"
    status = row.get("status")
    if status is None or str(status) == "":
        return "unknown"
    s = str(status)
    if s == "OK":
        return "ok"
    if s == "unknown":                 # the word of the vendor (PBS and PDM publish it beside OK and Error)
        return "unknown"
    if s.startswith("WARNINGS: "):
        return "warnings"
    return "failed"


def run(product: str, path: str, *, config: wire.Remote, ledger_config: Any = None) -> dict[str, Any]:
    """Run the battery for the subject at `path`: each probe is a governed read. It returns flags and writes one
    row.

    `config` is the remote that the caller named.
    """
    row = engine.resolve(product, "GET", path, config=config, ledger_config=ledger_config)
    if "{" in path:
        raise ProximoError(f"a template path names no subject to diagnose; give the concrete path, not {path}")
    subs = subjects()
    sub = subs.get(row.key)
    if sub is None:
        mine = sorted(k.split(" ", 1)[1] for k in subs if k.startswith(product + ":"))
        raise ProximoError(f"no diagnosis is authored for GET {path} ({row.method_and_path}); subjects on {product}: "
                           f"{', '.join(mine) or 'none'}")
    product_config = config
    bound = arguments.bind(row, path)
    called = path_check.canonical(path)
    battery: dict[str, dict[str, Any]] = {}
    sections: dict[str, str] = {}
    flags: list[str] = []
    untrusted = False
    closed = _closed_lanes(product, sub, bound, product_config, ledger_config)
    for name, probe in sub.probes.items():
        lane = _lane_of(product, probe)
        if lane in closed:
            closed[lane]["probes"].append(name)
            continue
        section, outcome, found = _section(product, probe, bound, product_config, ledger_config)
        battery[name], sections[name] = section, outcome
        flags.extend(found)
        untrusted = untrusted or bool(section.get("untrusted"))
    # A closed lane gives one flag, not one for each probe. Its probes are named and not run, and the diagnosis
    # says that it is incomplete.
    skipped = {lane: c for lane, c in closed.items() if c["probes"]}
    flags.extend(f"{len(c['probes'])} {lane} probe(s) not run (see shell); diagnosis incomplete"
                 for lane, c in skipped.items())
    shell = ({"skipped": "; ".join(c["reason"] for c in skipped.values()),
              "probes": [n for c in skipped.values() for n in c["probes"]]} if skipped
             else {"skipped": sub.shell} if sub.shell else None)
    incomplete = any(v != "ok" for v in sections.values()) or bool(skipped)
    answer: dict[str, Any] = {
        "method": row.method, "product": product, "access": READ,
        "derived": True,           # Proximo made it from governed reads; these are not the bytes of the vendor
        "published_path": row.path, "path": called, "subject": sub.is_,
        "battery": battery, "flags": [echo.plain(f) for f in flags], "incomplete": incomplete,
        **({"shell": shell} if shell else {}), "note": NOTE,
        **({"untrusted": True} if untrusted else {}),
    }
    # Write the row after the battery, so that the ledger holds what the reads found, not an "ok" from before
    # they ran.
    landed = ledger_row.write(ledger_config, "diagnose", row, outcome="incomplete" if incomplete else "ok",
                   detail={"sections": sections, "flags": len(_grouped(flags)),
                           **({"untrusted": True} if untrusted else {}),
                           **({"skipped": {lane: {**c, "reason": safe_text(c["reason"], limit=RECEIPT_TEXT)}
                                           for lane, c in skipped.items()}} if skipped else {})},
                   called=called, ran_on=(product_config.site, product_config.name))
    return {**answer, **envelope._read_lost(landed, "diagnosis")}


#: The receipt counts a flag shape that repeats this many times as one line (36 offline storages are one finding).
GROUP_FLAGS_AT = 6


def _grouped(flags: list[str]) -> list[str]:
    """Group flags of one shape into one line, for example 36 of "storage nfs-0 is inactive (offline); usage not
    evaluated". The line keeps the verdict, names the first three and counts the rest. The `diagnose` receipt
    counts these lines. The answer has each flag."""
    by_shape: dict[tuple[str, str], list[str]] = {}
    for flag in flags:
        m = re.match(r"^(\w+) (\S+) (.+)$", flag, re.ASCII)
        if m:
            by_shape.setdefault((m.group(1), m.group(3)), []).append(m.group(2))
    out, said = [], set()
    for flag in flags:
        m = re.match(r"^(\w+) (\S+) (.+)$", flag, re.ASCII)
        key = (m.group(1), m.group(3)) if m else None
        if key is None or len(by_shape[key]) < GROUP_FLAGS_AT:
            out.append(echo.plain(flag))
        elif key not in said:
            said.add(key)
            names = by_shape[key]
            verdict = re.sub(r"^is ", "are ", key[1])
            shown = ', '.join(names[:3])
            out.append(echo.plain(f"{len(names)} {key[0]}s {verdict}: {shown} and {len(names) - 3} more"))
    return out


def _concrete(probe: Probe, bound: dict[str, str]) -> str:
    out = probe.path
    for k, v in bound.items():
        out = out.replace("{" + k + "}", v)
    return out


def _lane_of(product: str, probe: Probe) -> str | None:
    return engine.resolve(product, "GET", probe.path).lane


def _closed_lanes(product: str, sub: Subject, bound: dict[str, str], product_config: wire.Remote,
                  ledger_config: Any) -> dict[str, dict[str, Any]]:
    """Judge each opt-in lane of the probes once. Return the closed lanes with the words of the refusal.
    `govern` judges first (for a read the lane is the whole verdict, and a path that the lane cannot serve
    raises there). For a shell lane, `pct.client` then needs a path that resolves to a configured SSH
    destination. All probes of a lane share one template, so one judgement holds for them. An open lane is not
    in the result, and its probes run through `execute`."""
    closed: dict[str, dict[str, Any]] = {}
    seen: set[str] = set()
    for probe in sub.probes.values():
        lane = _lane_of(product, probe)
        if lane is None or lane in seen:
            continue
        seen.add(lane)
        prow = engine.resolve(product, "GET", probe.path)
        try:
            verdict = governance.govern(prow, config=product_config, path=_concrete(probe, bound),
                                        args=dict(probe.params), ledger_config=ledger_config)
            if not verdict.allowed and verdict.needs == lane:
                closed[lane] = {"reason": verdict.reason, "probes": []}
            elif prow.wire == "ssh":
                pct.client(product_config, path=_concrete(probe, bound))
                if not pct.dialable(_concrete(probe, bound)):
                    raise ProximoError(f"{_concrete(probe, bound)} is not a path the shell wire can dial")
        except ProximoError as exc:                # a bad path, a node with no SSH entry or no default one
            closed[lane] = {"reason": safe_text(str(exc)), "probes": []}   # secrets removed, no class prefix
    return closed


def _section(product: str, probe: Probe, bound: dict[str, str], product_config: wire.Remote,
             ledger_config: Any) -> tuple[dict[str, Any], str, list[str]]:
    """Run one probe. Return the section, its outcome (ok, error or fenced) and its flags."""
    name = probe.name
    concrete = _concrete(probe, bound)
    prow = engine.resolve(product, "GET", probe.path)
    section: dict[str, Any] = {"method": prow.method, "published_path": prow.path}
    # Set the label before the read. An untrusted path stays untrusted if its read refuses: the text of a refusal
    # can hold keys of the rows, which must not reach the model as the words of the door.
    if prow.untrusted:
        section.update(untrusted=True, channel=prow.channel)
    wanted = probe.rows                    # a local variable, so that the type checker can narrow it
    try:
        env = engine.execute(prow, dict(probe.params), config=product_config, path=concrete,
                             ledger_config=ledger_config,
                             fields="all", evaluating=True)
        data = gates.whole_data(env)
    except ProximoError as exc:            # the core refused it, and execute recorded it
        section["error"] = {"why": _words(prow, str(exc))}
        return section, "error", [_INCOMPLETE.format(name=name)]
    except Exception as exc:               # the vendor failed or is unreachable, and execute recorded it
        err = wire_error(exc)
        why = wire.vendor_words(exc) or f"the vendor did not complete the read: {err['error']}"
        section["error"] = {"why": _words(prow, why), **err}
        return section, "error", [_INCOMPLETE.format(name=name)]
    if "receipt" in env:                   # the read ran and its row could not be written
        section["receipt"] = env["receipt"]
    section["data"] = data                 # the read as the vendor answered it (secrets hidden, maybe fenced)
    if isinstance(data, dict) and "proximo_untrusted" in data:
        section["fenced"] = True
        return section, "fenced", [f"{name} is attacker-authored and fenced; not evaluated, diagnosis incomplete"]
    if wanted is not None:
        # A dict, a string or a number in place of rows must not read as `seen 0` with no flags. The record
        # probes below refuse a list in the same way.
        if not isinstance(data, list):
            section["error"] = {"why": f"the read answered {_shape(data)}, not the list the battery expects"}
            return section, "error", [_INCOMPLETE.format(name=name)]
        rows = [{k: r[k] for k in wanted if k in r} for r in data if isinstance(r, dict)]
        # The battery cannot judge a row with none of the fields that it reads. Such a row becomes `{}`, and an
        # empty task row reads as running. So a schema that the battery does not know gives a section that is
        # not evaluated, never a count.
        blank = sum(1 for r in rows if not r) + (len(data) - len(rows))
        if blank:
            total = len(data)
            section["error"] = {"why": f"{blank} of {total} rows carry none of the fields the battery reads "
                                       f"({', '.join(wanted)}); not evaluated"}
            return section, "error", [_INCOMPLETE.format(name=name)]
        if "total" in env:
            section["total"] = env["total"]
        tasks = any("failed" in f for f in probe.flags)
        if tasks:
            section.update(_tasks(rows, probe))
        else:
            section["rows"] = rows
        found = _contained(probe, rows, len(rows))
    else:
        if not isinstance(data, dict):
            section["error"] = {"why": f"the read answered {_shape(data)}, not the record the battery expects"}
            return section, "error", [_INCOMPLETE.format(name=name)]
        section.update({k: data[k] for k in probe.keep or () if k in data})   # the loader: keep or rows, not both
        if (why := _unjudgeable(probe, data)) is not None:
            section["error"] = {"why": why}            # the read answered, so it did not fail
            return section, "error", [f"{name} not evaluated; diagnosis incomplete"]
        found = _contained(probe, [data])
    if found is None:                      # the flags could not be judged: say so, keep the section
        section["error"] = {"why": f"the flags of {name} could not be evaluated from the vendor's values"}
        return section, "error", [f"{name} flags not evaluated; diagnosis incomplete"]
    return section, "ok", found


def _unjudgeable(probe: Probe, data: dict) -> str | None:
    """Why the record of a command is kept but not judged, or None. A command that did not exit with its
    expected code is not a clean read: a `systemctl` that cannot reach systemd prints an error, not a failed
    unit."""
    rc = data.get("returncode")
    if probe.exits is not None and rc != probe.exits:
        said = ("the command is not installed here (exit 127)" if rc == 127
                else f"{probe.name} exited {rc}, not {probe.exits}")
        return f"{said}; not evaluated"
    return None


def _shape(data: Any) -> str:
    """The kind of a body in words: a list, a record, a string, a number, a boolean or nothing."""
    if data is None:
        return "nothing"
    if isinstance(data, bool):
        return "a boolean"
    if isinstance(data, (int, float)):
        return "a number"
    return {list: "a list", dict: "a record", str: "a string"}.get(type(data), f"a {type(data).__name__}")


def _words(row: Row, text: str) -> Any:
    """The text of a refusal for the answer. For an untrusted path, it is fenced if the fence is on, because the
    text can quote the rows. Else the text is unchanged."""
    if row.untrusted and gates.fence_on():
        return gates.fence(row.key, text)
    return text


def _contained(probe: Probe, records: list[dict], seen: int | None = None) -> list[str] | None:
    """The flags, or None if their evaluation raised. A vendor integer too large for a float, or a finite
    fraction whose percentage is not, must not end the battery or lose its row."""
    try:
        return _flags(probe, records, seen=seen)
    except Exception:  # noqa: BLE001 -- vendor values can fail in any way (overflow too), and the section says so
        return None


def _tasks(rows: list[dict], probe: Probe) -> dict[str, Any]:
    """The task section: the count asked, the count seen, the outcomes, each failed row and their count."""
    outcomes = Counter(task_outcome(r) for r in rows)
    failed = [r for r in rows if task_outcome(r) == "failed"]
    return {"asked": probe.params.get("limit"), "seen": len(rows), "by_outcome": dict(outcomes),
            "failed": failed, "failed_total": len(failed)}


def _same(value: Any, word: Any) -> bool:
    """Compare the value of the vendor with the authored value as text. PMG writes counts as strings, and a
    product can write a boolean as 0 or 1 or as true or false."""
    def text(v: Any) -> str:
        return str(int(v)) if isinstance(v, bool) else str(v)
    return text(value) == text(word)


def _get(record: dict, dotted: str) -> Any:
    cur: Any = record
    for part in dotted.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _fraction(used: Any, total: Any) -> float | None:
    try:
        if total:
            f = float(used or 0) / float(total)
            return f if math.isfinite(f) else None
    except (TypeError, ValueError, ZeroDivisionError):
        # A value that is not a number, or a zero divisor, is not a measurement. An OverflowError (an integer too
        # large for a float) goes up to `_contained`, and the section says that its flags were not evaluated.
        return None
    return None


def _ratio(record: dict, flag: dict) -> float | None:
    if "fraction" in flag and record.get(flag["fraction"]) is not None:
        try:
            f = float(record[flag["fraction"]])
            return f if math.isfinite(f) else None
        except (TypeError, ValueError):
            return None
    used, total = flag["over"]
    return _fraction(_get(record, used), _get(record, total))


class _Words(dict):
    """The words of a sentence. A name that no record has renders as 0, so a numeric format (`{pct:d}`) renders
    at load. An attribute or index on a value (`{a.b}`, `{a[x]}`) does not render."""

    def __missing__(self, key: str) -> int:
        return 0


def _say(flag: dict, record: dict, **words: Any) -> str:
    plain = {k: v for k, v in record.items() if isinstance(v, (str, int, float, bool)) or v is None}
    return flag["says"].format_map(_Words({**plain, **words}))


def _flags(probe: Probe, records: list[dict], seen: int | None = None) -> list[str]:
    """Apply the flag shapes to each record:
    - `off` names the row and ends its evaluation (the cached usage of an offline storage is stale, not full).
    - `over` compares a ratio.
    - `is` compares a state, and says nothing if the field is absent.
    - `failed` counts the task rows whose exit text is a failure.
    - `lines` counts the lines that are not blank (`systemctl --failed --no-legend` prints nothing when clean).
    """
    out: list[str] = []
    for flag in probe.flags:
        if "failed" in flag:
            n = sum(1 for r in records if task_outcome(r) == "failed")
            if n:
                out.append(_say(flag, {}, n=n, seen=seen if seen is not None else len(records)))
    for r in records:
        for flag in probe.flags:
            if "off" in flag:
                v = r.get(flag["off"])
                if v is not None and str(v) in ("0", "False"):
                    out.append(_say(flag, r))
                    break
            elif "over" in flag:
                f = _ratio(r, flag)
                if f is not None and f > flag["at"]:
                    pct = round(100 * f) if math.isfinite(100 * f) else "over 100"
                    out.append(_say(flag, r, pct=pct))
                elif "absent" in flag and all(_get(r, k) is None for k in (*flag["over"], flag.get("fraction", ""))):
                    # The row has no usage (a store that the vendor could not look up). Name it, and do not read
                    # it as under the threshold.
                    out.append(_say({"says": flag["absent"]}, r))
            elif "is" in flag:
                v = r.get(flag["is"])
                if v in (None, ""):
                    continue
                # `expect`: name each other value. `never`: name only that value, for example a `failed` service,
                # because dead, exited and the `success` of a timer are normal.
                if (_same(v, flag["never"])) if "never" in flag else (not _same(v, flag["expect"])):
                    out.append(_say(flag, r, value=v))
            elif "lines" in flag:
                v = r.get(flag["lines"])
                n = sum(1 for line in v.splitlines() if line.strip()) if isinstance(v, str) else 0
                if n:
                    out.append(_say(flag, {}, n=n))
    return out
