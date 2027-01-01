"""The doctor: Proximo checks itself.

The operator runs `proximo-shell doctor` at setup, before an agent connects. Only the CLI has it. It answers:

- Can Proximo read the record?
- Is each remote configured and reachable?
- Is the chain of the ledger whole?
- Which of the six pillars stand?

The reach section holds the vendor's own `GET /version` and `GET /access/permissions`. The doctor counts the
permissions and lists them by path. It does not translate them into words of Proximo: that repeats the vendor's RBAC.
The engine makes the reads, and each read is a row of the ledger: `GET /access/permissions` only where published.
On a fresh box, the first one creates the ledger key, so the doctor reads the ledger section after them.
The anchor off the host is the station of PROVE (`pillars.PROVE.anchor`). `reach.report` gives the reach grant.
Each empty pillar has the line that raises it.

A station reports that a thing exists, never where it is. The answer holds no path of a switch, no path of a secret
and no byte of a token. So a hijacked session does not learn the way to the operator's switch.
A flag changes no exit code; one that is not advisory makes the report incomplete. Exit 2 never occurs:

- 0: the doctor ran. The report says whether it is complete.
- 3: nothing is configured.
- 4: a configured remote is unreachable, the chain cannot be judged, or its anchor diverged.
"""
from __future__ import annotations

import os
from typing import Any

from proximo.core import anchor, engine, gates, governance, ledger_row
from proximo.core.ledger import (
    LedgerConfig,
    detect_mode,
    find_rotation_archive,
    in_flight,
    ledger_key,
    not_known,
    old_name_station,
    parse_lines,
    read_log,
    verify_lines,
)
from proximo.core.row import MUTATE
from proximo.doctor import same_user
from proximo.errors import ProximoError
from proximo.estate import memory, reach
from proximo.operator import instructions, runbooks, settings, sites, text_file
from proximo.secret_file import safe_text
from proximo.vendor import api_tree, arm, pct, wire
from proximo.vendor.wire_error import wire_error

EXIT_OK, EXIT_USAGE, EXIT_VENDOR = 0, 3, 4    # the exit codes of the shell door (doors/shell.py), never 2


def run(ledger_config: Any = None) -> dict[str, Any]:
    """Return the report, with `exit` for the door.

    The doctor writes each section, also after an earlier one fails: an operator runs it on a broken host."""
    if (old := old_name_station()) is not None:   # a ledger variable has an old name: the report says only that
        return {"doctor": "proximo-shell", **old, "exit": EXIT_USAGE}
    with ledger_row.counting() as absent:
        return _report(ledger_config or LedgerConfig.from_environment(), absent)


def _report(ledger_config: LedgerConfig, absent: list[str]) -> dict[str, Any]:
    """Run the stations one after the other. `absent` collects the rows that the ledger does not take."""
    flags: list[str] = []
    report: dict[str, Any] = {"doctor": "proximo-shell"}
    report["record"] = _record(flags)
    report["sites"], configured, unreachable = _sites(ledger_config, flags)
    report.update(instructions=instructions.station(flags, _said), runbooks=runbooks.station(flags, _said))
    report["reach"] = reach.report(ledger_config, flags)
    report["ledger"], chain_ok = _ledger(ledger_config, flags)
    report["anchor"] = anchor.station(ledger_config, flags)   # the anchor of PROVE off the host (core/anchor.py)
    chain_ok = chain_ok and report["anchor"]["state"] != "diverged"   # a chain that lost its pin is not whole
    report["pillars"] = _pillars(report, chain_ok, flags)
    report["memory"] = memory.station(ledger_config, flags)       # the state of the estate memory (estate/memory.py)
    report["same_user"] = same_user.station(ledger_config, flags, text_file.held())   # what this user can change
    retired = settings.retired_refusal()
    report["retired"] = [retired.reason] if retired else []
    if retired:
        flags.append(f"a retired switch is set and every core door refuses mutations while it is: {retired.reason}")
    if os.environ.get("PROXIMO_SURFACES", "").strip():   # each door refuses it at its start (`refuse_surfaces`)
        report["retired"].append("PROXIMO_SURFACES is set, and the core has no surfaces: unset it")
        flags.append("PROXIMO_SURFACES is set: every core door refuses to start while it is; unset it")
    if (two := api_tree.two_packages()) is not None:        # each door also refuses it at its start
        flags.append(f"{two}; no door starts while it is so")
    if not configured:
        flags.append(f"no remote can be used: set {sites.ENV} to a sites file with one table for each "
                     "remote, [sites.<site>.<remote>]")
    if absent:
        report["rows_not_written"] = len(absent)
        flags.append(f"{len(absent)} row(s) of this report could not be written to the ledger")
    report["flags"] = flags = [*flags, *settings.not_read_said()]
    report["complete"] = not flags or all(f.startswith(_ADVISORY) for f in flags)
    report["exit"] = EXIT_USAGE if not configured else EXIT_VENDOR if (unreachable or not chain_ok) else EXIT_OK
    return report


#: An empty pillar is advice, and the report stays complete. A tripped CONTAIN is not advice: Proximo refuses
#: each mutation, and the report says it is not complete. Each prefix starts one flag.
_ADVISORY = (arm.NO_READONLY, "CONSENT is inert", "CONTAIN has no trip path", "CONTAIN: no rate cap", "UNDO is off",
             "a sealed rotation archive sits beside the ledger", "PROVE has no off-box anchor") + reach.ADVISORY \
    + instructions.ADVISORY + (runbooks.LONG, runbooks.DOUBT) + same_user.ADVISORY + settings.NOT_READ_ADVISORY


def _said(exc: ProximoError) -> str:
    """Return the text of a refusal as one line without paths, because a refusal can hold a path."""
    return safe_text(str(exc), paths=True)


def _record(flags: list[str]) -> dict[str, Any]:
    try:
        rows = list(governance.table().values())
    except ProximoError as exc:
        flags.append(f"the record is refused, and every mutation with it: {(why := _said(exc))}")
        return {"refused": why}
    mutations = [r for r in rows if not r.excluded and r.access == MUTATE
                 and (not r.gate or r.lane is not None)]
    return {"rows": len(rows), "mutations": len(mutations),
            "held": sum(1 for r in rows if r.held), "creates": sum(1 for r in rows if r.creates),
            "untrusted": sum(1 for r in rows if r.untrusted)}


def _sites(ledger_config: Any, flags: list[str]) -> tuple[dict[str, Any], bool, bool]:
    """Return each remote of the sites file, as `{site: {remote: section}}`.

    Also return whether Proximo can use one or more, and whether one of those is unreachable."""
    out: dict[str, Any] = {}
    configured = unreachable = False
    try:
        found = sites.load()
    except ProximoError as exc:
        flags.append(f"the sites file is set and cannot be read: {(why := _said(exc))}")
        return {"refused": why}, False, False
    for site, name, product in ((s, n, f["product"]) for s, remotes in found.items()
                                for n, f in remotes.items()):
        label = f"{site}/{name} ({product})"      # `doctor.receipt` reads the product from this label
        try:
            config = sites.remote(site, name)
        except ProximoError as exc:
            out.setdefault(site, {})[name] = {"product": product, "usable": False, "error": (why := _said(exc))}
            flags.append(f"{label} cannot be used: {why}")
            continue
        configured = True
        state = arm.arm_state(config)
        section: dict[str, Any] = {"product": product, "usable": True, "base_url": config.base_url,
                                   "verify_tls": config.verify_tls,
                                   "fingerprint_pinned": bool(config.fingerprint), "tls_strict": config.tls_strict,
                                   **({"credential_file": config.credential} if product == "pmg" else {}),
                                   **({"ssh_nodes": sorted(dict(config.nodes))} if config.nodes else {}),
                                   "arm": {"enforced": state.enforced, "armed": state.armed, "reason": state.reason}}
        flags += [f"{label}: tls_strict=false relaxes its CA bundle's X509 checks"] if not config.tls_strict else []
        if said := arm.no_readonly_said(config):
            flags.append(f"{arm.NO_READONLY} on {label}: {said}")
        reach: dict[str, Any] = {}
        version = _read(product, "/version", config, ledger_config)
        if "error" in version:
            reach["version"] = version
            flags.append(f"{label}: no reach: GET /version was not read whole; nothing was judged"
                         if version.get("whole") is False
                         else f"{label}: no reach: GET /version failed ({version['error']}); {_reach_hint(version)}")
            unreachable = True
        else:
            reach["version"] = version["data"].get("version")
            if governance.table().get((product, "GET", "/access/permissions")) is None:
                reach["permissions"] = {"skipped": f"{product} publishes no GET /access/permissions"}
            else:
                perms = _read(product, "/access/permissions", config, ledger_config)
                if "error" in perms:
                    reach["permissions"] = perms
                    flags.append(f"{label}: GET /access/permissions was not read whole; nothing was judged"
                                 if perms.get("whole") is False else f"{label}: the credential reaches the box "
                                 f"but GET /access/permissions failed ({perms['error']}); what it holds is not known")
                else:
                    reach["permissions"] = {"paths": len(perms["data"]), "listed": sorted(perms["data"])}
        section["reach"] = reach
        if (held := memory.of_remote(ledger_config.ledger_log_path, product, config.base_url)) is not None:
            section["memory"] = held          # what the estate memory holds about this remote
        out.setdefault(site, {})[name] = section
    return out, configured, unreachable


def _reach_hint(v: dict[str, Any]) -> str:  # `wire_error` names a TLS failure
    if v.get("tls") == "pin mismatch":  # Proxmox renews node certificates by itself: pin the new one
        return f"TLS pin mismatch: the server presents {v.get('observed')}, the pin says {v.get('pinned')}: re-pin"
    return f"TLS: {v.get('verify_message') or v.get('verify_code')}" if v.get("tls") else "check base URL, token, TLS"


def _read(product: str, path: str, config: wire.Remote, ledger_config: Any) -> dict[str, Any]:
    """Run one read of the vendor through the engine. Return the whole data, or the error as a receipt holds it."""
    env: dict[str, Any] = {}
    try:
        env = engine.execute(engine.resolve(product, "GET", path), {}, config=config, path=path,
                             ledger_config=ledger_config, fields="all", evaluating=True)   # verdicts, not this data
        data = gates.whole_data(env)                             # an answer that is not whole: refused, `whole` False
    except Exception as exc:  # noqa: BLE001 -- an error of the vendor or the core: the report gives its type
        return wire_error(exc) if not isinstance(exc, ProximoError) else {"error": "refused", "reason": _said(exc),
                                                                          **({"whole": False} if env else {})}
    # A fenced answer, or one that is not an object, gives no data.
    if not isinstance(data, dict):
        return {"error": "not a record", "shape": type(data).__name__}
    return {"data": data}




def _ledger(ledger_config: Any, flags: list[str]) -> tuple[dict[str, Any], bool]:
    try:
        lines = read_log(ledger_config.ledger_log_path)
    except ProximoError:                      # no ledger yet, as on a fresh host: the chain is empty
        lines = []
    except OSError as exc:
        flags.append(f"the ledger cannot be read ({type(exc).__name__}); the chain cannot be judged")
        return {"keyed": True, "mode": "unreadable", "chain": f"unjudgeable: {type(exc).__name__}"}, False
    try:
        key = ledger_key(ledger_config)
    except (OSError, ValueError) as exc:
        flags.append(f"the ledger key cannot be read ({type(exc).__name__}); the chain cannot be judged")
        mode = detect_mode(ledger_config.ledger_log_path)
        return {"keyed": mode in ("keyed", "empty"), "mode": mode, "key_readable": False, "rows": len(lines),
                "chain": f"unjudgeable: {type(exc).__name__}"}, False
    # The ledger is always keyed. `mode` says what the log holds now. A sealed archive is an earlier log, which a door
    # found unkeyed or mixed (a writer can go around the door). The report names it, because it is evidence too.
    mode = detect_mode(ledger_config.ledger_log_path)
    section: dict[str, Any] = {"keyed": mode in ("keyed", "empty"), "mode": mode, "key_readable": key is not None,
                               "rows": len(lines)}
    archive = find_rotation_archive(ledger_config.ledger_log_path)
    if archive:
        name = os.path.basename(archive)
        was = ("keyed, archived by an older release of Proximo" if ".keyed-" in name
               else "unkeyed or mixed when a door opened it and sealed it")
        section["sealed_archive"] = name
        flags.append(f"a sealed rotation archive sits beside the ledger ({name}): that log was {was}; "
                     "verify it with proximo_ledger_verify(archive=<its name>)")
    if key is None and any(x.strip() for x in lines):
        section["chain"] = "unjudgeable: configured keyed and no key is readable"
        flags.append("the ledger is configured keyed and no key is readable; its chain cannot be judged")
        return section, False
    v = verify_lines(lines, key)
    section["chain"] = ("no rows" if not v.entries else "ok") if v.ok else f"broken at {v.broken_at}: {v.reason}"
    if not v.ok:
        flags.append(f"the ledger's chain is {section['chain']}; nothing after that row is evidence")
    open_rows = in_flight(parse_lines(lines))
    section["in_flight"] = len(open_rows)
    if open_rows:
        flags.append(f"{len(open_rows)} mutation(s) in flight: an executing row with no terminal row (a process died "
                     "between them, or one is running now)")
    section["not_known"] = len(lost := not_known(parse_lines(lines)))
    section["not_known_calls"] = lost
    if lost:
        flags.append(f"{len(lost)} mutation(s) ended not known: each request was sent and no status came back, so "
                     "whether the vendor took it is not known; read each target in not_known_calls")
    return section, v.ok


def _pillars(report: dict[str, Any], chain_ok: bool, flags: list[str]) -> dict[str, Any]:
    p: dict[str, Any] = {}
    p["PLAN"] = {"standing": True, "how": "every mutation is planned and its executing row carries the plan"}
    if settings.is_set(gates.CONSENT_DIR_ENV):
        p["CONSENT"] = {"standing": True, "ttl_seconds": gates._consent_ttl()}
        if os.environ.get(gates.SAME_USER_ENV) == "advisory":
            # The one exception to zero trust in CONSENT, shown where a lock would be read.
            p["CONSENT"]["advisory"] = True
            flags.append(f"CONSENT is advisory ({gates.SAME_USER_ENV}=advisory): a grant the agent's "
                         "own user owns is accepted, so it is a speed bump, not a lock")
    else:
        p["CONSENT"] = {"standing": False, "raise": f"{gates.CONSENT_DIR_ENV}=<a directory only the operator's hand "
                        "writes>: every mutation then needs a single-use grant file named by its plan's consent_id"}
        flags.append("CONSENT is inert: a plan says so, and any armed caller may mutate without a second party")
    led = report["ledger"]
    # An empty keyed ledger has no key yet (the first write mints it): standing until a row says otherwise.
    key_ok = led.get("key_readable", True) or not led.get("rows")
    p["PROVE"] = {"standing": bool(led.get("keyed")) and chain_ok and key_ok, "anchor": report["anchor"]}
    creates = report["record"].get("creates") if isinstance(report["record"], dict) else None
    p["UNDO"] = {"standing": gates.undo_enabled(), "creates_judged": creates}
    if not gates.undo_enabled():
        p["UNDO"]["raise"] = f"{gates.UNDO_ENV}=on: a mutation then captures its before-state or does not run"
        flags.append("UNDO is off: no mutation captures a before-state")
    lanes: dict[str, Any] = {}
    for name, (enable, allow, *_rest) in gates._LANES.items():
        is_open = settings.is_true(enable)
        lanes[name] = {"open": is_open}
        if is_open and allow:
            entries, allow_all, garbled = settings.parse_allowlist(os.environ.get(allow))
            lanes[name]["allowlist"] = "*" if allow_all else len(entries)
            if garbled:
                flags.append(f"the {name} lane's allowlist is garbled: it denies every id")
    shell_wait, garbled = pct.timeout_report()
    flags.extend(garbled)
    p["DIAGNOSE"] = {"standing": True, "lanes": lanes, "shell_timeout": shell_wait}
    trip = gates.contain_state()
    trip_section: dict[str, Any] = {"configured": settings.is_set(gates.TRIP_ENV), "tripped": trip.contained}
    if trip.contained and trip.reason:
        # The text of the file is the reason of the operator. A wrong path can name a token file.
        # So the report gives one line of limited length, without paths.
        trip_section["reason"] = safe_text(trip.reason, limit=200, paths=True)
    rate_max, window = gates.rate_cap()
    p["CONTAIN"] = {"standing": trip_section["configured"], "trip": trip_section,
                    "rate": {"max": rate_max, "window": window}, "forbid": len(gates.forbid_set()),
                    "taint": {"track": settings.is_true(gates.TAINT_TRACK_ENV),
                              "forbid": settings.is_set(gates.TAINT_FORBID_ENV),
                              "require_consent": gates.require_consent_when_tainted(), "fence": gates.fence_on()}}
    if not trip_section["configured"]:
        p["CONTAIN"]["raise"] = (f"{gates.TRIP_ENV}=<a file only the operator's hand creates>: its presence "
                                 "refuses every mutation at once")
        flags.append("CONTAIN has no trip path: there is no instant local kill switch")
    if trip.contained:
        why = trip_section.get("reason", "no reason written")
        flags.append(f"CONTAIN is tripped: every mutation is refused ({why})")
    if rate_max is None:
        flags.append(f"CONTAIN: no rate cap ({gates.RATE_MAX_ENV}/{gates.RATE_WINDOW_ENV}); mutations per box per "
                     "window are unbounded")
    return p
