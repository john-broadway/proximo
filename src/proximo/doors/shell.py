"""The shell door: Proximo with no model, no agent and no protocol in the loop.

THIS IS THE REFERENCE DOOR, not a convenience wrapper. It shows that a bash script and a cron job
can use the engine, with each of its gates. So MCP, A2A and HTTP are protocol adapters over the same
decisions, not three places where governance can differ. Agent-agnostic stops being a claim in a
README and becomes a property the test suite checks.

    proximo-shell GET /nodes/pve1/status
    proximo-shell DELETE /nodes/pve1/qemu/101 purge=1            # its plan; nothing moves
    proximo-shell DELETE /nodes/pve1/qemu/101 purge=1 --confirm  # run it
    proximo-shell GET /nodes --site home --remote lab      # one remote of the sites file
    proximo-shell find stop vm                       # the published paths that match the words
    proximo-shell GET "cluster nextid"               # words in the place of a path: one match is read, more are listed
    proximo-shell learn                              # the one deliberate pass that fills the memory
    proximo-shell where 105                          # kind, node, status, the concrete path
    proximo-shell uses local                         # the guests with a disk or NIC on it
    proximo-shell GET /cluster/resources --since 24h # added, gone, changed in that list
    proximo-shell instructions                       # the operator's instructions, as a door serves them
    proximo-shell runbook list                       # the operator's runbooks: name, product, title
    proximo-shell runbook show drain_node            # one of them, as a door serves it
    proximo-shell ledger verify                      # walk the ledger's chain; exit 2 when it does not hold
    proximo-shell ledger entries --limit 5           # the newest rows, as every tool door serves them

Each call runs `proximo.core.tools.run`, as on each other door:
- a read is `proximo_read`
- a plan is `proximo_plan`
- a confirmed mutation or an undo is `proximo_call`
- `find` is `proximo_find`
- the two `ledger` verbs are the two ledger tools

Each word of a line is text, so the shell makes the type that a tool takes. `--wait` and `--limit` are
whole numbers, and `--confirm` is true or false.

Exit codes are the contract for scripts:
- 0: it ran and ended in success.
- 2: the core refused it.
- 3: the caller made a mistake (bad syntax, an argument name the vendor does not publish, unconfigured
  estate). A mutation given neither --confirm nor --plan is 3 too: its plan is printed and stderr says
  that it did not run.
- 4: the vendor refused or could not be reached. A read that was sent and got no answer is 4 too.
- 5: it ran and failed (a task that did not end in success, a guest or container command that exited
  non-zero or was killed).
- 6: it is not known to have finished. It is one of these cases:
  - a mutation was sent with no status back
  - the wait ran out
  - the status could not be read after the call
  - the exit carries no result

`--wait 0` on a task or a guest-agent exec submits only and exits 0. A task that ends `WARNINGS: n` is a
success. A read exits 0 whatever it found, but for a task-status read with `--wait`, which exits by the
task's own end.
Anything else is a bug in Proximo and prints a traceback on purpose: a crash must not look like a
refusal. A script that cannot tell "the core said no" from "the door broke" will retry the wrong one.
"""
from __future__ import annotations

import argparse
import contextlib
import functools
import json
import os
import sys
from typing import Any

import httpx

from proximo import __version__, echo
from proximo.core import arguments, change, engine, ledger_open, ledger_row, principal, tools, undo, unwritable
from proximo.core.ledger import LedgerConfig
from proximo.core.row import Row
from proximo.doctor import doctor
from proximo.doors import BANNER, version_line
from proximo.doors.sealed import SealedParser as _Parser
from proximo.doors.sealed import say as _say
from proximo.errors import ProximoError
from proximo.estate import reach
from proximo.operator import settings, sites
from proximo.secret_file import RECEIPT_TEXT, safe_exception_text, safe_text
from proximo.vendor import api_tree, arm, credential, pct, wire
from proximo.vendor.credential import TICKET_LIFETIME, TICKET_PREFIX, served_credential

DOOR = "shell"            # the name of this door in a row of the ledger
EXIT_OK, EXIT_REFUSED, EXIT_USAGE, EXIT_VENDOR = 0, 2, 3, 4
#: A call can go through while its work does not succeed, and a script must not read that as success:
#: - 5: it ran and failed (a task that did not end in success, a guest command that exited non-zero or was killed).
#: - 6: not known to have finished (the wait ran out, the status could not be read, or the exit carries no result).
#: 4 means that the vendor refused the call, or that the request failed on the wire.
#: The wire decides for each request if it was sent, and this door does not:
#: - a mutation that was sent and got no status back is 6 (`unwritable.unknown`),
#: - a read that was sent and not answered is 4,
#: - and a lane command whose ssh timed out is still 2.
EXIT_FAILED, EXIT_UNFINISHED = 5, 6


def _say_unencodable(e: UnicodeEncodeError) -> int:
    """Say that the shell cannot encode a text of the caller as UTF-8 (a lone surrogate from a byte of argv).

    `str(e)` names one character by its escape and its place, never the text. A file path is not text and never
    comes here."""
    _say(f"usage: {e}")
    return EXIT_USAGE


def _say_unconfigured(e: RuntimeError) -> int:
    """Say an unconfigured estate (a plain `RuntimeError` from the env or a credential file) and return 3.

    It is not a refusal and not a syntax error of the caller. A subclass (a `RecursionError`) is a failure inside
    Proximo, never the configuration, so the caller must not look for a wrong setting. For a subclass, this
    function returns 6, because only the ledger knows if a change went out."""
    if type(e) is not RuntimeError:
        _say(f"proximo-shell: failed inside Proximo ({type(e).__name__}); whether a change reached the vendor is in "
             "the ledger: read proximo_ledger_entries before sending it again")
        return EXIT_UNFINISHED
    _say(f"unconfigured: {e}")
    return EXIT_USAGE


def _print_answer(out: Any) -> None:
    """Print an answer, or say why no door can write it whole (`unwritable`).

    For a call that ran, the sentence goes to stderr, and `unwritable.CODE` with the facts goes to stdout as one
    line of JSON. The exit code stays the code of the call: 5 would say that it failed, 6 that its end was not seen.
    Each other answer that cannot be written is a refusal (2)."""
    said = unwritable.why(out, frames=False)
    if not said:
        try:
            text = json.dumps(out, separators=(",", ":"), sort_keys=True, default=str)
        except Exception as exc:   # whatever writing it raises: said as the answer that could not be written
            said = unwritable.failed(out, exc)
        else:
            print(text)
            return
    if said.shape is None:
        raise said
    _say(f"proximo-shell: {said}")
    # what a script reads on stdout in place of the answer: `code` and the facts, one line of JSON
    print(json.dumps({"code": unwritable.code_of(said.shape), **said.shape}, separators=(",", ":"), sort_keys=True))


def exit_of(out: Any, wait: int | None, *, command: bool = False) -> int:
    """The exit code of an answer that ran: the outcome of its task or of its guest command.

    5 wins over 6 when one answer has both. This function never returns 2, 3 or 4:

        a task that finished and did not succeed            5
        a guest command that exited non-zero or was killed  5  (the agent's exec, or a lane command's `returncode`)
        a wait that ran out                                 6
        a status read that failed after the call            6  (the work was accepted and can be running,
                                                                and 4 would tell a script to send it again)
        a guest command that exited with no result          6  (neither an exit code nor a signal)
        a wait that was wanted and polled nothing           6
        a lane command that answered 255, the code of ssh   6  (it started, and it exited 255 or the connection
                                                                dropped: `exit_ambiguous`, and 5 says it ended)
        each other answer                                   0  (success, a wait of 0, or nothing to wait for)

    `wait` is the `--wait` of the caller: 0 or less only submits and is never a failure to finish.
    `command` is true only for a mutation on the ssh lanes (`exec` and `psql`). The `returncode` of a lane read is
    data, never an exit code: on a standalone node, `pvecm` answers 2 and the node is healthy
    (records/diagnose.toml). So no read exits 5 for what it finds. A read that waits for a task
    (`GET .../tasks/{upid}/status --wait N`) is the one read with an outcome of its own."""
    if not isinstance(out, dict):
        return EXIT_OK
    wanted = wait is None or wait > 0
    codes = [EXIT_OK]
    task = out.get("task")
    if isinstance(task, dict):
        state = undo.task_state(out)
        codes.append(EXIT_OK if state is None else EXIT_FAILED if state == "failed"
                     else EXIT_UNFINISHED if state == "timed_out"
                     else (EXIT_UNFINISHED if wanted else EXIT_OK) if state == "submitted"
                     else EXIT_UNFINISHED)
    ran = out.get("exec")
    if isinstance(ran, dict):
        if ran.get("timed_out"):
            codes.append(EXIT_UNFINISHED)
        elif ran.get("exited") is True:
            code, signal = ran.get("exitcode"), ran.get("signal")
            known = type(code) is int or type(signal) is int
            codes.append(EXIT_UNFINISHED if not known else EXIT_FAILED if code or type(signal) is int else EXIT_OK)
        elif wanted:                           # no exit is confirmed: a failed status read comes here too
            codes.append(EXIT_UNFINISHED)
    data = out.get("data") if command else None
    if isinstance(data, dict) and data.get("proximo_untrusted") is True and isinstance(data.get("data"), str):
        try:                                   # a lane's answer is wrapped as untrusted data: the code is inside
            data = json.loads(data["data"])
        except (ValueError, RecursionError):
            data = None
    rc = data.get("returncode") if isinstance(data, dict) else None
    if type(rc) is int and rc != 0:
        codes.append(EXIT_UNFINISHED if rc == pct.SSH_EXIT else EXIT_FAILED)
    return EXIT_FAILED if EXIT_FAILED in codes else EXIT_UNFINISHED if EXIT_UNFINISHED in codes else EXIT_OK


_LEDGER_USAGE = ("usage: proximo-shell ledger verify [--expected-head H] [--archive NAME] | "
                 "ledger entries [--limit N] [--path P] [--part P] [--action A] [--changes-only]")
_LEDGER_FLAGS = {"verify": {"--expected-head": "expected_head", "--archive": "archive"},
                "entries": {"--limit": "limit", "--path": "path", "--part": "part", "--action": "action"}}


def _ledger_args(argv: list[str]) -> tuple[str, dict[str, Any]] | None:
    """Return (verb, keyword arguments), or None for a line that this verb does not take.

    This function parses by hand. argparse exits 2 for a usage error, and on this door 2 is a refusal."""
    if not argv or argv[0] not in _LEDGER_FLAGS:
        return None
    verb, rest, kw = argv[0], argv[1:], {}
    while rest:
        flag = rest.pop(0)
        if verb == "entries" and flag == "--changes-only":
            kw["changes_only"] = True
        elif flag in _LEDGER_FLAGS[verb] and rest:
            kw[_LEDGER_FLAGS[verb][flag]] = rest.pop(0)
        else:
            return None
    if "limit" in kw:
        if not kw["limit"].isdigit() or not 1 <= int(kw["limit"]) <= 1000:
            return None
        kw["limit"] = int(kw["limit"])
    return verb, kw


def ledger_main(argv: list[str]) -> int:
    """`proximo-shell ledger verify [--expected-head H] [--archive NAME]` and `ledger entries [--limit N]
    [--path P] [--part P] [--action A] [--changes-only]`: the two ledger tools, as each other door runs them.

    Both only read: they write no row and make no key.

    - `verify` exits 0 only when the whole chain holds. It exits 2 for a broken chain, an unreadable ledger (a
      directory, bytes that are not text) or any other answer. It prints the answer, so a script reads why.
    - `entries` exits 0 with the rows, and 2 when it cannot read the bytes of the ledger.
    - 3 is a mistake of the caller: an unknown flag, a limit outside 1..1000, or `entries` on a box with no
      ledger."""
    parsed = _ledger_args(argv)
    if parsed is None:
        _say(_LEDGER_USAGE)
        return EXIT_USAGE
    verb, kw = parsed
    try:
        # the two ledger tools take no site and no remote: they need no estate
        out = tools.run(f"proximo_ledger_{verb}", kw, estate={})
    except ProximoError as exc:
        _say(f"proximo-shell: {exc}")
        return EXIT_USAGE
    except (OSError, ValueError) as exc:           # a ledger that is not text raises a ValueError
        why = f"the ledger could not be read ({type(exc).__name__}); a chain that cannot be read does not hold"
        if verb == "verify":
            print(json.dumps({"ok": False, "reason": why}, separators=(",", ":"), sort_keys=True))
        else:
            _say(f"proximo-shell: {why}")
        return EXIT_REFUSED
    print(json.dumps(out, separators=(",", ":"), sort_keys=True, default=str))
    return EXIT_OK if verb == "entries" or out.get("ok") is True else EXIT_REFUSED


# A package with one product offers no `--product`: a tool takes no argument that has one possible value.
_FIND_USAGE = ("usage: proximo-shell find <words> "
               + (f"[--product {'|'.join(sites.PRODUCTS)}] " if len(sites.PRODUCTS) > 1 else "") + "[--limit N]")


def find_main(argv: list[str]) -> int:
    """`proximo-shell find <words> [--product P] [--limit N]`: the tool `proximo_find`, as on each other door.

    It reads the published paths and makes no call to a vendor. Exit codes:
    - 0 with the answer.
    - 3 for a mistake of the caller: no words, a bad flag or value, or an unreadable sites file.
    - 2 when the tool refuses."""
    words, arguments, rest = [], {}, list(argv)
    while rest:
        word = rest.pop(0)
        if word in ("--product", "--limit") and rest:
            arguments[word[2:]] = rest.pop(0)
        elif word.startswith("--"):
            _say(_FIND_USAGE)
            return EXIT_USAGE
        else:
            words.append(word)
    if "limit" in arguments:        # the flag is text and the tool takes a whole number
        if not arguments["limit"].isascii() or not arguments["limit"].isdigit():
            _say(_FIND_USAGE)
            return EXIT_USAGE
        arguments["limit"] = int(arguments["limit"])
    if not words:
        _say(_FIND_USAGE)
        return EXIT_USAGE
    try:
        estate = sites.estate()
    except ProximoError as e:
        _say(f"unconfigured: {e}")
        return EXIT_USAGE
    try:
        out = tools.run("proximo_find", {"query": " ".join(words), **arguments}, estate=estate)
    except tools.ToolRefusal as e:
        _say(f"usage: {e}")
        return EXIT_USAGE
    except UnicodeEncodeError as e:
        return _say_unencodable(e)
    except ProximoError as e:
        _say(f"refused: {e}")
        return EXIT_REFUSED
    _print_answer(out)
    return EXIT_OK


def _say_not_run(*, words: bool = False) -> int:
    """Say that a mutation with neither --plan nor --confirm was only planned, and return 3.

    A script must not read exit 0 and believe that its backup, restart or delete happened. `--plan` asks for the
    plan and exits 0. `words` is true when the line gave words and not a path: a confirmed call takes a /path
    only."""
    if words:
        _say("proximo-shell: planned, not run: a mutation runs with --confirm and its /path, which the plan "
             "gives as `path` (--plan prints the plan and exits 0)")
    else:
        _say("proximo-shell: planned, not run: a mutation runs with --confirm (--plan prints the plan and exits 0)")
    return EXIT_USAGE


def parse_args(pairs: list[str]) -> dict[str, str | list[str]]:
    """Parse `k=v` pairs. Each value stays a string, because the schema of the vendor decides the type.

    A repeated name keeps each value, in order, in a list, so no value is lost without a message.
    `check_repeats` then permits a repeat only for an array parameter."""
    out: dict[str, str | list[str]] = {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep or not key:
            # `ValueError`, not `ProximoError`: a syntax error of the caller exits 3. A calling script must be able
            # to tell it from a refusal, which exits 2.
            raise ValueError(f"argument {echo.said(pair)} is not k=v")
        kept = out.get(key)
        if kept is None:
            out[key] = value
        elif isinstance(kept, list):
            kept.append(value)
        else:
            out[key] = [kept, value]
    return out


def check_repeats(row: Row, args: dict[str, str | list[str]]) -> None:
    """Refuse a repeated name that the vendor does not publish as an array, before anything is sent.

    It is a syntax error of the caller (exit 3), and the message names the parameter."""
    for name, value in args.items():
        if isinstance(value, list) and not arguments.takes_repeats(row, name):
            raise ValueError(f"{echo.said(name)} is given more than once, and {row.method_and_path} takes it "
                             "once: only a parameter the vendor publishes as an array repeats")


def mint_main(argv: list[str]) -> int:
    """`proximo-shell mint <product> [--write --scope PATH] [--expire 8h]`: print the commands of the vendor
    that make a credential. It calls nothing, reads no secret and writes nothing."""
    from proximo.vendor import mint  # noqa: PLC0415 -- only this verb needs it

    ap = _Parser(prog="proximo-shell mint", description=(mint.__doc__ or "").split("\n")[0])
    ap.add_argument("product", choices=api_tree.ALL_PRODUCTS)     # for one not installed, `mint` names its package
    mint.add_mint_options(ap)
    try:
        ns = ap.parse(argv)
    except SystemExit as e:         # argparse exits 2 for a mistake of the caller, and 2 says a refusal
        return EXIT_OK if e.code == 0 else EXIT_USAGE
    try:
        recipe = mint.recipe_from_args(ns)
    except ValueError as exc:
        _say(f"proximo-shell mint: {exc}")
        return EXIT_USAGE
    print(json.dumps(recipe, indent=2) if ns.json else mint.render_text(recipe), end="" if not ns.json else "\n")
    return EXIT_OK


def words_main(argv: list[str]) -> int:
    """`proximo-shell instructions`, `runbook list`, `runbook show <name>`: print the operator's words as a door
    serves them.

    The shell is the terminal of the operator, so it asks for no bearer. These verbs read the file or folder now.
    They write no ledger row and no file. Exit codes:
    - 0: the words are shown.
    - 3: a mistake of the caller (the variable is unset, an unknown name, a bad argument).
    - 2: the file or folder is set and refused. The refusal goes to stderr."""
    from proximo.operator import instructions, runbooks  # noqa: PLC0415 -- only these verbs read the words
    try:
        if argv == ["instructions"]:
            text = instructions.load()
            if text is None:
                _say(f"proximo-shell: {instructions.ENV} is not set")
                return EXIT_USAGE
            sys.stdout.write(text)
            return EXIT_OK
        if argv not in (["runbook", "list"], ["runbook", "show", *argv[2:3]]) or argv == ["runbook", "show"]:
            _say("usage: proximo-shell instructions | runbook list | runbook show <name>")
            return EXIT_USAGE
        folder = runbooks.load()
        if folder is None:
            _say(f"proximo-shell: {runbooks.ENV} is not set")
            return EXIT_USAGE
    except ProximoError as exc:
        _say(f"proximo-shell: {exc}")
        return EXIT_REFUSED
    if argv[1] == "list":
        for line in [*runbooks.said(folder), *runbooks.doubted(folder)]:
            _say(f"proximo-shell: {line}")
        for book in folder.served:
            print(f"{book.name}\t{book.product}\t{book.title}")
        # A call that would be refused is advice. A refused file is exit 2 here too, as for `show` and in
        # SETUP. A folder whose only file is refused must
        # not exit 0 with an empty list. The served runbooks still print.
        return EXIT_REFUSED if folder.refused else EXIT_OK
    name = argv[2]
    for book in folder.served:
        if book.name == name:
            sys.stdout.write(book.text)
            return EXIT_OK
    for refusal in folder.refused:
        if refusal.name == name:
            _say(f"proximo-shell: an operator runbook is not served: {name}: {refusal.reason}")
            return EXIT_REFUSED
    _say("proximo-shell: no operator runbook has that name (`proximo-shell runbook list` names them)")
    return EXIT_USAGE


def doctor_main(argv: list[str]) -> int:
    """`proximo-shell doctor`: Proximo checks itself (the record, the products, the chain, the pillars).

    It only reads from the vendor, writes a ledger row for each read, and prints JSON. With a ledger key file that
    the group or others can access, it says so and reads nothing. A flag does not change the
    exit code."""
    if argv:
        _say("usage: doctor takes no arguments")
        return EXIT_USAGE
    try:        # with such a key no read gets its row, so the doctor says the sentence and reads nothing
        ledger_open.refuse_exposed_key(LedgerConfig.from_environment())
    except ProximoError:      # an old name of a variable: the report of the doctor says it
        pass
    except RuntimeError as e:
        _say(f"proximo-shell doctor: {e}")
        return EXIT_USAGE
    report = doctor.run()
    code = report.pop("exit")
    print(json.dumps({**report, "version": __version__}, indent=2, sort_keys=True, default=str))
    return code


def _source(path: str | None, field: str, what: str) -> str:
    """Return the file that `field` of the remote names, after a check.

    The file is there, it is a regular file, and other users cannot read it."""
    from proximo.secret_file import refuse_exposed_secret  # noqa: PLC0415
    path = (path or "").strip()
    if not path:
        raise ValueError(f"the remote has no `{field}`: there is no {what} to install from")
    if os.path.islink(path) or not os.path.isfile(path):
        raise ValueError(f"{what} is missing, a symlink, or not a regular file: {path}")
    refuse_exposed_secret(path, what)   # the check that each secret loaded by its path gets
    return path


def _serves_write(served_path: str, arm_source: str | None, served_credential: Any,
                  arm_sha256: str | None = None) -> bool:
    """True when the served file holds a write credential.

    A write credential is a login ticket (also a damaged ticket file), the bytes of the arm source, or the token that
    `arm_sha256` names. A file that cannot be read or compared does not count, so it is not removed."""
    if not os.path.isfile(served_path) or os.path.islink(served_path):
        return False
    kind, cred = served_credential(served_path)
    if kind == "ticket" or credential.raw_is_ticket_shaped(served_path):     # a damaged ticket file is a ticket file
        return True
    if kind == "token" and isinstance(cred, bytes) and (arm_sha256 or "").strip():
        return arm.digest_matches(cred, (arm_sha256 or "").strip())
    source = (arm_source or "").strip()
    if not source:
        return False
    try:
        with open(source, "rb") as a, open(served_path, "rb") as t:
            return a.read() == t.read()
    except OSError:
        return False


def arm_main(verb: str, argv: list[str]) -> int:
    """`proximo-shell arm|disarm [--site S] [--remote N] [--serve PATH] [--user USER | --token-stdin]
    [--json]`: the operator arms or disarms a remote.

    `arm` logs the operator in with `POST /access/ticket` of the vendor. The operator types the password at a silent
    prompt in a terminal of their own, and Proximo sends it one time. Proximo then serves the ticket at the
    `token_path` of the remote. The engine reads the issue time of the ticket, so the remote is armed
    for the two hours of the ticket.

    `arm --token-stdin` reads a write token from stdin (the LXC install pipes it from the PVE host). It serves the
    token only when its SHA-256 is the `arm_sha256` of the remote. The token stays served until `disarm`.
    `disarm` installs the read-only token of the remote (its `readonly_source`).

    `--site` and `--remote` name the remote, as for a call. `--serve` names a different file to serve.
    This verb is for a person. A job with nobody at a keyboard keeps the token pair (`arm_source` and
    `readonly_source` in the sites file).

    Refusals:
    - no terminal on stdin: rc 3, nothing is written.
    - a login that the vendor refuses: rc 2, no file is written, and the ledger gets a refused row."""
    import json as _json  # noqa: PLC0415

    from proximo.doors.start import recorder  # noqa: PLC0415
    from proximo.operator import sites  # noqa: PLC0415

    ap = _Parser(prog=f"proximo-shell {verb}")
    ap.add_argument("--json", action="store_true", help="emit the result as JSON")
    _remote_flags(ap)
    ap.add_argument("--serve", default=None, help="the served credential path (default: the remote's own)")
    if verb == "arm":
        how = ap.add_mutually_exclusive_group()
        how.add_argument("--user", default=None, help="who logs in (default: the served token's own user)")
        how.add_argument("--token-stdin", action="store_true",
                         help="read the write token from stdin and serve it when its SHA-256 is the remote's "
                              "`arm_sha256` (the LXC install: pct exec <ct> -- proximo-shell arm --token-stdin < file)")
    try:
        ns = ap.parse(argv)
    except SystemExit as e:         # argparse exits 2 for a mistake of the caller, and 2 says a refusal
        return EXIT_OK if e.code == 0 else EXIT_USAGE
    removed = ""      # why disarm removed the write credential and did not put the read-only token back
    was = "token"     # what disarm takes out of the served file: a login ticket, or a token
    try:
        config = sites.remote(ns.site, ns.remote)
        if verb == "arm" and config.product not in TICKET_PREFIX and not ns.token_stdin:
            # `disarm` goes on for each product: it puts the read-only credential back, and needs no ticket.
            raise ValueError(f"{config.product} has no login ticket to serve: `arm` logs in on "
                             f"{', '.join(TICKET_PREFIX)}. Put the write credential file of this remote "
                             f"(`arm_source`) in its served path by hand; `disarm` puts the read-only one back")
        served_path = (ns.serve or config.token_path or "").strip()
        if not served_path:
            raise ValueError("the remote has no `token_path` and --serve is not given: there is no "
                             "served path to write")
        if os.path.islink(served_path):
            raise ValueError(f"refusing to install over a symlink: {served_path}")
        if verb != "arm":
            try:        # for the row: what was served. A file that cannot be read does not stop disarm.
                if os.path.isfile(served_path) and served_credential(served_path)[0] == "ticket":
                    was = "ticket"
            except Exception:      # noqa: BLE001, S110 -- the row then says `token`, the usual form
                pass
            try:
                src = _source(config.readonly_source, "readonly_source", "read-only token")
                armed = (config.arm_source or "").strip()      # the token pair of a job, if the remote has one
                if armed:
                    try:
                        with open(armed, "rb") as a, open(src, "rb") as r:
                            same = a.read() == r.read()
                    except OSError:
                        same = False   # nothing to compare: a refusal here leaves the write credential served
                    if same:
                        raise ValueError("the read-only source is byte-identical to the write token at "
                                         "`arm_source`, so restoring it would install write authority. Point "
                                         "`readonly_source` at a genuinely read-only credential")
                arm.serve_file(src, served_path)        # inside the `try`: a write that fails is handled below too
            except (OSError, ValueError, RuntimeError) as why:   # RuntimeError: an exposed source
                # Disarm never leaves a write credential served. When it cannot put the read-only token back (no
                # source, or the write of it fails), it removes a served ticket or write token. Else a root ticket
                # stays live for two hours. It keeps a served read token, which can be the last copy on the box.
                # If the removal fails too (a file system that is read-only), disarm says the error and exits 3.
                if not _serves_write(served_path, config.arm_source, served_credential, config.arm_sha256):
                    raise ValueError(f"refusing to disarm: {why}. Nothing was changed.") from why
                with contextlib.suppress(FileNotFoundError):
                    os.unlink(served_path)
                removed = safe_text(str(why), limit=RECEIPT_TEXT) or type(why).__name__     # never empty
    except (OSError, ValueError, RuntimeError, ProximoError) as e:   # RuntimeError: an exposed source
        _say(f"proximo-shell {verb}: {safe_text(str(e))}")
        return EXIT_USAGE
    named = {"product": config.product, "site": config.site, "remote": config.name}
    # The row names its remote as a row of a call does, in `site` and `remote` of the row.
    record = functools.partial(recorder("proximo-shell"), site=config.site, remote=config.name)
    if verb != "arm" and removed:
        record("disarm", part=was, detail={"armed": False, "removed": True, "why": removed, **named})
        print(_json.dumps({"armed": False, "removed": True, "token_path": served_path, "why": removed, **named},
                          indent=2)
              if ns.json else
              f"DISARMED: the write credential is removed from the served file. The read-only token was not "
              f"put back ({removed}), so reads are refused too until a `disarm` puts a read-only token back "
              f"(`readonly_source`).")
        return EXIT_OK
    if verb != "arm":
        record("disarm", part=was, detail={"armed": False, **named})
        print(_json.dumps({"armed": False, "token_path": served_path, **named}, indent=2) if ns.json else
              "DISARMED: the served credential is the read-only token.")
        return EXIT_OK
    if ns.token_stdin:
        return _arm_with_the_token(ns, config, served_path, record)
    return _arm_with_a_ticket(ns, config, served_path, served_credential, TICKET_LIFETIME, record)


#: The longest write token that `arm --token-stdin` reads. A PVE token line is about 80 bytes.
TOKEN_STDIN_MAX = 4096


def _arm_with_the_token(ns: argparse.Namespace, product: Any, served_path: str, record: Any) -> int:
    """`arm --token-stdin`: serve the write token from stdin when its SHA-256 is the `arm_sha256` of the remote.

    The operator keeps the token elsewhere (for the LXC install, on the PVE host, for root only). The box holds only
    the digest until this verb serves the token, and `disarm` removes it again. This verb refuses each other token
    and writes no file."""
    import json as _json  # noqa: PLC0415
    named = {"product": product.product, "site": product.site, "remote": product.name}
    digest = (getattr(product, "arm_sha256", None) or "").strip()
    if not digest:
        _say("proximo-shell arm: the remote has no `arm_sha256`, so no token on stdin can arm it. "
             "Nothing was changed.")
        return EXIT_USAGE
    if sys.stdin.isatty():
        _say("proximo-shell arm: --token-stdin reads the write token from a file, never from typing: "
             "proximo-shell arm --token-stdin < <file>. Nothing was changed.")
        return EXIT_USAGE
    data = sys.stdin.buffer.read(TOKEN_STDIN_MAX + 1).strip()
    if len(data) > TOKEN_STDIN_MAX or not arm.digest_matches(data, digest):
        record("arm", part="token", outcome="refused",
               detail={"armed": False, "why": "not the write token of arm_sha256", **named})
        if ns.json:
            print(_json.dumps({"armed": False, "token_path": served_path, "why": "not the write token of arm_sha256",
                               **named}, indent=2))
        _say("proximo-shell arm: NOT ARMED: the token on stdin is not the write token of `arm_sha256`. "
             "Nothing was changed.")
        return EXIT_REFUSED
    kind, _ = credential.credential_from_bytes(data)
    if kind != "token":
        _say("proximo-shell arm: NOT ARMED: the data on stdin is not a token line. Nothing was changed.")
        return EXIT_REFUSED
    try:
        arm.serve(data, served_path)
    except OSError as e:
        _say(f"proximo-shell arm: the token could not be served: {safe_text(str(e))}")
        return EXIT_USAGE
    record("arm", part="token", detail={"armed": True, **named})
    print(_json.dumps({"armed": True, "token_path": served_path, **named}, indent=2) if ns.json
          else "ARMED: the write token is served until you disarm. Every mutation still plans first and is "
               "recorded. Put it back: proximo-shell disarm")
    return EXIT_OK


def _remote_flags(ap: argparse.ArgumentParser) -> None:
    """Add `--site` and `--remote`: the remote that a command runs on.

    The caller can leave out each one when the sites file has one possible value."""
    ap.add_argument("--site", default=None, help="the site, when the sites file has more than one")
    ap.add_argument("--remote", default=None,
                    help="the remote, when its site has more than one")


def _prompt_secret(label: str) -> str:
    """A silent prompt on the terminal of the operator. Only the tests patch this function."""
    import getpass  # noqa: PLC0415
    return getpass.getpass(label)


def _arm_with_a_ticket(ns: argparse.Namespace, product: Any, served_path: str, served_credential: Any, lifetime: int,
                       record: Any) -> int:
    import json as _json  # noqa: PLC0415
    from datetime import UTC, datetime  # noqa: PLC0415

    import httpx  # noqa: PLC0415

    from proximo.vendor.wire_error import wire_error  # noqa: PLC0415
    if not sys.stdin.isatty():
        _say("proximo-shell arm: run this from a terminal of your own: the password is typed at a silent prompt "
             "there and nowhere else (an agent's shell passthrough has no terminal and would keep it in its "
             "transcript). Nothing was changed.")
        return EXIT_USAGE
    user = ns.user
    for path in ([served_path, product.token_path or ""] if not user else []):
        # Take the user from the served file, then from the remote: the vendor knows that user already.
        # A token line is `user@realm!name=secret`. A line with no `!` names no user, and Proximo does not show it.
        kind, cred = served_credential(path) if path else ("unreadable", "")
        if kind == "token" and isinstance(cred, bytes):
            line = cred.decode("utf-8", errors="replace")
            user = line.split("!", 1)[0].strip() if "!" in line else None
        elif kind == "ticket" and isinstance(cred, dict):
            user = str(cred["user"])
        if user:
            break
    if not user or "@" not in user or "!" in user or not user.isprintable():
        _say("proximo-shell arm: say who logs in with --user user@realm (the served file names no user)")
        return EXIT_USAGE
    _say(f"logging in as {safe_text(user)} ({product.site}/{product.name}, {product.product})")
    try:
        # `arm.log_in` logs in, reads the answer with the one reader of a served file, and writes the file. It
        # never writes what that reader cannot read, so a bad ticket cannot replace the served file.
        issued = arm.log_in(product, user, _prompt_secret, served_path)
    except (EOFError, KeyboardInterrupt):
        _say("proximo-shell arm: no password given. Nothing was changed.")
        return EXIT_USAGE
    except httpx.HTTPStatusError as exc:
        status = wire_error(exc).get("status")
        why = (f"{status}: the vendor did not accept the login (a wrong password or second factor, or a user "
               f"with none)" if status == 401 else f"the vendor answered {status} to the login")
        record("arm", part="ticket", outcome="refused", detail={"armed": False, "user": user, "status": status})
        if ns.json:
            print(_json.dumps({"armed": False, "token_path": served_path, "status": status, "why": why}, indent=2))
        _say(f"proximo-shell arm: NOT ARMED: {why}. Nothing was changed.")
        return EXIT_REFUSED
    except (httpx.TransportError, ProximoError) as exc:
        record("arm", part="ticket", outcome="refused", detail={"armed": False, "user": user,
                                                                       "why": safe_text(str(exc), limit=RECEIPT_TEXT)})
        _say(f"proximo-shell arm: NOT ARMED: {safe_text(str(exc))}. Nothing was changed.")
        return EXIT_REFUSED
    except OSError as e:
        _say(f"proximo-shell arm: the ticket could not be served: {safe_text(str(e))}")
        return EXIT_USAGE
    until = datetime.fromtimestamp(issued + lifetime, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    record("arm", part="ticket", detail={"armed": True, "product": product.product, "site": product.site,
                                                "remote": product.name, "user": user,
                                                "box": product.base_url, "until": until})
    print(_json.dumps({"armed": True, "token_path": served_path, "user": user, "until": until}, indent=2) if ns.json
          else f"ARMED: a ticket for {user}, until {until} (the vendor's two hours). Every mutation still plans "
               "first and is recorded. Put it back sooner: proximo-shell disarm")
    return EXIT_OK


MEMORY_VERBS = ("learn", "where", "uses")


def memory_main(verb: str, argv: list[str]) -> int:
    """`proximo-shell learn | where <id or name> | uses <storage or bridge>`, each
    with `--site S` and `--remote N`. where and uses answer from the estate memory
    (`estate.memory`) with no vendor call, and say how old the answer is. `learn` reads the estate to fill the memory,
    and each of its reads goes through the engine and gets a ledger row. Each other read through the engine feeds the
    memory too.

    The names narrow the answer (`sites.named`):
    - no name: each remote of the estate.
    - a site alone: each remote of that site.

    When the names give one remote, the answer is its block. Else the answer is `blocks`, one for each
    remote. A block that cannot be answered says why in `error`. Each block has `site`, `remote` and
    `product`. Only PVE answers `uses`, so an answer for several remotes has no block for another product.

    Exit codes:
    - 0: answered, also with "not in memory".
    - 2: a refusal (Proximo cannot write a taint marker).
    - 3: the configuration of the caller or the box, for the one remote asked. Examples:
      - the memory is off, or its file is refused,
      - there is no remote, or the window is bad,
      - the memory has no shape for the product, or the product does not answer `uses`."""
    import sqlite3  # noqa: PLC0415

    from proximo.estate import memory  # noqa: PLC0415 -- only these verbs need them
    from proximo.operator import sites

    ap = _Parser(prog=f"proximo-shell {verb}", description=(memory_main.__doc__ or "").split("\n")[0])
    if verb == "where":
        ap.add_argument("words", nargs="+", help=(
            "the vendor's id or exact name, alone or after one of the type words of that product "
            "(on pve: qemu|lxc|node|storage|pool|bridge|backup, as in lxc 105)"))
    elif verb == "uses":
        ap.add_argument("thing", help="a storage id or a bridge name")
    _remote_flags(ap)
    try:
        ns = ap.parse(argv)
    except SystemExit as e:
        return EXIT_OK if e.code == 0 else EXIT_USAGE
    try:
        # Check the configuration of the caller first: it is a 3, never a refusal.
        pairs = sites.named(ns.site, ns.remote)
        ledger = LedgerConfig.from_environment().ledger_log_path
    except (ProximoError, RuntimeError) as e:
        _say(f"unconfigured: {safe_text(str(e), paths=True)}")
        return EXIT_USAGE
    one = len(pairs) == 1
    blocks: list[dict[str, Any]] = []
    for site, name in pairs:
        block: dict[str, Any] = {"site": site, "remote": name}
        try:
            # A fault in the configuration of a remote is never a refusal. It is a 3 when one remote
            # was asked, and a block that says so when the answer is for several.
            config = sites.remote(site, name)
            block["product"] = product = config.product
            s = memory.shape(product)
            if s is None:
                raise memory.Unusable(f"the estate memory has no shape for {product}")
            if verb == "uses" and s.uses_list is None and not one:
                continue                      # only PVE answers `uses`: a block for another product says nothing
            named = (site, name)
            if verb == "learn":
                out = engine.learn(product, config=config)
            elif verb == "where":
                out = memory.where(ledger, product, config.base_url, " ".join(ns.words), named=named)
            else:
                out = memory.uses(ledger, product, config.base_url, ns.thing, named=named)
        except memory.Unusable as e:
            if one:
                _say(f"unconfigured: {safe_text(str(e), paths=True)}")
                return EXIT_USAGE
            blocks.append({**block, "error": safe_text(str(e), paths=True)})
            continue
        except UnicodeEncodeError as e:       # the words of the caller hold a byte that is not UTF-8
            return _say_unencodable(e)
        except ProximoError as e:
            if "product" not in block:        # the remote could not be built: its configuration
                if one:
                    _say(f"unconfigured: {safe_text(str(e), paths=True)}")
                    return EXIT_USAGE
                blocks.append({**block, "error": safe_text(str(e), paths=True)})
                continue
            _say(f"refused: {e}")             # a refusal: the taint marker cannot be written
            return EXIT_REFUSED
        except (OSError, sqlite3.Error) as e:
            why = f"the estate memory could not be read ({safe_exception_text(e, paths=True)})"
            if one:
                _say(f"unconfigured: {why}")
                return EXIT_USAGE
            blocks.append({**block, "error": why})
            continue
        blocks.append({**block, **out})
    print(json.dumps(blocks[0] if one else {"blocks": blocks}, indent=2, sort_keys=True, default=str))
    return EXIT_OK


def _greet(mutates: bool) -> bool:
    """Write a changed reach grant to the ledger before a call that can mutate (`reach.greet`).

    A read, a plan and a verb that only prints do not: this door has no start, and they write nothing to the estate."""
    return not mutates or reach.greet("proximo-shell", DOOR)


def _fingerprinted(value: Any, path: str = "") -> list[str]:
    """The names of the arguments that the ledger keeps only as a fingerprint (a secret), at any depth."""
    if isinstance(value, str):
        return [path or "?"] if value.startswith("[redacted sha256:") else []
    items = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
    return [n for k, v in items for n in _fingerprinted(v, f"{path}.{k}" if path else str(k))]


def consent_show(argv: list[str]) -> int:
    """`proximo-shell consent show <consent_id>`: show what a refused mutation proposed.

    It prints each argument whole, as typed JSON, from the ledger row that the refusal wrote. A secret stays a
    fingerprint (secrets.toml says which). Only the operator reads this view, so it cuts nothing. It shows as an
    escape each character that can reorder or hide text on a terminal (bidi marks, zero-width and control
    characters).

    A process with the same uid can write the ledger, so the verb prints a row only when all of this is true:
    - The row is the only proposal for its id. The same proposal written two times is one.
    - The stored proposal, with its fingerprints, gives the same `binding` (`gates.consent_binding`).
    - With no fingerprint in the row, the shown values, the box and the net give the same id.
    - The keyed chain of the ledger verifies (to `PROXIMO_LEDGER_EXPECTED_HEAD` when that is set). The chain finds
      a row that someone rewrote together with its binding.

    When one check fails, the verb exits 2 and prints no argument."""
    from proximo.core import gates  # noqa: PLC0415
    from proximo.core.ledger import (  # noqa: PLC0415
        LedgerConfig,
        action_of,
        ledger_key,
        parse_lines,
        read_log,
        verify_lines,
    )
    if len(argv) != 1 or not argv[0].strip():
        _say("usage: proximo-shell consent show <consent_id>")
        return EXIT_USAGE
    want = argv[0].strip().lower()
    config = LedgerConfig.from_environment()

    def refuse(why: str) -> int:
        _say(f"refused: {echo.plain(why)}")
        return EXIT_REFUSED
    try:
        lines = read_log(config.ledger_log_path)
    except ProximoError as exc:
        return refuse(str(exc))
    rows = [e for e in parse_lines(lines)
            if action_of(e) == "refuse" and isinstance((e.get("detail") or {}).get("proposed"), dict)
            and str(e["detail"]["proposed"].get("consent_id", "")).startswith(want)]
    if not rows or len(want) < 8:
        return refuse(f"no refused call carries consent id {echo.said(want)} (at least 8 characters)")
    ids = {str(e["detail"]["proposed"].get("consent_id")) for e in rows}
    if len(ids) > 1:
        return refuse(f"{echo.said(want)} is the start of {len(ids)} consent ids; give more of it")
    proposals = {json.dumps(e["detail"]["proposed"], sort_keys=True, default=str) for e in rows}
    if len(proposals) > 1:
        return refuse(f"more than one different proposal carries consent id {next(iter(ids))[:12]}: "
                      "a forged ledger row; nothing is shown")
    row = rows[-1]
    p = row["detail"]["proposed"]
    cid = str(p.get("consent_id"))
    # A row can hold a proposal with the names `plane`, `published` and `called`: read it by those names. The binding
    # is a hash of the proposal as the row holds it, so check the binding on `p`, not on `named`.
    named = {**p, **{new: p[old] for old, new in (("plane", "product"), ("published", "published_path"),
                                                  ("called", "path")) if old in p and new not in p}}
    need = ("product", "method", "published_path", "path", "args", "box", "binding")
    if any(k not in named for k in need) or not isinstance(p["args"], dict):
        return refuse(f"the row for consent id {cid[:12]} is not a whole proposal: a forged ledger row")
    if p["binding"] != gates.consent_binding(p):
        return refuse(f"the row does not reproduce the binding of consent id {cid[:12]}: a forged ledger row")
    held = _fingerprinted(p["args"])
    recomputed = gates.consent_id(named["product"], p["method"], named["published_path"], named["path"],
                                  p["args"], p["box"],
                                  net=str(p.get("net") or ""))
    if not held and recomputed != cid:
        return refuse(f"the row does not reproduce consent id {cid[:12]}: a forged ledger row")
    chain = verify_lines(lines, ledger_key(config), pinned_row=os.environ.get("PROXIMO_LEDGER_EXPECTED_HEAD") or None)
    if not chain.ok:
        return refuse(f"the ledger chain does not verify (row {chain.broken_at}: {chain.reason}); "
                      "a proposal on it proves nothing, so nothing is shown")
    shown = {"consent_id": cid, "at": row.get("ts"), "method": p["method"], "path": named["path"],
             "published_path": named["published_path"], "product": named["product"], "box": p["box"],
             **({"net": p["net"]} if p.get("net") else {}),
             "args": p["args"], "fingerprinted": held, "reproduces_id": not held and recomputed == cid,
             "binding_verified": True, "reason": (row.get("detail") or {}).get("reason")}
    print(json.dumps(echo.plain_deep(shown), indent=2, ensure_ascii=False))
    return EXIT_OK


#: Each verb of the shell door, with what it does. The help of the door prints this list, and
#: `tests/doors/test_the_shell_door_says_its_verbs.py` holds the list to `main` and to the man page.
VERBS = (
    ("doctor", "check the configuration, each remote and the ledger; it only reads"),
    ("mint <product>", "print the steps that make a least-privilege token; it runs nothing"),
    ("arm", "permit changes on one remote, with a login or a write token"),
    ("disarm", "put the read-only token back"),
    ("find <words>", "the published paths that match the words"),
    ("ledger verify | entries", "check the chain of the ledger, or read its newest rows"),
    ("consent show <consent_id>", "what a refused change proposed, each argument whole"),
    ("learn", "fill the estate memory from Proxmox"),
    ("where <id or name>", "where a thing is, from the estate memory"),
    ("uses <storage or bridge>", "the guests with a disk or a NIC on it"),
    ("instructions", "the instructions of the operator, as a door serves them"),
    ("runbook list | show <name>", "the runbooks of the operator, as a door serves them"),
    ("undo <undo.id> [--confirm]", "put a captured record back"),
)

#: The usage line of each verb that parses its arguments by hand. `<verb> --help` prints it and exits 0.
_VERB_USAGE = {
    "doctor": "usage: proximo-shell doctor",
    "consent": "usage: proximo-shell consent show <consent_id>",
    "instructions": "usage: proximo-shell instructions | runbook list | runbook show <name>",
    "runbook": "usage: proximo-shell instructions | runbook list | runbook show <name>",
    "ledger": _LEDGER_USAGE,
    "find": _FIND_USAGE,
    "undo": "usage: proximo-shell undo <undo.id> [--confirm] [--wait WAIT] [--site SITE] [--remote REMOTE]",
}


def _verbs_help() -> str:
    """The list of the verbs for the help of the door, one verb on each line."""
    width = max(len(verb) for verb, _ in VERBS)
    lines = [f"  proximo-shell {verb.ljust(width)}  {does}" for verb, does in VERBS]
    return "\n".join(["the verbs (`proximo-shell <verb> --help` gives the usage of one):", *lines])


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["--version"]:                       # print the version and exit 0, before any config is read
        print(version_line("proximo-shell"))
        return EXIT_OK
    if argv[:1] == ["help"]:                            # the word, for a person who types it in place of the flag
        argv = ["--help"]
    if argv[:1] and argv[0] in _VERB_USAGE and not {"-h", "--help"}.isdisjoint(argv[1:]):
        print(_VERB_USAGE[argv[0]])
        return EXIT_OK
    principal.set_serving_door(DOOR)                    # a row of this door names this door
    settings.load(announce=False, prog="proximo-shell")   # the operator's file. No announce: scripts read stderr
    for line in settings.not_read_said():                     # name a cap setting that is set but that Proximo ignores
        _say(f"proximo-shell: {line}")
    # These verbs run while a retired switch is set: disarm removes write authority, doctor names the switch, and
    # mint only prints. Arm and each call refuse while such a switch is set.
    if argv[:1] == ["mint"]:
        return mint_main(argv[1:])
    if argv[:1] == ["doctor"]:
        return doctor_main(argv[1:])
    if argv[:1] == ["disarm"]:
        return arm_main("disarm", argv[1:])
    if argv[:2] == ["consent", "show"]:
        return consent_show(argv[2:])
    if argv[:1] in (["instructions"], ["runbook"]):
        return words_main(argv)
    from proximo.doors.start import refuse_surfaces  # noqa: PLC0415
    if refuse_surfaces("proximo-shell"):                   # a retired switch is set: say so and run nothing
        return EXIT_USAGE
    if argv[:1] == ["ledger"]:                            # after the retired-switch refusal, like any call
        return ledger_main(argv[1:])
    if argv[:1] == ["find"]:
        return find_main(argv[1:])
    if argv[:1] == ["arm"] or argv[:1] and argv[0] in MEMORY_VERBS:
        return arm_main("arm", argv[1:]) if argv[0] == "arm" else memory_main(argv[0], argv[1:])
    ap = _Parser(prog="proximo-shell", description=(__doc__ or "").split("\n")[0],
                                 epilog=_verbs_help() + "\n" + BANNER,
                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("method", help="GET, POST, PUT, DELETE, or `undo` (then path is a capture's id)")
    ap.add_argument("path", help="API path, concrete or templated; with `undo`, the id a call returned under undo.id")
    ap.add_argument("args", nargs="*", help="k=v parameters published by the vendor")
    ap.add_argument("--plan", action="store_true",
                    help="show the governed decision, the published schema and the target as it "
                         "stands (governed reads, receipted); mutate nothing")
    ap.add_argument("--confirm", action="store_true",
                    help="run a mutation. Without it a POST, PUT, DELETE or `undo` prints its plan and "
                         "mutates nothing, as on every other door; a read needs no flag")
    ap.add_argument("--fields", default=None,
                    help="a read's rows are the vendor's, whole, by default; 'a,b' for exactly those keys; "
                         "on a plan, the parameters to show in full ('a,b' or 'all')")
    ap.add_argument("--wait", default=None, type=int,
                    help="seconds (0..600) to poll a task-backed mutation to its end, default 60; "
                         "0 submits only. On a read, allowed on a .../tasks/{upid}/status path")
    ap.add_argument("--since", default=None,
                    help="a read only: what was added, gone and changed over 30m/24h/7d, from the "
                         "snapshots this door kept, no vendor call (a cron job of reads keeps them)")
    ap.add_argument("--diagnose", action="store_true",
                    help="a GET of a node or guest path alone: its health reads (status, storage, "
                         "failed tasks; a guest's status; the container's or the host's fixed shell "
                         "battery when its lane is opted in) through the engine, each receipted, with "
                         "advisory flags; a closed lane is named in the answer, never read as healthy")
    _remote_flags(ap)
    # argparse exits 2 for a usage error, and 2 is `EXIT_REFUSED`. Map it to `EXIT_USAGE`, so that 2 always means
    # a refusal to a script. `mint`, `arm` and `disarm` do the same at their own parse.
    try:
        ns = ap.parse(argv)
    except SystemExit as e:
        return EXIT_OK if e.code == 0 else EXIT_USAGE

    return _run(ns)


def _asked_for(out: dict[str, Any]) -> dict[str, Any]:
    """The plan as this door gives it. When the core counts parameters that it does not show, add how the shell asks
    for them."""
    more = out.get("parameters_more")
    return {**out, "next": f"{more} more: --fields a,b or --fields all"} if isinstance(more, int) else out


def _print_vendor_facts(facts: dict[str, Any] | None) -> None:
    """Print the reason of the vendor for a script: `code` and the facts, as one line of JSON on stdout.

    It prints nothing when the error has no facts."""
    if facts is not None:
        print(json.dumps({"code": unwritable.code_of(facts), **facts}, separators=(",", ":"), sort_keys=True))


def _say_vendor_refused(e: httpx.HTTPStatusError) -> int:
    """Say that the vendor answered with an error status (403, 500), and return 4.

    A script must be able to tell a refusal of Proxmox from a refusal of Proximo. The reason of the vendor goes to
    stderr whole, redacted and escaped. Its facts (`wire.vendor_said`) go to stdout as one line of JSON."""
    said = wire.vendor_words(e) or wire.login_words(e)    # a refused login: its status, never its body
    _say(f"vendor: {said}" if said else f"vendor: HTTP {e.response.status_code}: {safe_exception_text(e)}")
    _print_vendor_facts(wire.vendor_said(e))
    return EXIT_VENDOR


def _say_vendor_unreached(e: httpx.TransportError) -> int:
    """"unreachable" only when nothing was sent. For a read that was sent and not answered, it says so.

    A mutation that was sent never comes here (`unwritable.unknown`)."""
    sent = change.delivery_of(e) != "never-sent"
    _say(f"vendor: {'no answer to the read' if sent else 'unreachable'}: {safe_exception_text(e)}")
    return EXIT_VENDOR


def _say_refused(e: ProximoError) -> int:
    """Say a `ProximoError` and return its exit code:

    - 2: a refusal of Proximo.
    - 2: a refusal that an error status of the vendor caused (`unwritable.VendorError`). The reason of the vendor
      goes to stdout as facts.
    - 4: that same case, when the status answered the request of the call itself (`wire_sent`).
    - 4: an answer of the vendor that cannot be read (`wire.AnswerUnread`). A read changed nothing. A mutation with
      an unread answer ran, and never comes here.
    - 6: a confirmed call that was sent and got no status back (`unwritable.unknown`). Its facts go to stdout, as
      for a call that ran."""
    if isinstance(e, wire.AnswerUnread):
        _say(f"vendor: {e}")
        return EXIT_VENDOR
    # A tool words an error of the vendor, the wire or the remote for a door, and keeps the error as its
    # cause. The shell has its own words and its own exit code for each.
    cause = e.__cause__
    # the shell words these two itself
    if e.rows_not_written and isinstance(e, tools.WireFailure | tools.UnusableRemote):
        _say(f"proximo-shell: {ledger_row.absent_words(e.rows_not_written)}")
    if isinstance(e, tools.WireFailure) and isinstance(cause, httpx.HTTPStatusError):
        return _say_vendor_refused(cause)
    if isinstance(e, tools.WireFailure) and isinstance(cause, httpx.TransportError):
        return _say_vendor_unreached(cause)
    if isinstance(e, tools.UnusableRemote) and isinstance(cause, RuntimeError):
        return _say_unconfigured(cause)
    shape = getattr(e, "shape", None)
    if isinstance(shape, dict) and shape.get("ran") is False:   # a refusal that the vendor's error status caused
        _print_vendor_facts(shape)
        if getattr(e, "wire_sent", False):     # the status answered the request of the call: a vendor error, 4
            _say(f"vendor: {e}")
            return EXIT_VENDOR
    if isinstance(shape, dict) and shape.get("ran") is None:
        _say(f"proximo-shell: {e}")
        print(json.dumps({"code": unwritable.code_of(shape), **shape}, separators=(",", ":"), sort_keys=True))
        return EXIT_UNFINISHED
    # a mistake of the caller: a name that Proxmox does not publish, or a command that the ssh lane cannot run
    if isinstance(e, arguments.ArgumentRefused):
        _say(f"usage: {e}")
        return EXIT_USAGE
    _say(f"refused: {e}")
    return EXIT_REFUSED


def _refused_plan(out: dict[str, Any]) -> int:
    """The exit code of a refused plan: 3 for a mistake of the caller in an argument, else 2.

    The `refusal` kind of the plan tells which, never its sentence, as on a call."""
    if out.get("refusal") in (arguments.ARGUMENT_NAME, arguments.ARGUMENT_VALUE):
        _say(f"usage: {out['reason']}")
        return EXIT_USAGE
    return EXIT_REFUSED


def _named(tool: str, ns: argparse.Namespace, estate: sites.Estate) -> dict[str, Any]:
    """`--site` and `--remote` as arguments of a tool.

    A tool takes a name only when the sites file gives a choice. The shell also accepts a flag that names the one
    possible value: `_run` checks it (`sites.remote`), and it is not sent."""
    takes = {arg.name for t in tools.TOOLS if t.name == tool for arg in t.arguments(estate)}
    given = {"site": ns.site, "remote": ns.remote}
    return {name: value for name, value in given.items() if value is not None and name in takes}


def _row_of(config: wire.Remote, method: str, path: str) -> Row | None:
    """The published row that `path` names, for the rules of the shell (a repeated parameter, the exit code of a lane
    command). None when the path is words: the tools find the path. A path that Proxmox does not publish is refused
    here, and the refusal gets its row, as on each other door."""
    slashed = path if path.startswith("/") else engine.slashed(config.product, method, path)
    return None if slashed is None else engine.resolve(config.product, method, slashed, config=config)


def _serve_tool(tool: str, ns: argparse.Namespace, estate: sites.Estate, **arguments: Any) -> Any:
    """Run one tool (`tools.run`) on the remote that the flags name, and print its answer.

    Return the answer, because the exit code comes from it. This is also true when a call ran and no door can
    write its answer. Then the sentence goes to stderr, and `code` and the facts go to stdout as one line of
    JSON."""
    try:
        out = tools.run(tool, {**_named(tool, ns, estate), **arguments}, estate=estate)
    except unwritable.AnswerUnwritable as said:
        if said.shape is None or said.answer is None:    # a refusal, or a call whose end is unknown
            raise
        _say(f"proximo-shell: {said}")
        print(json.dumps({"code": unwritable.code_of(said.shape), **said.shape}, separators=(",", ":"),
                         sort_keys=True))
        return said.answer
    _print_answer(_asked_for(out))
    return out


def _wait_of(ns: argparse.Namespace) -> dict[str, int]:
    """`--wait` as an argument of a tool. Without the flag, there is no argument."""
    return {} if ns.wait is None else {"wait": ns.wait}


def _diagnose(ns: argparse.Namespace, estate: sites.Estate) -> int:
    """`--diagnose`: a flag of a read, as --since is. It takes the path alone."""
    if ns.method.upper() != "GET":
        _say("usage: diagnose is a read: give GET and the subject's path")
        return EXIT_USAGE
    if ns.args or ns.plan or ns.fields is not None or ns.since is not None or ns.wait is not None:
        _say("usage: diagnose takes the path alone: no k=v, --plan, --fields, --since or --wait")
        return EXIT_USAGE
    _serve_tool("proximo_read", ns, estate, path=ns.path, diagnose=True)
    return EXIT_OK


def _undo(ns: argparse.Namespace, estate: sites.Estate, run: bool) -> int:
    """`undo`: plan the restore, or run it with --confirm. The path argument is the undo id."""
    if ns.args:
        raise ProximoError("undo takes no arguments: the capture is the argument; drop k=v")
    out = _serve_tool("proximo_call", ns, estate, method="undo", path=ns.path, confirm=run, **_wait_of(ns))
    if not out.get("allowed", True):
        return EXIT_REFUSED
    ended = exit_of(out, ns.wait) if run else EXIT_OK   # for a restore that ran: the end of its write
    if ended != EXIT_OK:
        return ended
    return EXIT_OK if run or ns.plan or out.get("status") != "plan" else _say_not_run()


def _plan(ns: argparse.Namespace, estate: sites.Estate, args: dict[str, Any]) -> int:
    """Plan a call. Nothing changes. `--fields` names the parameters to show in full."""
    fields = {} if ns.fields is None else {"fields": ns.fields}
    out = _serve_tool("proximo_plan", ns, estate, method=ns.method.upper(), path=ns.path, args=args, **fields)
    if "allowed" not in out:      # the words match more than one path: the answer lists the paths to pick from
        if ns.plan:
            return EXIT_OK
        _say("proximo-shell: not run: the words match more than one path; give one /path")
        return EXIT_USAGE
    if not out["allowed"]:
        return _refused_plan(out)
    return EXIT_OK if ns.plan else _say_not_run(words=not ns.path.startswith("/"))


def _read(ns: argparse.Namespace, estate: sites.Estate, args: dict[str, Any]) -> int:
    """Run a read. It exits 0 whatever it finds, except a read that waits for a task (`exit_of`)."""
    asked = {name: value for name, value in (("fields", ns.fields), ("since", ns.since)) if value is not None}
    out = _serve_tool("proximo_read", ns, estate, path=ns.path, args=args, **asked, **_wait_of(ns))
    return exit_of(out, ns.wait)


def _call(ns: argparse.Namespace, estate: sites.Estate, args: dict[str, Any], row: Row | None) -> int:
    """Run a confirmed mutation. `--since` is only for a read, and `_run` refuses `--fields`."""
    if ns.since is not None:
        named = row.method_and_path if row is not None else echo.said(ns.path)
        raise ProximoError(f"{named} mutates; since= is a question about what a read saw")
    out = _serve_tool("proximo_call", ns, estate, method=ns.method.upper(), path=ns.path, args=args, confirm=True,
                  **_wait_of(ns))
    return exit_of(out, ns.wait, command=row is not None and row.wire == "ssh")


def _dispatch(ns: argparse.Namespace, config: wire.Remote, estate: sites.Estate, run: bool) -> int:
    """Run one shell call as one tool call, as each other door does.

    A read is `proximo_read`, a plan is `proximo_plan`, and a confirmed mutation or an undo is `proximo_call`."""
    if ns.diagnose:
        return _diagnose(ns, estate)
    if ns.method.lower() == "undo":
        return _undo(ns, estate, run)
    args = parse_args(ns.args)
    reads = ns.method.upper() == "GET"
    row = _row_of(config, ns.method.upper(), ns.path)
    if row is not None:
        check_repeats(row, args)
    elif any(isinstance(value, list) for value in args.values()):
        raise ValueError("a parameter is given more than once: give the /path and not words, so that the "
                         "parameter can be checked")
    # Plan by default, as on each other door: a mutation runs only with --confirm.
    if ns.plan or (not reads and not run):
        return _plan(ns, estate, args)
    return _read(ns, estate, args) if reads else _call(ns, estate, args, row)


def _run(ns: argparse.Namespace) -> int:
    """Run the line that `main` parsed."""
    try:
        # Find the remote before any gate. A fault here is the configuration of the caller (3), never a
        # refusal (2): an unknown or missing name, or an unreadable sites file.
        config = sites.remote(ns.site, ns.remote)
        estate = sites.estate()
    except ProximoError as e:
        _say(f"unconfigured: {e}")
        return EXIT_USAGE
    try:        # before any write or send: each name and value of the call must encode as UTF-8
        for text in (ns.path, *ns.args, ns.fields, ns.since):
            if isinstance(text, str):
                text.encode("utf-8")
    except UnicodeEncodeError as e:
        return _say_unencodable(e)
    # --plan wins over --confirm in each place: a line that asks for the plan changes nothing.
    run = ns.confirm and not ns.plan
    mutates = ns.method.upper() != "GET" and run and not ns.diagnose
    if mutates and ns.fields is not None and ns.method.lower() != "undo":
        # `proximo_call` takes no `fields`. Say it before the reach grant: this line asks nothing of the ledger.
        _say("usage: --fields is for a read or a plan: a confirmed call gives its whole answer")
        return EXIT_USAGE
    if not _greet(mutates):   # a plan writes no reach grant
        return EXIT_USAGE
    try:
        return _dispatch(ns, config, estate, run)
    except tools.ToolRefusal as e:      # the arguments are not what the tool takes: the caller's own (3)
        _say(f"usage: {e}")
        return EXIT_USAGE
    except ProximoError as e:
        return _say_refused(e)
    except RuntimeError as e:
        return _say_unconfigured(e)
    except httpx.HTTPStatusError as e:
        return _say_vendor_refused(e)
    except httpx.TransportError as e:
        return _say_vendor_unreached(e)
    except UnicodeEncodeError as e:
        return _say_unencodable(e)
    except (KeyError, ValueError, OSError) as e:
        _say(f"usage: {e}")
        return EXIT_USAGE


if __name__ == "__main__":
    raise SystemExit(main())
