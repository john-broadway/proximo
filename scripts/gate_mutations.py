#!/usr/bin/env python3
"""The gate round: neuter each gate, one at a time, and let the suite catch it.

A test must go red for every gate, and this harness proves it. A gate is a line of `src/proximo/`
where Proximo refuses, spends or records. Each mutation below turns one of them
off (an `if False:`, a `None` in the refusal tuple, a dropped record). The suite then runs with `-x`. It is
each test file under tests/ but one, listed in CORE, without the tests that read the clock.
With `--first LOG`, the test file that killed a mutation in an earlier round runs first. For a
mutation with no such file, the tests of the same part of the code run first. The whole suite runs only if
those stay green, so a SURVIVED always comes from the whole suite. KILLED means a test went red. SURVIVED
means the neutered gate passed every test of the round. Nothing holds that gate until a test drives it. The
round stops if a restore does not hash back.

Bytes, never git: each file is copied aside and copied back, and a sha256 compare checks the restore. A
run that dies mid-mutation is put back by hand from the `.bak` beside the log. The working tree is never
asked to `checkout` anything, because that destroys uncommitted work.

    uv run python scripts/gate_mutations.py [--out DIR] [--first LOG ...] [--workers N] [NAME ...]

`tests/repository/test_every_gate_mutation_finds_its_target_once.py` holds every target string to exactly one site. So a
refactor that moves a gate turns that test red instead of this round printing SKIP.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

ROOT = pathlib.Path(__file__).resolve().parent.parent
E = "src/proximo/core/engine.py"
EN = "src/proximo/core/envelope.py"
GV = "src/proximo/core/governance.py"
CG = "src/proximo/core/change.py"
KP = "src/proximo/core/kept.py"
PL = "src/proximo/core/planner.py"
PR = "src/proximo/core/published_rule.py"
AG = "src/proximo/core/arguments.py"
L = "src/proximo/core/ledger.py"
SP = "src/proximo/core/gates.py"
SN = "src/proximo/core/safety_net.py"
LR = "src/proximo/core/ledger_row.py"
AT = "src/proximo/vendor/api_tree.py"
DG = "src/proximo/core/diagnose.py"
AR = "src/proximo/vendor/arm.py"
LO = "src/proximo/core/ledger_open.py"
MC = "src/proximo/core/tools.py"
PM = "src/proximo/doors/perimeter.py"
ST = "src/proximo/doors/start.py"
WF = "src/proximo/operator/text_file.py"
HF = "src/proximo/operator/held_files.py"
CL = "src/proximo/doors/shell.py"

#: (name, file, the gate as written, the gate neutered)
M = [
    ('M01-ARM', GV,
     '    if not state.armed:\n        return Verdict(',
     '    if False:\n        return Verdict('),
    ('M03-GATED', GV,
     '            return Verdict(False, f"{row.method_and_path} is gated: {row.gate}", None)',
     '            pass'),
    ('M04-HELD', GV,
     '    if row.held:\n',
     '    if False:\n'),
    ('M04B-HELD-GET', GV,                          # a held GET passes as a read (PBS publishes a GET that destroys)
     '    if row.held:\n',
     '    if row.held and row.access != READ:\n'),
    ('M05-CROSSPRODUCT', GV,
     '    if getattr(config, "product", row.product) != row.product:',
     '    if False:'),
    ('M06-CONTAIN', GV,
     '        gates.contain_refusal(),\n',
     '        None,\n'),
    ('M07-RETIRED', GV,
     '        settings.retired_refusal(),\n',
     '        None,\n'),
    ('M08-FORBID', GV,
     '        gates.forbid_refusal(row.product, row.method, called, args,\n                            '
     ' extra=config.forbid),',
     '        None,'),
    ('M09-TAINT-FORBID', GV,
     '        gates.taint_refusal(ledger_dir, row.product, row.method, called, args),',
     '        None,'),
    ('M10-TAINT-CONSENT', GV,
     '        None if consent_covered else gates.taint_consent_refusal(ledger_dir),',
     '        None,'),
    ('M11-CONSENT-CHECK', GV,
     '        None if consent_covered else gates.consent_refusal(cid, ledger_dir or "."),',
     '        None,'),
    ('M12-CONSENT-SPEND', CG,
     '    refusal = spent if isinstance(spent, Refusal) else None',
     '    refusal = None'),
    ('M13-RATE', CG,
     '        refusal = gates.reserve_rate(base_url, ledger_dir, cap=cap, count=count, stamp=stamp)\n',
     '        refusal = None\n'),
    ('M56-RATE-TWO-SLOTS', SN,
     '    return 2 if view is not None and view.get("take") and view.get("snap") else 1',
     '    return 1'),
    ('M57-RATE-PREPAID', CG,
     '    if refusal is None and not rate_prepaid:',
     '    if refusal is None:'),
    ('M14-TAINT-MARK', GV,
     '    if judging or not (row.untrusted and gates.taint_tracking_on()):\n        return',
     '    if True:\n        return'),
    ('M55-JUDGING-READ-MARKS', GV,
     '    if judging or not (row.untrusted and gates.taint_tracking_on()):\n        return',
     '    if not (row.untrusted and gates.taint_tracking_on()):\n        return'),
    ('M15-PROVE-CHAIN', L,
     '        if entry.get("prev_hash") != prev:\n            return LedgerVerification(False, count, lineno,\n'
     '                                      "prev_hash mismatch (entry inserted, removed, or reordered)")',
     '        if False:\n            return LedgerVerification(False, count, lineno,\n'
     '                                      "prev_hash mismatch (entry inserted, removed, or reordered)")'),
    ('M32-PROVE-CHAIN-ARCHIVE', L,
     '        if entry.get("prev_hash") != prev:\n            return LedgerVerification(False, count, lineno,\n'
     '                                      "prev_hash mismatch (entry inserted, removed, or reordered)",',
     '        if False:\n            return LedgerVerification(False, count, lineno,\n'
     '                                      "prev_hash mismatch (entry inserted, removed, or reordered)",'),
    ('M24-PROVE-KEYED', L,
     '            if entry_alg != _KEY_ALG:',
     '            if False:'),
    ('M25-PROVE-HASH', L,
     '        if not hmac.compare_digest(expected, found_hash):',
     '        if False:'),
    ('M26-PROVE-HEAD', L,
     '    if expected_head is not None and prev != expected_head:',
     '    if False:'),
    ('M16-WITHHOLD', EN,
     '    if rule == NO_RULE:\n        return data, []',
     '    if True:\n        return data, []'),
    ('M17-PLACEHOLDERS', E,
     '    if arguments.placeholders(call.path):\n',
     '    if False:\n'),
    ('M18-CHECK-ARGS', GV,
     '        arguments.check_args(row, args)\n    except ProximoError as exc:\n        return exc',
     '        pass\n    except ProximoError as exc:\n        return exc'),
    ('M19-UNDO-BEFORE', CG,
     '        undo = _take_undo_before(call, intent, verdict.consent_id, view, nested, before, execute)\n',
     '        undo = {"state": "off"}\n'),
    ('M20-EXECUTING-ROW', CG,
     '    call.write("execute", EXECUTING, preview, required=True)\n',
     '    pass\n'),
    ('M21-REFUSE-RECEIPT', E,
     '        call.refuse(verdict.reason, cast(str, verdict.needs), {**verdict.detail, **proposed})\n',
     '        raise ProximoError(verdict.reason)\n'),
    ('M22-SPELLING', GV,
     '    if path is not None:\n        path_check.reject_malformed(path, allow_placeholders=True)',
     '    if False:\n        path_check.reject_malformed(path, allow_placeholders=True)'),
    ('M23-EXCLUDED', GV,
     '    if row.excluded:\n',
     '    if False:\n'),
    ('M27-CONSENT-OWNER', SP,
     '    if st.st_uid == _euid():\n',
     '    if False:\n'),
    ('M28-CONSENT-ONCE', SP,
     '                     os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)',
     '                     os.O_CREAT | os.O_WRONLY | os.O_NOFOLLOW, 0o600)'),
    ('M29-CONSENT-RECEIPT', CG,
     '                        **({"advisory": True} if spent.advisory else {})}, required=True)\n',
     '                        **({"advisory": True} if spent.advisory else {})}, required=False)\n'),
    ('M30-CONSENT-UNSPEND', CG,
     '            gates.unspend(spent)\n',
     '            pass\n'),
    ('M31-CONSENT-RETIRE-JUDGED', SP,
     '        if (st.st_ino, st.st_mtime_ns) == (spend.inode, spend.mtime_ns):\n',
     '        if True:\n'),
    ('M34-CONSENT-SAME-USER-OPT-IN', SP,
     '        if os.environ.get(SAME_USER_ENV) != "advisory":\n',
     '        if False:\n'),
    ('M35-CONSENT-ADVISORY-RECEIPT', SP,
     'advisory=state == "advisory")',
     'advisory=False)'),
    ('M36-CONSENT-SAME-USER-VALUE', SP,
     '    if not settings.is_set(SAME_USER_ENV) or value == "advisory":   # blank is unset: inert\n',
     '    if True:\n'),
    ('M33-CONSENT-ONE-STAT', SP,
     '    try:\n        os.makedirs(os.path.join(spent_dir, SPENT_DIR)',
     '    try:\n        st = os.lstat(grant_path(cid) or "")\n        os.makedirs(os.path.join(spent_dir, SPENT_DIR)'),
    # PLAN's notes (notes.toml): the plan shows them, the receipt keeps them, the loader holds them
    ('M37-NOTE-PLAN', PL,
     '    if held := governance.notes_held(row, args):\n        out["notes"] = held',
     '    if False:\n        out["notes"] = held'),
    ('M38-NOTE-RECEIPT', CG,
     '               **({"notes": [n["says"] for n in held]} if held else {}),\n',
     ''),
    ('M39-NOTE-NOT-GIVEN', GV,
     '                and not any(arguments._given(row, k, args) is True for k in n["not_given"]))]',
     '                and True)]'),
    ('M40-NOTE-GIVEN', GV,
     'or (not any(arguments._given(row, k, args) is False for k in n["given"])',
     'or (True'),
    ('M41-NOTE-BOOL-WORD', AG,
     '    return True if lowered in TRUE_WORDS else False if lowered in FALSE_WORDS else None',
     '    return True if lowered in TRUE_WORDS else None'),
    ('M43-NOTE-BOOLEAN-KIND', AG,
     '        return not (isinstance(value, str) and not value.strip())    # a value is given unless blank',
     '        return None'),
    ('M44-NOTE-STRIP', AG,
     '    lowered = value.strip().lower()\n    return True if',
     '    lowered = value.lower()\n    return True if'),
    ('M45-NOTE-EACH-GIVEN', GV,
     'or (not any(arguments._given(row, k, args) is False for k in n["given"])',
     'or (not all(arguments._given(row, k, args) is False for k in n["given"])'),
    # An always note carries no condition (given and not_given are empty), so the second half of the
    # test already holds for it: dropping `always` alone changes nothing. The gate is that it SHOWS.
    ('M54-NOTE-ALWAYS', GV,
     '            if n.get("always") is True\n            or (',
     '            if n.get("always") is not True\n            and ('),
    # The one seam for a read that a part under the engine makes (the learn pass of the estate memory).
    ('M62-READER-SEAM', E,
     '        return execute(governance.table()[(product, "GET", template)], dict(args), config=config, path=concrete,\n'  # noqa: E501
     '                       ledger_config=ledger_config, fields=fields, evaluating=evaluating)\n',
     '        return {"data": _client(product, config).call("GET", concrete, dict(args))}\n'),
    ('M79-ENGINE-ID-READ-AGAIN-AFTER-THE-WIRE', KP,
     '            if who is not None and served_id(call) != who:\n',
     '            if False:\n'),
    ('M104-ARM-PMG-HAS-ITS-OWN-READER', AR,
     '    if getattr(config, "product", "") == "pmg":\n        return _pmg_user(config)\n',
     ''),
    ('M105-ARM-PMG-PASSWORD-MODE-NAMES-NO-ONE', AR,
     '    if not getattr(config, "credential", False):\n        return None\n'
     '    kind, cred = credential.served_credential(',
     '    kind, cred = credential.served_credential('),
    ('M106-ARM-PMG-USER-NEEDS-ITS-PASSWORD-LINE', AR,
     '    return user if password and "\\n" not in password and PMG_USER.fullmatch(user) else None\n',
     '    return user if PMG_USER.fullmatch(user) else None\n'),
    # find asks the memory of a remote only when its product has a shape. It asks each remote of
    # the sites file: that gate is the loop itself and has no line to neuter.
    ('M146-FIND-A-PRODUCT-WITH-NO-SHAPE-IS-NOT-ASKED', MC,
     '            if p not in here or (product is not None and p != product) or memory.shape(p) is None:\n',
     '            if p not in here or (product is not None and p != product):\n'),
    ('M204-DIAGNOSE-A-ROW-WITH-NO-USAGE-IS-NAMED-NOT-READ-AS-UNDER', DG,
     '                elif "absent" in flag and all(',
     '                elif False and all('),
    ('M205-DIAGNOSE-THE-VENDORS-UNKNOWN-IS-NOT-A-FAILED-TASK', DG,
     '    if s == "unknown":',
     '    if False:'),
    ('M206-DIAGNOSE-A-NEVER-FLAG-NAMES-ONLY-THAT-VALUE', DG,
     '                if (_same(v, flag["never"])) if "never" in flag else (not _same(v, flag["expect"])):',
     '                if (not _same(v, flag["never"])) if "never" in flag else (not _same(v, flag["expect"])):'),
    # --- the README claims: a gate for each sentence that the code must keep ---
    ('M242-ARM-A-READABLE-ARM-SOURCE-DOES-NOT-ARM', AR,
     '    if _others_can_read(arm_source):\n', '    if False:\n'),
    ('M243-PROVE-A-LOST-OUTCOME-ROW-IS-SAID', EN,
     '    lost = {} if landed is not None else {\n', '    lost = {} if True else {\n'),
    ('M247-ARM-THE-FLOOR-IS-OF-A-FILE', AR,
     '    return stat.S_ISREG(st.st_mode) and bool(st.st_mode & 0o077)   # a directory is the read\'s refusal\n',
     '    return bool(st.st_mode & 0o077)\n'),
    ('M251-PROVE-A-MISSING-LEDGER-IS-NOT-OK', MC,
     '    nothing = {"ok": None, "entries": 0, "broken_at": None,',
     '    nothing = {"ok": True, "entries": 0, "broken_at": None,'),
    ('M259-PROVE-AN-ARCHIVE-WITH-NO-ROWS-IS-NOT-OK', MC,
     '        return {"ok": None if v.ok and not v.entries else v.ok,', '        return {"ok": v.ok,'),
    ('M254-PROVE-AN-EMPTIED-LEDGER-IS-NOT-OK', MC,
     '        if v.ok and v.entries == 0 and pin is None and anchored is None:\n', '        if False:\n'),
    # A network door does not start without a token, on any host (docs/NAMES.md).
    ('M265-NO-TOKEN-NO-DOOR', ST,
     '    if not isinstance(token, str) or not token.strip():\n', '    if False:\n'),
    ('M266-A-BLANK-TOKEN-IS-NO-TOKEN', ST,
     '    if not isinstance(token, str) or not token.strip():\n', '    if token is None:\n'),
    ('M267-THE-PERIMETER-OF-EACH-DOOR-REFUSES-NO-TOKEN', PM,
     '    token = require_token(token, door=door, token_env=token_env)\n', ''),
    ('M268-THE-STARTER-REFUSES-BEFORE-THE-DOOR-IS-BUILT', ST,
     '        token = require_token(token, door=door.upper(), token_env=token_env)\n', ''),
    ('M272-THE-BEARER-CHECK-IS-IN-THE-STACK-ON-EACH-HOST', PM,
     '        Middleware(BearerAuthMiddleware, token=token, protect=protect, unauthorized_body=unauthorized_body),\n',
     ''),
    # The two guards before the bearer check. Each test of them sends the bearer, so a 401 cannot stand in for them.
    ('M273-THE-CROSS-ORIGIN-GUARD-IS-IN-THE-STACK', PM,
     '        Middleware(CrossOriginGuardMiddleware, protect=protect),\n', ''),
    ('M274-THE-HOST-GUARD-IS-IN-THE-STACK', PM,
     '        Middleware(TrustedHostMiddleware, allowed_hosts=hosts),\n', ''),
    # --- the names of the variables and of the doors (docs/NAMES.md) ---
    ('M302-AN-OLD-NAME-OF-A-LEDGER-VARIABLE-IS-REFUSED', L,
     '    said = settings.renamed_said(settings.RENAMED_ENV)\n    if said is not None:',
     '    said = settings.renamed_said(settings.RENAMED_ENV)\n    if False:'),
    ('M307-NO-DOOR-STARTS-WHEN-TWO-PACKAGES-ARE-INSTALLED', ST,
     '    if (two := api_tree.two_packages()) is not None:',
     '    if (two := None) is not None:'),
    # the write token named by `arm_sha256` arms only when its SHA-256 is that digest
    ('M312-ARM-SHA256-IS-COMPARED', AR,
     '    return bool(data.strip()) and hmac.compare_digest(token_sha256(data), digest)',
     '    return bool(data.strip())'),
    ('M318-PLAN-REFUSES-AN-ABSENT-SNAPSHOT', SN,
     '    if gates.undo_enabled() and view["exists"] is False:       # what',
     '    if False:       # what'),
    ('M319-ARGUMENT-REFUSAL-HAS-NO-CONSENT-ID', PL,
     '        verdict = Verdict(False, str(fault), "arguments", detail=kind)\n',
     '        verdict = Verdict(False, str(fault), "arguments", detail=kind, consent_id=verdict.consent_id)\n'),
    ('M320-LOST-ROW-IS-COUNTED', LR,
     '        absent.append(action)\n',
     '        pass\n'),
    ('M321-ERROR-SAYS-ITS-LOST-ROWS', MC,
     '            _say_the_absent_rows(exc, len(absent))\n',
     ''),
    ('M322-DIAGNOSIS-SAYS-ITS-LOST-ROW', DG,
     '    return {**answer, **envelope._read_lost(landed, "diagnosis")}',
     '    return answer'),
    ('M327-ONLY-A-BARE-403-GETS-THE-RULE', PR,
     '    if row.permissions is RULE_NOT_CARRIED or not wire.names_no_grant(exc):\n',
     '    if row.permissions is RULE_NOT_CARRIED:\n'),
    ('M328-LANE-RULES-BEFORE-THE-SPEND', AG,
     '    if row.wire != "ssh":\n        return None\n    in_path =',
     '    if True:\n        return None\n    in_path ='),
    ('M334-A-LEDGER-KEY-THAT-OTHERS-CAN-READ-IS-REFUSED', LO,
     '    refuse_exposed_secret(key_path_of(config), "ledger key file")',
     '    pass'),
    # The doors and the words of the operator. The round has these thirteen from the code outside the core:
    # a plan wins over a confirm at the shell, the reader of the instructions and runbook files refuses on
    # doubt, and a disarm leaves no write authority served.
    ('M209-WORDS-A-NAMED-PIPE-NEVER-BLOCKS-A-DOOR', WF,
     'os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC', 'os.O_RDONLY | os.O_CLOEXEC'),
    ('M210-WORDS-ONLY-A-REGULAR-FILE-IS-SERVED', WF,
     '        if not stat.S_ISREG(st.st_mode):\n            raise Refused(NOT_REGULAR)\n', ''),
    ('M211-WORDS-A-KERNEL-FILE-IS-NEVER-SERVED', WF,
     '        if any(real == k or real.startswith(k + os.sep) for k in _KERNEL):\n'
     '            raise Refused(NOT_REGULAR)\n', ''),
    ('M212-WORDS-A-FILE-ANOTHER-VARIABLE-NAMES-IS-NEVER-SERVED', WF,
     '        if (name := collides(st, real)) is not None:\n            raise Refused(SECRET, name)\n', ''),
    ('M213-WORDS-A-FILE-WITH-A-SECOND-NAME-IS-NEVER-SERVED', WF,
     '        if st.st_nlink != 1:\n            raise Refused(LINKED)\n', ''),
    ('M214-WORDS-A-FOLDER-ANOTHER-VARIABLE-NAMES-IS-GUARDED', WF,
     '                if real == inside or real.startswith(inside.rstrip(os.sep) + os.sep):\n'
     '                    return name\n', ''),
    ('M215-WORDS-AN-UNREADABLE-REGISTRY-PROVES-NOTHING', HF,
     '        raise settings.Unproven(sites.ENV) from None\n', '        found = {}\n'),
    ('M216-WORDS-THE-READ-IS-BOUNDED', WF,
     'chunk = os.read(fd, cap + 1 - len(raw))', 'chunk = os.read(fd, 1 << 30)'),
    ('M253-SHELL-PLAN-WINS-OVER-CONFIRM', CL,
     '    run = ns.confirm and not ns.plan\n', '    run = ns.confirm\n'),
    ('M311-ARM-DISARM-NEVER-LEAVES-A-TICKET-SERVED', CL,
     '    if kind == "ticket" or credential.raw_is_ticket_shaped(served_path):     # a damaged ticket file is a ticket'
     ' file\n'
     '        return True',
     '    if kind == "ticket" or credential.raw_is_ticket_shaped(served_path):     # a damaged ticket file is a ticket'
     ' file\n'
     '        return False'),
    ('M335-DISARM-A-DAMAGED-TICKET-FILE-IS-A-TICKET-FILE', CL,
     '    if kind == "ticket" or credential.raw_is_ticket_shaped(served_path):',
     '    if kind == "ticket":'),
    ('M314-ARM-DISARM-KNOWS-THE-TOKEN-OF-ARM-SHA256', CL,
     '        return arm.digest_matches(cred, (arm_sha256 or "").strip())',
     '        return False'),
    ('M331-DISARM-A-FAILED-WRITE-OF-THE-READ-TOKEN-REMOVES-THE-WRITE-CREDENTIAL', CL,
     '                arm.serve_file(src, served_path)        '
     '# inside the `try`: a write that fails is handled below too\n',
     '                try:\n                    arm.serve_file(src, served_path)\n'
     '                except OSError as e:\n                    _say(str(e))\n                    return EXIT_USAGE\n'),
]

#: The round's test set: the whole suite but one file. A new test file joins the round by
#: existing.
CORE = sorted(str(p.relative_to(ROOT)) for p in (ROOT / "tests").rglob("test_*.py")
              if p.name != "test_every_gate_mutation_finds_its_target_once.py")
              # it asserts each gate's text is AT its site: red on every mutant, a false KILL


def _sha(p: pathlib.Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _clear_pyc(root: pathlib.Path) -> None:
    # a .pyc is keyed on (mtime, size): a neutered source of the same size can outlive itself
    for d in (root / "src").rglob("__pycache__"):
        shutil.rmtree(d, ignore_errors=True)


def hints(logs: list[pathlib.Path]) -> dict[str, str]:
    """The test file that killed each mutation, from the logs of earlier rounds. A later log wins.

    A file is found by its name, because it can move to another folder. A file that is gone gives no hint."""
    here = {pathlib.PurePath(f).name: f for f in CORE}
    found: dict[str, str] = {}
    for log in logs:
        name = None
        for line in log.read_text(encoding="utf-8").splitlines():
            if not line.startswith(" "):
                name = line.split(":", 1)[0] if " KILLED in " in line else None
            elif name and line.strip().startswith("FAILED "):
                file = pathlib.PurePath(line.split()[1].split("::")[0]).name
                if file in here:
                    found[name] = here[file]
                name = None
    return found


def near(rel: str) -> list[str]:
    """The test files of the part of the code that `rel` is in: the folder of its name, and each file that
    imports a module of that name."""
    module = pathlib.PurePath(rel)
    folder = "tests/" + module.parts[2] + "/"
    names = re.compile(rf"^\s*(?:from|import) .*\b{re.escape(module.stem)}\b", re.MULTILINE)
    return [f for f in CORE if f.startswith(folder) or names.search((ROOT / f).read_text(encoding="utf-8"))]


#: The line of pytest-xdist for a worker that died.
CRASHED = re.compile(r"worker 'gw\d+' crashed")


def _killed(r: subprocess.CompletedProcess[str]) -> tuple[bool, str, list[str]]:
    """Whether a test failed, the last line of pytest, and the first failures.

    A KILL IS A FAILED TEST. A collection error, a missing plugin or an empty set also exit nonzero, and a
    round that calls those kills cannot fail. A worker that crashed (no memory, for one) judged nothing."""
    lines = [x for x in r.stdout.splitlines() if x.strip()]
    fails = [x for x in lines if x.startswith(("FAILED", "ERROR")) and not CRASHED.search(x)][:3]
    summary = lines[-1] if lines else ""
    return r.returncode in (1, 2) and bool(fails) and " failed" in summary, summary, fails


def _pytest(root: pathlib.Path, files: list[str], workers: int = 0) -> subprocess.CompletedProcess[str]:
    # A test that reads the clock is not a judge of a gate: under load it fails with no mutation at all,
    # and a round that counts that failure as a kill passes a gate nothing tests.
    argv = ["uv", "run", "pytest", "-q", "-x", "-p", "no:cacheprovider", "-m", "not timing", "-n", str(workers), *files]
    return subprocess.run(argv, cwd=root,  # noqa: S603,S607 -- our own runner, fixed argv
                          capture_output=True, text=True, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"})


def run(root: pathlib.Path, out: pathlib.Path, only: list[str], first: dict[str, str] | None = None,
        workers: int = 0) -> int:
    out.mkdir(parents=True, exist_ok=True)
    log = open(out / "log.txt", "a", encoding="utf-8")

    def say(s: str) -> None:
        print(s, flush=True)
        log.write(s + "\n")
        log.flush()

    say(f"== gate round on {root} at {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}")
    # THE BASELINE: the test set must be green UNMUTATED. If it is not, every mutation below reads as a
    # kill for a reason outside the gate (a red test, a broken venv).
    base = _pytest(root, CORE, workers)
    base_line = [x for x in base.stdout.splitlines() if x.strip()][-1:]
    say(f"baseline: rc={base.returncode} | {base_line[0] if base_line else ''}")
    if base.returncode != 0:
        say("!!! the unmutated set is not green; no mutation can be judged. STOPPING")
        return 2
    # A set that is red with no mutation when it runs without the rest is no judge: the whole suite judges then.
    judges: dict[str, tuple[str, ...]] = {}
    if first is not None:
        judges = {m[0]: (first[m[0]],) if m[0] in first else tuple(near(m[1])) for m in M if not only or m[0] in only}
    green = {files: bool(files) and _pytest(root, list(files), workers if len(files) > 1 else 0).returncode == 0
             for files in sorted(set(judges.values()))}
    say(f"first: {sum(green.values())} sets of test files are green without the rest, "
        f"{len(green) - sum(green.values())} are not")
    survived = 0
    for name, rel, old, new in M:
        if only and name not in only:
            continue
        f = root / rel
        bak = out / (name + ".bak")
        shutil.copy2(f, bak)
        s0 = _sha(f)
        src = f.read_text(encoding="utf-8")
        if src.count(old) != 1:
            say(f"{name}: SKIP target found {src.count(old)} times")
            survived += 1
            continue
        t = time.time()
        try:
            f.write_text(src.replace(old, new), encoding="utf-8")
            _clear_pyc(root)
            files = judges.get(name, ())
            r = _pytest(root, list(files), workers if len(files) > 1 else 0) if green.get(files) else None
            if r is None or not _killed(r)[0]:
                r = _pytest(root, CORE, workers)
        finally:
            # whatever happened above (a raise, a signal), the gate goes back before anything else
            shutil.copy2(bak, f)
            _clear_pyc(root)
        ok = _sha(f) == s0
        killed, summary, fails = _killed(r)
        verdict = "KILLED" if killed else ("SURVIVED" if r.returncode == 0 else f"ERROR(rc={r.returncode})")
        say(f"{name}: rc={r.returncode} {verdict} in {time.time() - t:.0f}s restored={ok} | {summary}")
        for x in fails:
            say("    " + x[:200])
        if not ok:
            say("!!! RESTORE FAILED, STOPPING")
            return 2
        survived += 0 if killed else 1
    say(f"== done, {survived} survived")
    return 1 if survived else 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", type=pathlib.Path, default=None,
                    help="where the log and the .bak copies go (default: a fresh mkdtemp)")
    ap.add_argument("--first", type=pathlib.Path, action="append", default=[], metavar="LOG",
                    help="the log of an earlier round: the test file that killed a mutation there runs first")
    ap.add_argument("--workers", type=int, default=0, help="pytest workers for a run of the whole suite (default: 0)")
    ap.add_argument("names", nargs="*")
    a = ap.parse_args(argv)
    # A name that matches no mutation ran nothing; a round that says "0 survived" for it reads as a pass.
    if unknown := [n for n in a.names if n not in {m[0] for m in M}]:
        ap.error(f"no mutation is named {', '.join(unknown)} (a name is whole, as `M62-READER-SEAM`)")
    out = a.out if a.out is not None else pathlib.Path(tempfile.mkdtemp(prefix="gate-round-"))
    print(f"gate round: log and .bak copies in {out}")
    return run(ROOT, out, a.names, hints(a.first) if a.first else None, a.workers)


if __name__ == "__main__":
    sys.exit(main())
