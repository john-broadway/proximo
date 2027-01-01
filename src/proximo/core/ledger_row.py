"""What a row of the ledger holds, and the write of the row.

`write` writes one row and returns it. The other functions decide what a row can hold:
- the site and remote that a call ran on
- the arguments with each secret value masked or fingerprinted
- the words of the vendor
- what a refusal proposed
- what a failure leaves (`wire_error`)

`Rule` is the secret rule of the record for one path, and both a row of the ledger and an answer obey it.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any

from proximo import echo
from proximo.core import (
    gates,
    unwritable,
)
from proximo.core.ledger import LedgerConfig
from proximo.core.ledger_open import open_ledger
from proximo.core.principal import ledger_principal
from proximo.core.row import NO_RULE, Row, Rule, Verdict
from proximo.errors import ProximoError
from proximo.secret_file import redact
from proximo.vendor import api_tree, wire

#: The site and remote that a call ran on, for its ledger rows. Each is None for a remote that
#: the sites file did not make.
RanOn = tuple[str | None, str | None]


NOT_NAMED: RanOn = (None, None)


def _not_secret_names(row: Row) -> frozenset[str]:  # noqa: N802 -- a marker set, read like a constant
    """The names that the `public` line of a row (secrets.toml) judges not secret, as markers beside the drop
    set of the rule. `ledgered` reads `!name` as "the name rule does not apply to this name here" and `?name` as
    "this name is a flag". A caller can put the secret in `regenerate-secret`, so only a flag is shown."""
    return frozenset(("?" if row.params.get(n, {}).get("type") == "boolean" else "!") + n for n in row.arg_public)


def _named_secret(name: str, value: Any, rule: Rule) -> bool:
    if name in rule[0]:
        return True
    flag = "?" + name in rule[0] and str(value).lower() in ("0", "1", "false", "true")
    return name_looks_secret(name) and "!" + name not in rule[0] and not flag


def arg_rule(row: Row) -> Rule:
    """The rule for the arguments of a change in the ledger. It joins the drops of the response rule (a PUT
    that echoes its resource) with the secret argument names of the path. So the executing row holds the argv of
    a guest exec and the content of a file write as fingerprints, never raw."""
    # Arguments are never "a bearer". The line of a token mint labels its answer as the credential. The arguments
    # of the mint (a comment, an expiry) follow the name rule as any others do.
    return (row.secret[0] | row.arg_secrets | _not_secret_names(row), *row.secret[1:4], None)


def intent_id(called: str) -> str:
    """One operation across all tries: what is done to what. It groups the `executing` row with its end row for
    `in_flight`, and nothing uses it to authorize."""
    return hashlib.sha256(f"execute\x00{called}".encode()).hexdigest()[:12]


def _capture_of(undo: Mapping[str, Any]) -> dict[str, str]:
    """The end row names its capture. A restore asks how the captured change ended. `intent` alone can pair it
    with a later write at the same path, so the id is on the error row and the ok row. A row without it does not
    prove that the change succeeded."""
    return {"capture": undo["id"]} if undo.get("captured") and undo.get("id") else {}


def _theirs(text: str) -> str:
    """The text of the vendor as a ledger row keeps it: whole, but with these changes:
    - A registered secret and the password of a URL are redacted.
    - A newline is `\\n`, so that the field is one line.
    - Each hidden character is its escape, because no door writer runs on the ledger.

    Words of Proximo and messages of exceptions keep `safe_text` and its limit."""
    return echo.plain(redact(text).replace("\n", "\\n"))


def _proposed(row: Row, verdict: Verdict, called: str, config: Any, args: Mapping[str, Any],
              net: str = "") -> dict[str, Any]:
    """What a refused change proposed, for the row of the refusal (`proximo-shell consent show`). It is
    empty if the verdict has no consent id. Else it holds these:
    - the inputs of the consent id as the ledger keeps them (secrets fingerprinted)
    - the net signature if the id has one
    - the binding (`gates.consent_binding`) of all of it to the id"""
    if not verdict.consent_id:
        return {}
    p: dict[str, Any] = {"consent_id": verdict.consent_id, "product": row.product, "method": row.method,
                         "published_path": row.path, "path": called, "box": _remote_url(row, config),
                         "args": ledgered(dict(args), rule=arg_rule(row)), **({"net": net} if net else {})}
    return {"proposed": {**p, "binding": gates.consent_binding(p)}}


def _untrusted_detail(row: Row) -> dict[str, Any]:
    """The untrusted mark of a ledger row, if tracking is on and the row has the classification."""
    if row.untrusted and gates.taint_tracking_on():
        return {"untrusted": True, "content_trust": "adversarial"}
    return {}


# ---- what a receipt can hold ------------------------------------------------------------------
# One rule for all paths: a secret-named argument goes to the ledger as a fingerprint (sha256 and length, which
# prove the value without it). The userinfo of a URL is masked, and its host stays. The record that UNDO captures
# gets the same treatment. The rule reads names, not the schema of the vendor, so it covers all that a caller can
# send. `pub` in a name is a public key and stays. `alice@pam` is a userid, so a bare user@host without a scheme
# or a colon stays.
_SECRET_NAME = re.compile(
    r"password|passwd|passphrase|(^|[-_])pass($|[-_])|secret|hmac|private|keyring|certkey|credential"
    r"|(^|[-_])(totp|otp)$|(keys?|tokens?)$", re.I | re.ASCII)


_URL_AUTHORITY = re.compile(r"^(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*://)?(?P<authority>[^/?#\s]*)")


def name_looks_secret(name: str) -> bool:
    """The name rule: whether Proximo fingerprints an argument called `name`, unless the `public` line of its
    path (secrets.toml) judges it not secret. `pub` in a name is a public key and stays visible. ASCII only."""
    return bool(_SECRET_NAME.search(name)) and "pub" not in name.lower()


def _fingerprint(value: Any) -> str:
    blob = json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)
    shown = len(value) if isinstance(value, str) else len(blob)
    return f"[redacted sha256:{hashlib.sha256(blob.encode('utf-8')).hexdigest()[:12]} len:{shown}]"


def _mask_userinfo(text: str, *, url: bool = False) -> str:
    """`text` with the userinfo of a URL masked to `[redacted]` and host[:port] kept. The userinfo ends at the
    last @ of the authority, because a host never has one and a password can. `url=True` marks a field that the
    record names as a URL, which is masked whatever its userinfo is. Else a bare `alice@pam` (no scheme, no
    colon) is a userid and stays."""
    m = _URL_AUTHORITY.match(text)
    if m is None or "@" not in m.group("authority"):
        return text
    userinfo, host = m.group("authority").rsplit("@", 1)
    if not url and not m.group("scheme") and ":" not in userinfo:
        return text
    return f"{m.group('scheme') or ''}[redacted]@{host}{text[m.end('authority'):]}"


def _plan_rule(row: Row) -> Rule:
    """The secret rule of a plan answer: the named fields of the path and its twin, and the name rule, without
    the bearer clause. A bearer line says that the answer of the change is a credential. A plan holds the state
    of the read and the arguments of the caller, never that answer."""
    return (row.secret[0] | _not_secret_names(row), *row.secret[1:4], None)


def ledgered(value: Any, name: str | None = None,
             rule: Rule = NO_RULE) -> Any:
    """`value` as a receipt can hold it. At each depth, it fingerprints secret-named keys and the fields of the
    record (`rule`, the `secret` of the row). It also masks the userinfo of a URL (strictly in the URL fields of
    the record). Every other value stays byte for byte. Under a bearer line the whole value is the credential (a
    login link), so it fingerprints the whole value. So an UNDO capture of such a read never goes in raw."""
    if rule[4] is not None:
        return _fingerprint(value)
    if name is not None and _named_secret(name, value, rule):
        return _fingerprint(value)
    if isinstance(value, dict):
        return {k: ledgered(v, str(k), rule) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [ledgered(v, None, rule) for v in value]
    if isinstance(value, str):
        return _mask_userinfo(value, url=name in rule[1])
    return value


def _remote_url(row: Row, config: wire.Remote) -> str:
    return config.base_url or ""


#: The actions of the best-effort rows that this call could not write. None if nothing counts them.
_NOT_WRITTEN: ContextVar[list[str] | None] = ContextVar("rows_not_written", default=None)


@contextmanager
def counting() -> Iterator[list[str]]:
    """Count the rows that `write` could not write while the block runs. The count is taken where a
    row is written, so it covers each read, also a failed one. Proximo makes these reads for itself, and none
    gives its envelope to the caller:
    - the object of a plan
    - the net of a rollback
    - what a token holds"""
    absent: list[str] = []
    token = _NOT_WRITTEN.set(absent)
    try:
        yield absent
    finally:
        _NOT_WRITTEN.reset(token)


def count_absent(action: str) -> None:
    """Count one row that Proximo could not write, for the call that `counting` counts now."""
    if (absent := _NOT_WRITTEN.get()) is not None:
        absent.append(action)


def absent_words(count: int) -> str:
    """The sentence of an error for `count` rows that are not in the ledger."""
    return (f"{count} row{'' if count == 1 else 's'} of this call {'is' if count == 1 else 'are'} not in the "
            "ledger: it could not be written")


def write(config: Any, action: str, row: Row, *, outcome: str, detail: dict,
            called: str | None = None, required: bool = False, ran_on: RanOn = NOT_NAMED) -> dict | None:
    """Write one ledger row and return it (None if a best-effort write failed). `config` is the config of the
    ledger, never of a product.

    A write is best-effort for a refusal or a read and required before a change. A box with no configuration
    has no ledger path, but it must still refuse. So the failed write must not turn a refusal into a crash. A
    read changes nothing, so the row does not stop it. The rows before a change (the undo point, the `executing`
    row) are its only trace if the process dies. So with `required=True` a failed write is a refusal and the
    change does not run.
    """
    try:
        # Each door opens the ledger through `open_ledger`, which applies the key policy. A plain
        # `Ledger(path)` writes an unkeyed row, and then the next keyed open seals the chain into an archive.
        return open_ledger(config or LedgerConfig.from_environment()).record(
            # The path of the row is the path that ran. `published_path` is the form in the API document of
            # Proxmox: `/nodes/{node}/qemu/{vmid}`, not a guest.
            action, path=called or row.path, method=row.method, published_path=row.path,
            change=row.access == api_tree.MUTATE, outcome=outcome, detail=detail,
            site=ran_on[0], remote=ran_on[1],
            # Who asked: the door, with the name tag of the operator when one is set. None when there is neither.
            principal=ledger_principal(),
        )
    except Exception as exc:  # noqa: S110 -- deliberate, see below
        # Broad and silent on purpose for the best-effort rows. A narrow tuple lets an error of the ledger write
        # replace the exception of the request that the caller must see. The row must never outrank the thing
        # that it records. The required rows are the exception.
        if required:
            # A row that the ledger cannot hold does not mean that the ledger is broken. A NaN or an infinity in
            # the record that a change must capture first fails the write too. So name the number and its place,
            # not PROXIMO_LEDGER_LOG, and do not run the change.
            where = unwritable.nonfinite_at(detail)
            if where is not None:
                raise ProximoError(
                    f"{unwritable.NONFINITE.format(where=where)}; it is in the row a mutation writes before it "
                    "runs, which the ledger cannot hold, and a mutation with no receipt does not run") from exc
            raise ProximoError(
                f"the ledger could not be written ({type(exc).__name__}) and a mutation "
                f"with no receipt does not run; fix PROXIMO_LEDGER_LOG or its directory"
            ) from exc
        count_absent(action)


def write_unpublished(config: Any, method: str, called: str, reason: str, ran_on: RanOn = NOT_NAMED) -> dict | None:
    """Write the row of a refused call to a path that Proxmox does not publish, and return it (None if the write
    failed). `config` is the config of the ledger, never of a product.

    The table has no row for such a path, so the row of the ledger has no `published_path`. The write is
    best-effort, as for each other refusal (`write`)."""
    try:
        return open_ledger(config or LedgerConfig.from_environment()).record(
            "refuse", path=called, method=method, change=method != "GET", outcome="refused",
            detail={"reason": reason, "needs": "path"}, site=ran_on[0], remote=ran_on[1],
            principal=ledger_principal(),
        )
    except Exception:  # noqa: BLE001 -- the row must never outrank the refusal that it records
        count_absent("refuse")
        return None
