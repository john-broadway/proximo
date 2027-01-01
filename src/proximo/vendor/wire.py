"""The wire: one client for the four products, built from the config of each remote.

The four Proxmox products use one REST form: `{"data": ...}` bodies under `/api2/json`.
They differ only in four ways to prove who calls and two ways to encode a body.
This module thus holds the difference as data, not as four classes:

    pve   Authorization: PVEAPIToken=USER@REALM!ID=SECRET     form body, booleans as 1/0
    pbs   Authorization: PBSAPIToken=USER@REALM!ID:SECRET     form body, booleans as 1/0
    pdm   Authorization: PDMAPIToken ID:SECRET  (a SPACE)     JSON body, real booleans
    pmg   a ticket from POST /access/ticket, sent as the PMGAuthCookie cookie, plus the
          CSRFPreventionToken header on each mutation; on 401 the client drops the ticket
          and logs in one more time                            form body, booleans as 1/0

The products share all other behaviour, and it fails closed:

- the client reads a secret from a file at the time of a call, and registers it with the output scrubber;
- a fingerprint pin replaces the CA check with a match of the exact certificate;
- the client refuses a channel that verifies nothing, because a read-only token is also a credential.

The sites file gives the fields of each remote (`operator/sites.py`). No variable of the environment
names a remote.
"""
from __future__ import annotations

import contextlib
import contextvars
import json
import re
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

import httpx

from proximo.errors import NOT_SENT, ProximoError, fingerprint_refused
from proximo.secret_file import read_secret, redact, refuse_exposed_secret, register_secret, safe_text

from . import credential, pct
from .api_tree import PRODUCTS  # the one list of the products of this install
from .tls import fingerprint_pinned_context, httpx_verify, parse_verify_tls

#: The facts of each product that Proxmox fixes.
#:   auth     "token" (a header from the secret file) or "ticket" (the login of pmg)
#:   header   the Authorization value, with {t} for the token line: a space for pdm, "=" for the others
#:   body     "form" (booleans as 1/0) or "json" (the typed API of pdm needs real booleans)
#:   timeout  seconds
_SPEC: dict[str, dict[str, Any]] = {
    "pve": {"auth": "token", "header": "PVEAPIToken={t}", "body": "form", "timeout": 30},
    "pbs": {"auth": "token", "header": "PBSAPIToken={t}", "body": "form", "timeout": 60},
    "pmg": {"auth": "ticket", "header": "", "body": "form", "timeout": 60},
    "pdm": {"auth": "token", "header": "PDMAPIToken {t}", "body": "json", "timeout": 60},
}


@dataclass(frozen=True)
class Remote:
    """One remote: one Proxmox product that runs at one URL, and how Proximo connects to it.

    The object holds the path of each secret file. Proximo reads the file at the time of a call.
    `arm.arm_state` reads the names `token_path`, `arm_source`, `arm_sha256` and `readonly_source`,
    so a Remote answers the question "is it armed?". A remote with neither `arm_source` nor
    `arm_sha256` is armed only by a login ticket.
    One remote never gets the arm of a different one.
    """

    product: str
    base_url: str
    token_path: str                 # the token file; for pmg the CREDENTIAL file or the PASSWORD file
    username: str = "root@pam"      # pmg password mode only: who logs in
    verify_tls: bool = True
    ca_bundle: str | None = None
    fingerprint: str | None = None  # the SHA-256 pin of the exact certificate, which the client enforces
    tls_strict: bool = True         # False relaxes only the X509 checks of a CA bundle (for the root CA of PVE)
    arm_source: str | None = None
    arm_sha256: str | None = None   # the SHA-256 of the write token, which this box does not hold
    readonly_source: str | None = None
    # The site of this remote and its name in that site, as the sites file gives them. Each
    # ledger row for a call carries both. An Remote that the sites file made always has both.
    site: str | None = None
    name: str | None = None
    # The limits of this remote. `forbid` adds to the floor of PROXIMO_FORBID. For
    # `rate_max` and `rate_window`, the tightest limit wins (`sites.rate`).
    forbid: tuple[str, ...] = ()
    rate_max: int | None = None
    rate_window: int | None = None
    # pmg only: `token_path` is a credential file with two lines, `user@realm` and then the password.
    # The file holds the identity, as a token file does. A swap of the file thus changes who logs in,
    # and pmg can have an arm pair. In password mode (a password file and a username), a swap changes
    # only the password, and `arm.py` refuses each pmg mutation.
    credential: bool = False
    # pve only. Each entry is the name of a node and its SSH destination. A command over SSH needs its node here.
    nodes: tuple[tuple[str, str], ...] = ()
    # pve only. The node of a call that names none: `/nodes/{node}/...` gets this node.
    default_node: str | None = None
    # The seconds that one step of a call waits, for a read that Proximo adds by itself. No field of the
    # sites file sets it. None gives the time of the product (`_SPEC`).
    timeout: float | None = None


def _secret_what(product: str, credential: bool) -> str:
    if product != "pmg":
        return f"{product.upper()} token file"
    return "PMG credential file" if credential else "PMG password file"


def _csv(value: Any) -> tuple[str, ...]:
    """A list field of the sites file as a tuple in lower case, from a comma string, a list, or nothing."""
    if value is None:
        return ()
    if isinstance(value, str):
        return tuple(s.strip().lower() for s in value.split(",") if s.strip())
    if isinstance(value, list) and all(isinstance(i, str) for i in value):
        return tuple(s.strip().lower() for s in value if s.strip())
    raise ProximoError(f"`forbid` must be a comma string or a list of strings, not {value!r}")


#: `arm_sha256`: the SHA-256 of a write token, as `sha256sum` prints it.
ARM_SHA256 = re.compile(r"[0-9a-f]{64}")
#: Each field that a table of the sites file can have. Proximo refuses a different field. It would ignore
#: a field with a wrong name (`forbit`), and the limit that the operator wrote would not apply.
FIELDS = frozenset({
    "product", "base_url", "token_path", "password_path", "credential_path", "username", "verify_tls",
    "ca_bundle", "fingerprint", "tls_strict", "arm_source", "arm_sha256", "readonly_source", "forbid", "rate_max",
    "rate_window", "nodes", "default_node"})
#: A field that only some products have, and the products.
_FIELDS_OF = {"token_path": ("pve", "pbs", "pdm"), "password_path": ("pmg",), "credential_path": ("pmg",),
              "username": ("pmg",), "nodes": ("pve",), "default_node": ("pve",)}


def check_field_names(site: str, name: str, fields: dict[str, Any]) -> None:
    """Refuse a field that Proximo does not read, and a field of a different product.

    `sites` calls this for each table when it loads the file. One wrong name refuses the whole file,
    and a door does not start. Proximo would ignore a field with a wrong name (`forbit`, `rate_mx`).
    The limit that the operator wrote would then not apply, also to a second name for the same URL."""
    where = f"remote {site}/{name}"
    unknown = sorted(str(k) for k in fields if k not in FIELDS)
    if unknown:
        raise ProximoError(f"{where} has a field that Proximo does not read: {safe_text(unknown[0], limit=64)}. "
                           f"The fields are: {', '.join(sorted(FIELDS))}")
    product = str(fields["product"])
    for key, products in _FIELDS_OF.items():
        if key in fields and product not in products:
            raise ProximoError(f"{where}: `{key}` is only for {' and '.join(products)}, and this is {product}")


def remote(site: str, name: str, fields: dict[str, Any]) -> Remote:
    """One table of the sites file as a Remote. `fields` has a valid `product` (`sites` checks it).

    The fields are:

    - `base_url`;
    - `token_path`, or for pmg `credential_path`, or `password_path` with `username`;
    - `verify_tls`, `ca_bundle`, `fingerprint`, `tls_strict`;
    - `arm_source`, `arm_sha256`, `readonly_source`;
    - `forbid`, `rate_max`, `rate_window`;
    - `nodes` and `default_node` (pve only).

    A missing `base_url`, a missing path of the secret or a wrong value is an error. The error affects only this
    remote. A field that is not in this list, or a field of a different product, refuses the whole file
    (`check_field_names`)."""
    product = str(fields["product"])
    where = f"remote {site}/{name}"
    check_field_names(site, name, fields)
    cred = product == "pmg" and bool(fields.get("credential_path"))
    nodes: tuple[tuple[str, str], ...] = ()
    if "nodes" in fields:
        raw_nodes = fields["nodes"]
        if not isinstance(raw_nodes, dict):
            raise ProximoError(f"{where}: `nodes` must be a table: the name of a node, then its SSH destination")
        checked: list[tuple[str, str]] = []
        for node, destination in raw_nodes.items():
            if not isinstance(node, str) or not pct.valid_node(node):
                raise ProximoError(f"{where}: each key of `nodes` must be a valid PVE node name")
            if not isinstance(destination, str) or not pct.valid_destination(destination):
                raise ProximoError(f"{where}: each value of `nodes` must be a safe SSH destination")
            checked.append((node, destination))
        nodes = tuple(checked)
    default_node = fields.get("default_node")
    if default_node is not None:
        if not isinstance(default_node, str) or not pct.valid_node(default_node):
            raise ProximoError(f"{where}: `default_node` must be a valid PVE node name")
    if cred and fields.get("password_path"):
        raise ProximoError(f"{where} has `credential_path` and `password_path`: give one way to log in")
    secret_key = "credential_path" if cred else "password_path" if product == "pmg" else "token_path"
    missing = [k for k in ("base_url", secret_key) if not fields.get(k)]
    if missing:
        if product == "pmg" and secret_key in missing:
            missing[missing.index(secret_key)] = "credential_path (or password_path)"
        raise ProximoError(f"{where} lacks {', '.join(missing)}")
    refuse_exposed_secret(fields[secret_key], _secret_what(product, cred))
    arm_sha256 = fields.get("arm_sha256")
    if arm_sha256 is not None:
        if not isinstance(arm_sha256, str) or not ARM_SHA256.fullmatch(arm_sha256):
            raise ProximoError(f"{where}: `arm_sha256` must be 64 lowercase hex digits, the SHA-256 of the write token")
        if fields.get("arm_source"):
            raise ProximoError(f"{where} has `arm_source` and `arm_sha256`: give one way to arm")
    rate_max, rate_window = fields.get("rate_max"), fields.get("rate_window")
    for label, v in (("rate_max", rate_max), ("rate_window", rate_window)):
        if v is not None and (isinstance(v, bool) or not isinstance(v, int)):
            raise ProximoError(f"{where}: {label} must be an integer, not {v!r}")
    return Remote(
        product=product,
        base_url=str(fields["base_url"]),
        token_path=str(fields[secret_key]),
        username=str(fields.get("username", "root@pam")),
        verify_tls=parse_verify_tls(str(fields.get("verify_tls", "true"))),
        ca_bundle=fields.get("ca_bundle") or None,
        fingerprint=fields.get("fingerprint") or None,
        tls_strict=parse_verify_tls(str(fields.get("tls_strict", "true"))),
        arm_source=fields.get("arm_source") or None,
        arm_sha256=arm_sha256 or None,
        readonly_source=fields.get("readonly_source") or None,
        site=site,
        name=name,
        forbid=_csv(fields.get("forbid")),
        rate_max=rate_max,
        rate_window=rate_window,
        credential=cred,
        nodes=nodes,
        default_node=default_node,
    )


def _spec(product: str) -> dict[str, Any]:
    try:
        return _SPEC[product]
    except KeyError:
        raise ProximoError(f"unknown product {product!r}; known products: {', '.join(PRODUCTS)}") from None


def _base_url(url: str) -> str:
    """The URL that the client calls, with `/api2/json` at its end.

    Each of the four products publishes its API under that path. An operator can give the URL with it or without it."""
    url = url.rstrip("/")
    if not url.endswith("/api2/json"):
        url += "/api2/json"
    return url


def served_secret(config: Remote, what: str) -> str:
    """The text of the served secret file of `config`.

    A file that is absent, or that this process cannot read, gives a ProximoError. The error names the remote,
    not the path of the file, because a caller of a door can read it. The error of Python names that path."""
    try:
        return read_secret(config.token_path, what)
    except OSError as e:
        where = (f"remote {config.site}/{config.name}" if config.site and config.name
                 else f"this {config.product} remote")
        raise ProximoError(f"{where} cannot be called: the file of its secret is not there, or this process "
                           f"cannot read it ({type(e).__name__})") from None


def pmg_login(config: Remote) -> tuple[str, str]:
    """The user and the password of the pmg login.

    In credential mode, the first line of the file is `user@realm` and the rest is the password. The identity is
    thus exactly what the arm compared. In password mode, the username comes from the config.
    The refusal of a bad credential file gives its required shape, never its content."""
    if not config.credential:
        return config.username, served_secret(config, "PMG password file")
    user, _, password = served_secret(config, "PMG credential file").partition("\n")
    user, password = user.strip().lstrip("\ufeff"), password.strip()   # a BOM is not part of a name
    if "@" not in user or not password or "\n" in password:
        raise ProximoError("PMG credential file must hold two lines: user@realm, then the password")
    register_secret(password)
    return user, password


def ticket_login(config: Remote, username: str, password: str, *,
                 tfa_challenge: str | None = None) -> dict[str, str]:
    """Log in with `POST /access/ticket`, with the TLS settings and the body encoding of this remote.

    Returns `{"ticket", "csrf", "username"}`. If Proxmox wants a second factor, it returns
    `{"tfa_challenge": <the challenge ticket>}`. Then call again with that challenge, and the code as the password.
    The function sends the password one time and writes it nowhere. It registers the password, the ticket and the
    CSRF token as secrets, so the process keeps them in memory to redact them."""
    register_secret(password)           # an error text then shows a password of 8 or more characters as redacted
    client = Client(config)
    form: dict[str, Any] = {"username": username, "password": password}
    if tfa_challenge:
        form["tfa-challenge"] = tfa_challenge
    if config.product == "pve":
        form["new-format"] = 1          # the current TFA challenge form of PVE; a box without TFA ignores it
    if client.spec["body"] == "json":
        r = client._client.post("/access/ticket", json=form)
    else:
        r = client._client.post("/access/ticket", data=_form(form))
    r.raise_for_status()
    try:
        data = r.json().get("data")
    except (ValueError, AttributeError) as exc:
        raise ProximoError("the vendor answered the login with something that is not its login answer") from exc
    if not isinstance(data, dict):
        raise ProximoError("the vendor answered the login without a ticket")
    ticket = str(data.get("ticket") or "")
    register_secret(ticket)
    if ticket.startswith(f"{credential.TICKET_PREFIX[config.product]}:!tfa!"):
        if tfa_challenge:
            raise ProximoError("the vendor asked for a second factor twice; the code was not accepted")
        return {"tfa_challenge": ticket}
    csrf = str(data.get("CSRFPreventionToken") or "")
    register_secret(csrf)
    if credential.ticket_fields(ticket) is None or not csrf or not credential.PRINTABLE.match(csrf):
        raise ProximoError("the vendor answered the login with a ticket or CSRF token this door cannot carry")
    return {"ticket": ticket, "csrf": csrf, "username": str(data.get("username") or username)}


def _form(d: dict[str, Any]) -> dict[str, Any]:
    """A form body, with booleans as 1/0 and without each None value.

    The type checker of the PVE family rejects 'true' and 'false'. An unset optional parameter must be absent,
    not the text "None"."""
    return {k: (1 if v is True else 0 if v is False else v) for k, v in d.items() if v is not None}




class AnswerUnread(ProximoError):
    """Proxmox answered 2xx, so it took the call, but the client cannot read the body.

    `status` is the HTTP status. `why` says what is wrong with the body, and never holds the body. The client cuts
    nothing and invents no answer."""

    def __init__(self, status: int, why: str) -> None:
        super().__init__(f"the vendor answered HTTP {status} and its answer could not be read: {why}")
        self.status, self.why = status, why


#: The body text of the last answer that `Client.call` read in this context, as Proxmox sent it:
#: - the text, when the body holds the bare words `inf`, `-inf` or `nan` (`_spelled`);
#: - False, when such a body repeats a key in an object, because the reader keeps one value and the text holds two;
#: - None, after each other call.
#: The engine gives the text beside an answer that no door can write (`unwritable.TEXT`), and withholds each secret.
ANSWER_TEXT: contextvars.ContextVar[str | bool | None] = contextvars.ContextVar("proximo_answer_text", default=None)

#: The `digest` that the last answer gave beside a value that is not a record, or None. PBS and PDM put the digest
#: beside `data`. For a record, `call` puts it inside the record. A value (the notes of a PDM folder are one text)
#: has no inside, so the digest is here for the plan, the change and the restore, which send it on the write.
ANSWER_DIGEST: contextvars.ContextVar[str | None] = contextvars.ContextVar("proximo_answer_digest", default=None)


def beside(value: Any) -> dict[str, str] | None:
    """The record that holds only the digest of the last answer, if `value` is one value (a text, a number, true
    or false) and Proxmox gave a digest beside it. Else None. A collection gives none."""
    digest = ANSWER_DIGEST.get()
    return {"digest": digest} if digest and isinstance(value, str | bool | int | float) else None

#: Outside a string: the opening quote of a string, or one of the three bare words where a value can stand.
_WORD = re.compile(r'"|(?<![\w.+-])(-?inf|nan)(?![\w.+-])')
#: The rest of a string, from after its opening quote through its closing quote. The quantifiers are possessive,
#: so a string that never closes fails in one pass, and the scan never starts again inside it.
_REST_OF_STRING = re.compile(r'[^"\\]*+(?:\\.[^"\\]*+)*+"', re.DOTALL)
_SPELLING = {"inf": "Infinity", "-inf": "-Infinity", "nan": "NaN"}


def _spelled(content: bytes) -> tuple[Any, str | bool]:
    """The body and its text, when the body holds the bare words `inf`, `-inf` or `nan` as JSON values.

    The JSON writer of PVE and PMG (Perl's JSON::XS) writes these words for an infinity and a NaN (`{"v":inf}`).
    The function reads each word as the float that it names. Inside a string, a word is text. The text is False
    when an object repeats a key. The function raises ValueError when the body is not JSON, even with these words."""
    text = content.decode("utf-8")
    out: list[str] = []
    at = 0
    # The loop is one pass for any body. `_WORD` reads each character outside a string one time, and
    # `_REST_OF_STRING` reads each character inside a string one time. A string that never closes ends the read.
    while (m := _WORD.search(text, at)) is not None:
        if m[1]:
            out += (text[at:m.start()], _SPELLING[m[1]])
            at = m.end()
            continue
        closed = _REST_OF_STRING.match(text, m.end())
        if closed is None:
            raise ValueError("a string does not close")
        out.append(text[at:closed.end()])
        at = closed.end()
    out.append(text[at:])
    repeated: list[bool] = []

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        kept = dict(items)                  # the last value of a key, as the JSON reader keeps it
        if len(kept) != len(items):
            repeated.append(True)
        return kept
    body = json.loads("".join(out), object_pairs_hook=pairs)
    return body, False if repeated else text


#: The types of a body that `_file_type` names. A closed list: the header is text of the other side, and the
#: sentence goes on a ledger row, so no other value is repeated.
_BODY_TYPES = frozenset({"application/x-compressed-tar",       # what PMG 9.1 gives for a backup file (the lab)
                         "application/x-gzip", "application/gzip", "application/octet-stream", "application/x-tar",
                         "application/zip", "application/zstd", "application/pdf", "application/x-iso9660-image",
                         "image/png", "image/svg+xml", "text/plain", "text/html", "text/csv"})


def _file_type(r: httpx.Response) -> str:
    """What to add when the body is no JSON: the type that the answer gives for it (a backup of PMG is
    `application/x-compressed-tar`). Only a type of `_BODY_TYPES` is named; any other header adds nothing."""
    kind = r.headers.get("content-type", "").partition(";")[0].strip().lower()
    return f": the answer says that its body is {kind}" if kind in _BODY_TYPES else ""


def _read_answer(r: httpx.Response) -> dict[str, Any]:
    """The whole body of a 2xx answer, else `AnswerUnread`.

    `AnswerUnread` is for a body that is:

    - cut short after the status;
    - nested deeper than the JSON reader of Python reads (about 10,000 levels on 3.13);
    - not JSON;
    - empty where JSON must be;
    - JSON that is not an object.

    A body that is JSON except for the bare words `inf`, `-inf` or `nan` is read (`_spelled`), and `ANSWER_TEXT`
    keeps its text."""
    try:
        r.read()
    except httpx.HTTPError as exc:
        raise AnswerUnread(r.status_code, f"its body was cut short ({type(exc).__name__})") from exc
    if not r.content.strip():
        raise AnswerUnread(r.status_code, "its body was empty where JSON was due")
    try:
        body = r.json()
    except RecursionError as exc:
        raise AnswerUnread(r.status_code, "it is nested deeper than Python's JSON reader reads "
                                          "(about 10,000 levels)") from exc
    except ValueError as exc:
        try:
            body, text = _spelled(r.content)
        except (ValueError, RecursionError):
            raise AnswerUnread(r.status_code, f"it is not JSON ({type(exc).__name__}){_file_type(r)}") from exc
        ANSWER_TEXT.set(text)
    if not isinstance(body, dict):
        raise AnswerUnread(r.status_code, f"it is JSON but not an object ({type(body).__name__})")
    return body


#: The mark that `Client.call` puts on the error for an error status: the reason of Proxmox, which `vendor_said`
#: reads. The error of a login never has this mark, because no door repeats the body of a login.
VENDOR_SAID = "proximo_vendor_said"


def _status_line_reason(r: httpx.Response) -> str | None:
    """The reason that Proxmox wrote in the status line, else None.

    HTTP/2 has no such text, and the standard words of a status (`Unauthorized`) are not a reason. PVE and PMG
    put the refusal of a token or a ticket in this line, with an empty body (`PVE::APIServer::AnyEvent`)."""
    try:
        line = r.extensions.get("reason_phrase", b"").decode("utf-8").strip()
    except UnicodeDecodeError:
        return None
    return None if line.lower() in ("", httpx.codes.get_reason_phrase(r.status_code).lower()) else line


def _vendor_reason(r: httpx.Response) -> dict[str, Any]:
    """The reason of Proxmox for an error status, as facts that a program reads.

    The facts are:

    - `ran`: false;
    - `status`;
    - `message`: the JSON `message` of PVE and PMG, or the whole body text of PBS and PDM. For an empty body,
      it is the reason in the status line;
    - `errors`: the text for each parameter, as the JSON `errors` names it.

    The values of Proxmox stay whole. A body that the client cannot read gives a null `message` and `unread`, which
    says why and never holds the body. Such a body is cut short, is not text, or is empty with no reason in the
    status line."""
    facts: dict[str, Any] = {"ran": False, "status": r.status_code, "message": None, "errors": {}}
    try:
        r.read()
    except httpx.HTTPError as exc:
        return {**facts, "unread": f"its body was cut short ({type(exc).__name__})"}
    if not r.content.strip():
        line = _status_line_reason(r)
        return {**facts, "message": redact(line)} if line else {**facts, "unread": "its body was empty"}
    try:
        text = r.content.decode("utf-8")
    except UnicodeDecodeError:
        return {**facts, "unread": "its body is not text (not UTF-8)"}
    try:
        body = json.loads(text)
    except (ValueError, RecursionError):
        body = None
    errors = body.get("errors") if isinstance(body, dict) else None
    if (isinstance(body, dict) and isinstance(body.get("message"), str) and
            (errors is None or (isinstance(errors, dict) and all(isinstance(v, str) for v in errors.values())))):
        return {**facts, "message": redact(body["message"]),
                "errors": {name: redact(why) for name, why in (errors or {}).items()}}
    return {**facts, "message": redact(text)}


#: The whole text of a 403 that names no grant. PVE and PMG send it when the check gives nothing more
#: (`PVE::Exception::raise_perm_exc`). PBS and PDM always send it (`proxmox-rest-server`).
BARE_REFUSAL = "permission check failed"


def names_no_grant(exc: BaseException) -> bool:
    """True when Proxmox answered 403 and its text says only that the permission check failed."""
    said = vendor_said(exc) or {}
    message = said.get("message")
    return (said.get("status") == 403 and not said.get("errors") and isinstance(message, str)
            and message.strip().lower() == BARE_REFUSAL)


def vendor_said(exc: BaseException) -> dict[str, Any] | None:
    """The reason of Proxmox for an error status (`_vendor_reason`), or None for any other failure."""
    said = getattr(exc, VENDOR_SAID, None)
    return said if isinstance(said, dict) else None


def vendor_words(exc: BaseException) -> str | None:
    """The reason of Proxmox in one sentence, which each door says, or None for any other failure.

    The sentence gives the status, the message and the error of each parameter by its name. Else it says that the
    client could not read the reason. After a refusal that names no grant, it gives the rule that Proxmox publishes
    for the call (`permissions`, which the engine adds).

    The words of Proxmox stay as the facts hold them. Only a registered secret and the password of a URL are
    redacted. A newline shows as its escape, so the sentence is one line. Only the part that Proximo writes goes
    through `safe_text`."""
    said = vendor_said(exc)
    if said is None:
        return None
    if "unread" in said:
        return safe_text(f"the vendor answered HTTP {said['status']} and its reason could not be read: "
                         f"{said['unread']}")

    def line(text: str) -> str:
        return text.replace("\n", "\\n")
    errors = "; ".join(f"{line(name)}: {line(why)}" for name, why in said["errors"].items())
    return (safe_text(f"the vendor answered HTTP {said['status']}:") + f" {line(said['message'])}"
            + (f" ({errors})" if errors else "")
            + (f" (Proxmox publishes this rule for the call: {said['permissions']})" if "permissions" in said else ""))


class Client:
    """A client with one method, `call(method, path, params) -> data`, for the four products."""

    def __init__(self, config: Remote):
        self.config = config
        self.spec = _spec(config.product)
        self._ticket: str | None = None
        self._csrf: str | None = None
        self._lock = threading.Lock()
        # The client normalizes the URL here, at its one point of use, so each Remote dials the same root.
        self._client = httpx.Client(base_url=_base_url(config.base_url), verify=_verify(config),
                                    timeout=config.timeout or self.spec["timeout"])

    # --- proving who is asking -------------------------------------------------------------------

    def _headers(self, mutation: bool) -> dict[str, str]:
        if self.spec["auth"] == "token":
            # The client reads the served file at call time, never logs it, and registers it with the scrubber.
            # The file holds a token or a ticket. `credential.served_credential` reads it, as the arm check also does.
            # A ticket goes as the cookie of Proxmox, with its CSRF token on a mutation. A dead ticket does not arm.
            # For a dead ticket, the client sends the read-only token if the config gives one.
            # If the config gives none, it sends the ticket as it is, and Proxmox answers 401.
            kind, cred = credential.served_credential(self.config.token_path)
            if kind == "ticket":
                prefix = credential.TICKET_PREFIX[self.config.product]
                # A ticket goes only to the box that issued it. The arm check refuses a ticket for another box or
                # product, and the client must also do so. Else a served file that two products share would give
                # the session of one box to the other. For a wrong box or a dead ticket, the client sends the
                # read-only token if the config gives one. With no such token, it refuses a ticket for another box.
                age = time.time() - cred["issued"]
                dead = age < 0 or age >= credential.TICKET_LIFETIME            # from the future is not trusted either
                elsewhere = cred["prefix"] != prefix or cred["box"] != credential.remote_url(self.config.base_url)
                if dead or elsewhere:
                    if self.config.readonly_source:
                        what = f"{self.config.product.upper()} read-only token file"
                        token = read_secret(self.config.readonly_source, what, floor=True)   # sent: the floor applies
                        return {"Authorization": self.spec["header"].format(t=token)}
                    if elsewhere:
                        raise ProximoError("the served ticket is for another box or product and is not sent here")
                headers = {"Cookie": f"{prefix}AuthCookie={cred['ticket']}"}
                if mutation:
                    headers["CSRFPreventionToken"] = cred["csrf"]
                return headers
            if kind == "unreadable" and credential.raw_is_ticket_shaped(self.config.token_path):
                raise ProximoError(f"the served credential cannot be sent: {cred}")   # a malformed ticket file
            # A missing or unreadable token file raises here, and the ledger records the error.
            token = served_secret(self.config, f"{self.config.product.upper()} token file")
            return {"Authorization": self.spec["header"].format(t=token)}
        self._ensure_ticket()
        headers = {"Cookie": f"PMGAuthCookie={self._ticket}"}
        if mutation:
            headers["CSRFPreventionToken"] = self._csrf or ""
        return headers

    def _login(self, again: bool = False) -> None:
        """Log in to pmg with `POST /access/ticket`. The password goes to no file, and to no other function but the
        redaction.

        On an error status, the function marks the error with that status (`login_words`), never with the body."""
        username, password = pmg_login(self.config)
        r = self._client.post("/access/ticket", data={"username": username, "password": password})
        try:
            r.raise_for_status()
        except httpx.HTTPStatusError as exc:
            vars(exc)[LOGIN_REFUSED] = {"status": r.status_code, "again": again}
            raise
        data = r.json()["data"]
        self._ticket, self._csrf = data["ticket"], data["CSRFPreventionToken"]
        register_secret(self._ticket)  # the session secrets of Proxmox, which no error can hold
        register_secret(self._csrf)

    def _ensure_ticket(self) -> None:
        # A second check under the lock stops two threads that see no ticket from both logging in.
        if self._ticket is None:
            with self._lock:
                if self._ticket is None:
                    self._login()

    def _relogin(self) -> None:
        with self._lock:
            self._ticket = self._csrf = None
            self._login(again=True)

    # --- the call --------------------------------------------------------------------------------

    def call(self, method: str, path: str, params: dict[str, Any] | None = None) -> Any:
        params = dict(params or {})
        mutation = method != "GET"
        ANSWER_TEXT.set(None)
        ANSWER_DIGEST.set(None)
        r = self._client.send(self._before_the_wire(lambda: self._request(method, path, params,
                                                                          self._headers(mutation))), stream=True)
        if r.status_code == 401 and self.spec["auth"] == "ticket":
            # The ticket is expired, so this is not a refusal: drop it, log in one more time and try one more time.
            r.close()

            def again() -> httpx.Request:
                self._relogin()
                return self._request(method, path, params, self._headers(mutation))
            r = self._client.send(self._before_the_wire(again), stream=True)
        # Read the status first, then the body. A 2xx says that Proxmox took the call. A body that the client then
        # cannot read (cut short, too deep, not JSON) gives `AnswerUnread`, never a failure of the call.
        # An error status says that Proxmox did not take the call. Its body is the reason, which the error carries
        # (`vendor_said`). A body that the client cannot read does not change this.
        try:
            if not r.is_success:
                said = _vendor_reason(r)
                try:
                    r.raise_for_status()
                except httpx.HTTPStatusError as exc:
                    vars(exc)[VENDOR_SAID] = said
                    raise
            body = _read_answer(r)
        finally:
            r.close()
        data = body.get("data")
        if isinstance(data, dict) and isinstance(body.get("digest"), str) and "digest" not in data:
            # Put the digest inside its record. PVE puts the digest of a config record there. PBS and PDM put it
            # beside the record, `{"data": record, "digest": hex}`. The plan, the lock and the restore use one form.
            data = {**data, "digest": body["digest"]}
        elif not isinstance(data, dict) and isinstance(body.get("digest"), str):
            ANSWER_DIGEST.set(body["digest"])
        return data

    @staticmethod
    def _before_the_wire(build: Callable[[], httpx.Request]) -> httpx.Request:
        """Build the request before the client sends anything: read the credential, log in, encode the body.

        Each failure here gets the mark `NOT_SENT`, because nothing of this call reached Proxmox. No door can
        then say that it did (`change.delivery_of`)."""
        try:
            return build()
        except Exception as exc:
            with contextlib.suppress(TypeError):           # an exception with no __dict__ keeps no mark
                vars(exc)[NOT_SENT] = True
            raise

    def _request(self, method: str, path: str, params: dict[str, Any], headers: dict[str, str]) -> httpx.Request:
        if method in ("GET", "DELETE"):
            # Each product takes these parameters in the query, so one line of code builds it.
            request = self._client.build_request(method, path, headers=headers, params=_form(params))
        elif method not in ("POST", "PUT"):
            raise ProximoError(f"{method} is not a method this wire sends")
        elif self.spec["body"] == "json":
            request = self._client.build_request(method, path, headers=headers, json=params)
        else:
            request = self._client.build_request(method, path, headers=headers, data=_form(params))
        return request                                      # `call` sends it with stream=True: status before body


#: The mark that `Client._login` puts on the error of a refused login. It holds the status, and whether the login
#: followed a 401 for the call (an expired ticket). It never holds the body of the login.
LOGIN_REFUSED = "proximo_login_refused"


def login_words(exc: BaseException) -> str | None:
    """The sentence that each door says when Proxmox refused the ticket login, else None.

    Proxmox answered, so it is reachable. The client did not send the call with a ticket, so the call did not run.
    The sentence gives only the status of the login, never its body."""
    mark = getattr(exc, LOGIN_REFUSED, None)
    if not isinstance(mark, dict):
        return None
    if mark["again"]:
        return (f"the vendor refused the login with HTTP {mark['status']} after it answered the call HTTP 401 (its "
                "ticket had run out): the call was not sent again, so it did not run")
    return f"the vendor refused the login with HTTP {mark['status']}: the call was not sent, so it did not run"


def _verify(config: Remote) -> Any:
    """The TLS check of a remote, which fails closed.

    A pin wins over a CA bundle, and a CA bundle wins over the system store. Proximo refuses a client with no check."""
    if not config.tls_strict and (config.fingerprint or not config.ca_bundle):
        # `tls_strict = false` applies only to a CA bundle: a pin replaces the chain checks, and the system store
        # is not an internal CA. The client refuses and does not ignore it, so no operator thinks that it applied.
        raise ProximoError("`tls_strict = false` relaxes the X509 checks of a CA bundle and nothing else: give "
                           "this remote `ca_bundle` and no `fingerprint`, or remove `tls_strict`")
    if config.fingerprint:
        # The client enforces the pin: a match of the exact SHA-256 of the certificate replaces the CA and hostname
        # checks, before it sends the credential. A bad pin gives a refusal here, never a client with no pin.
        try:
            return fingerprint_pinned_context(config.fingerprint)
        except ValueError as e:
            raise fingerprint_refused(config.product.upper(), e) from e
    verify: bool | str = config.ca_bundle if config.ca_bundle else config.verify_tls
    if verify is False:
        raise ProximoError(
            f"refusing to send the {config.product.upper()} credential over unverified TLS: give this remote "
            "`fingerprint` (the SHA-256 of the server certificate, the strongest for a self-signed host), "
            "`ca_bundle` (its CA), or `verify_tls = true`. A read-only token is a credential also. It must not "
            "cross a channel that is not verified."
        )
    return httpx_verify(verify, strict=config.tls_strict) if isinstance(verify, str) else verify


def client(product: str, config: Remote) -> Client:
    """The client for one remote.

    `product` is the product of the row that the caller resolved. The function refuses a remote of a
    different product. Else Proximo would govern and record a call as `pbs`, but send it to a pve host with
    the pve token."""
    if config.product != product:
        raise ProximoError(f"the path is of {product}, and the remote is {config.product}")
    return Client(config)
