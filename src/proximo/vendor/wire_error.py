"""What a failure leaves on a row of the ledger: its type, the status of Proxmox, and the fault of a certificate."""
from __future__ import annotations

import ssl
from typing import Any

from proximo.vendor.tls import PinMismatch


def _said_by(exc: BaseException, dotted: str) -> Any:
    """The attribute `dotted` of `exc`: a status as an int, any other value as text.

    The result is None when the attribute is absent, has another type, or raises. The function never raises."""
    try:
        value: Any = exc
        for name in dotted.split("."):
            value = getattr(value, name)
        if dotted.endswith("status_code") or dotted == "status":   # an int (an IntEnum is one), but not a bool
            return None if isinstance(value, bool) or not isinstance(value, int) else int(value)
        return value if isinstance(value, str) else None
    except Exception:  # noqa: BLE001 -- the attribute is absent, or the read or the conversion raises
        return None


def wire_error(exc: BaseException) -> dict[str, Any]:
    """What a failure leaves on a ledger row: the type of the exception and, when Proxmox answered, the HTTP status.

    The type alone ("HTTPStatusError") cannot tell a 403 (a missing privilege) from a 500 (Proxmox failed) or a
    404 (no such guest). The number is no locator and no secret. The row does not keep the message, which holds the
    request URL. A `response` that raises, or a status that is not an int, leaves only the type. Each ledger row
    that names an error builds it here, so each row holds the same facts.

    The type cannot show a TLS failure: a wrong pin, an untrusted CA and a dead port all give "ConnectError". The
    function thus also names the certificate error below the transport error, with what it holds that is no locator
    and no secret:

    - the two fingerprints of a pin mismatch;
    - the OpenSSL code of a verify failure, with the reason of OpenSSL for it.

    The reason comes from a table here, never from the exception. Python adds the dialed host to the messages of
    a hostname, email or IP mismatch, and anyone can build a message. A code that the table does not have stays
    alone. The function never raises."""
    status = _said_by(exc, "response.status_code")
    if status is None:
        status = _said_by(exc, "status")             # a 2xx with a body that cannot be read (`wire.AnswerUnread`)
    why = _said_by(exc, "why")                       # what is wrong with that body, never the body
    return {"error": type(exc).__name__, **({"status": status} if status is not None else {}),
            **({"answer": f"unread: {why}"} if isinstance(why, str) else {}), **_tls_cause(exc)}


_STATIC_REASONS = {   # the texts of `X509_verify_cert_error_string` of OpenSSL
    2: 'unable to get issuer certificate',
    7: 'certificate signature failure',
    9: 'certificate is not yet valid',
    10: 'certificate has expired',
    18: 'self-signed certificate',
    19: 'self-signed certificate in certificate chain',
    20: 'unable to get local issuer certificate',
    21: 'unable to verify the first certificate',
    24: "issuer certificate doesn't have a public key",
    26: 'unsuitable certificate purpose',
    27: 'certificate not trusted',
    28: 'certificate rejected',
    32: 'key usage does not include certificate signing',
    79: 'invalid CA certificate',
    80: 'Path length invalid for non-CA cert',
    81: 'Path length given without key usage keyCertSign',
    82: 'Key usage keyCertSign invalid for non-CA cert',
    83: 'Issuer name empty',
    84: 'Subject name empty',
    85: 'Missing Authority Key Identifier',
    86: 'Missing Subject Key Identifier',
    87: 'Empty Subject Alternative Name extension',
    88: 'Subject empty and Subject Alt Name extension not critical',
    89: 'Basic Constraints of CA cert not marked critical',
    90: 'Authority Key Identifier marked critical',
    91: 'Subject Key Identifier marked critical',
    92: 'CA cert does not include key usage extension',
    93: 'Using cert extension requires at least X509v3',
    94: 'Certificate public key has explicit ECC parameters',
}


def _tls_cause(exc: BaseException) -> dict[str, Any]:
    """The certificate error in the chain of `exc` (httpx wraps httpcore, which wraps ssl), else an empty dict.

    The walk has a limit of 16 and stops at a cycle. An error that raises on a read gives an empty dict."""
    seen: set[int] = set()
    node: BaseException | None = exc
    try:
        while node is not None and id(node) not in seen and len(seen) < 16:
            seen.add(id(node))
            if isinstance(node, PinMismatch):
                return {"tls": "pin mismatch", "pinned": str(node.pinned), "observed": node.observed}
            if isinstance(node, ssl.SSLCertVerificationError):
                code = getattr(node, "verify_code", None)
                code = code if isinstance(code, int) and not isinstance(code, bool) else None
                return {"tls": "certificate not verified", **({"verify_code": code} if code is not None else {}),
                        **({"verify_message": _STATIC_REASONS[code]} if code in _STATIC_REASONS else {})}
            node = node.__cause__ or node.__context__
    except Exception:  # noqa: BLE001, S110 -- the ledger writes a row for any error
        pass
    return {}
