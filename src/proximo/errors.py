"""The error that Proximo raises, the refusal that it returns, and the rules for their messages."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .secret_file import redact


class ProximoError(RuntimeError):
    """An error of operation that the caller gets, without secrets.

    The constructor passes the message through `redact`. So a registered secret or an auth header shape in an
    f-string leaves as `<redacted>`. For example, it can come from one of these:
    - an API body
    - an argv
    - a repeated request"""

    #: The number of rows of the failed call that the ledger did not take (`core/tools.run` counts them).
    rows_not_written: int = 0

    def __init__(self, *args: object) -> None:
        if args and isinstance(args[0], str):
            args = (redact(args[0]), *args[1:])
        super().__init__(*args)


def fingerprint_refused(product: str, error: ValueError) -> ProximoError:
    """Return a refusal for a bad certificate pin that names the field to fix and its form.

    `error` is the ValueError of `fingerprint_pinned_context`."""
    return ProximoError(
        f"invalid {product} `fingerprint` of the remote: expected the 64-char SHA-256 hex "
        f"digest (e.g. from `openssl x509 -fingerprint -sha256 -noout -in cert.pem`), "
        f"got: {error}"
    )


@dataclass(frozen=True)
class Refusal:
    """What Proximo says when it refuses a call: `needs` names the gate that refused, and the receipt holds `detail`."""

    needs: str
    reason: str
    detail: dict[str, Any] = field(default_factory=dict)


#: `Client.call` puts this mark on a failure that occurs before it sends the request (`_before_the_wire`).
NOT_SENT = "proximo_not_sent"
