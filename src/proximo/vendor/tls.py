"""How a client verifies TLS: one reader of the `verify` setting, for each of the four products.

httpx deprecates a path string of a CA bundle in ``verify=``, and its documented replacement is an
``ssl.SSLContext``. A bool in ``verify=`` is not deprecated. Each product sends a secret over the wire, so they
share this one implementation and have the same TLS behaviour.
"""

from __future__ import annotations

import hashlib
import re
import ssl
from typing import overload


@overload
def httpx_verify(value: bool, *, strict: bool = True) -> bool: ...
@overload
def httpx_verify(value: str, *, strict: bool = True) -> ssl.SSLContext: ...
def httpx_verify(value: bool | str, *, strict: bool = True) -> bool | ssl.SSLContext:
    """Translate a verify setting into a ``verify=`` value of httpx, without the deprecated string form.

    - A ``bool`` passes through unchanged.
    - A ``str`` is the path of a CA bundle, which goes into a default SSL context (``cafile=``). The function reads
      the file now, so a bad path fails when the client is built, not at the first request.

    ``isinstance(True, str)`` is False, so a bool never takes the ``str`` branch.

    The context enables ``VERIFY_X509_PARTIAL_CHAIN``, so that each interpreter trusts exactly this file as an
    anchor. Without it, a pinned leaf certificate is not an anchor, and the check fails with "unable to get local
    issuer certificate". The pin of the leaf of a node is a robust choice with Proxmox. Proxmox makes its cluster
    CA with ``CA:TRUE`` but no ``keyUsage`` extension. A strict check rejects that CA ("CA cert does not include
    key usage extension"), with or without partial chain.

    The function leaves ``VERIFY_X509_STRICT`` as the interpreter sets it. To add the flag would break CA pins on
    an interpreter that does not set it. To clear it would relax the check with no request.
    ``strict=False`` is the request of the operator (``tls_strict = false``). The strict check of Python 3.13
    fails the root CA of a stock PVE, which has no ``keyUsage``. The CA pin is a lasting answer to leaf pins, which
    break each time Proxmox renews the certificate of a node. ``strict=False`` clears that one flag only. The chain
    must still reach this file, and the hostname or IP must still match.
    """
    if isinstance(value, str):
        ctx = ssl.create_default_context(cafile=value)
        ctx.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
        if not strict:
            ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
        return ctx
    return value


_FP_RE = re.compile(r"^[0-9a-f]{64}$")


def normalize_fingerprint(value: str) -> str:
    """The SHA-256 fingerprint of a certificate as 64 lowercase hex characters.

    The function accepts the form of the PBS GUI (AA:BB:...:FF), bare hex in either case, and white space around it.
    Any other value raises ``ValueError``, so a bad pin refuses when the client is built and never becomes "no pin".
    """
    fp = value.strip().replace(":", "").lower()
    if not _FP_RE.match(fp):
        raise ValueError(
            f"invalid certificate fingerprint {value!r}: expected the SHA-256 hash as "
            "64 hex chars, with or without colons (the form the PBS GUI displays)"
        )
    return fp


class PinMismatch(ssl.SSLCertVerificationError):
    """The server gave a certificate that is not the pinned one.

    `pinned` and `observed` are the SHA-256 hashes of a certificate that the server shows to each caller. They hold
    no secret and no locator. The error carries them, so a receipt and `doctor` can say which certificate came back.
    With that fact, an operator can tell a "ConnectError" from a need to pin again, for example after PVE renews the
    certificate of a node."""

    def __init__(self, pinned: str, observed: str | None) -> None:
        super().__init__(
            f"server certificate fingerprint mismatch: pinned {pinned}, "
            f"observed {observed or 'no certificate'}; refused before any request (token never sent)"
        )
        self.pinned, self.observed = pinned, observed


class _FingerprintPinnedContext(ssl.SSLContext):
    """An SSLContext that accepts exactly one server certificate: the one with the pinned SHA-256.

    The chain and hostname checks are off on purpose, because the pin replaces them, as ``--fingerprint`` of
    proxmox-backup-client does for a self-signed PBS. The check runs in ``wrap_socket`` after the handshake. On a
    mismatch, the socket closes before one byte of HTTP (the token header) leaves the client. Only a sync client
    reaches ``wrap_socket``. An async client uses ``wrap_bio`` and skips the check, so do not use this context there.
    """

    _pin: str  # `fingerprint_pinned_context` sets this

    def wrap_socket(self, *args, **kwargs):  # type: ignore[override]
        ssock = super().wrap_socket(*args, **kwargs)
        try:
            der = ssock.getpeercert(binary_form=True)
            observed = hashlib.sha256(der).hexdigest() if der else None
            if observed != self._pin:
                raise PinMismatch(self._pin, observed)
        except BaseException:
            ssock.close()
            raise
        return ssock


def fingerprint_pinned_context(fingerprint: str) -> ssl.SSLContext:
    """A client SSLContext that is pinned to one SHA-256 of a server certificate (see the class).

    Raises ``ValueError`` for a bad fingerprint, which each caller turns into its own error when it builds.
    """
    pin = normalize_fingerprint(fingerprint)
    ctx = _FingerprintPinnedContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False  # the pin is the identity, not the name
    ctx.verify_mode = ssl.CERT_NONE  # the pin of the exact certificate replaces the chain check
    ctx._pin = pin
    return ctx


_VTLS_FALSY = frozenset({"0", "false", "off", "no"})


def parse_verify_tls(value: object) -> bool:
    """False only for a known false value, else True, so the check stays on by default.

    The false values are a TOML bool or int (False, 0) and the strings "0", "false", "off" and "no", in any case.
    Each product reads the setting with this one function."""
    return str(value).strip().lower() not in _VTLS_FALSY
