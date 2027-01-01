"""A TLS failure names itself: the pin the remote no longer presents, or why its certificate did not verify.

PVE renews the certificate of a node on its own, and then a pin does not match. If the failure has no
name, each call reads "ConnectError" until an operator runs openssl by hand. The doctor and each row
carry the kind of the failure and a reason from a table. They do not carry the text of the exception,
because it can name the destination. These tests drive real TLS on a loopback socket through the doctor,
end to end, never a built exception chain: the shape is what httpx makes of what ssl raises, and only the
wire knows it.
"""
from __future__ import annotations

import datetime
import hashlib
import http.server
import ipaddress
import json
import ssl
import threading

import pytest

from proximo.vendor.wire_error import wire_error

x509 = pytest.importorskip("cryptography.x509")
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec  # noqa: E402
from cryptography.x509.oid import NameOID  # noqa: E402

from proximo.doctor import doctor  # noqa: E402

_DAY = datetime.timedelta(days=1)


def _cert(name: str, *, san_ip: str, issuer=None, ca: bool = False):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    now = datetime.datetime.now(datetime.UTC)
    signer_key, signer_name = (issuer[1], issuer[0].subject) if issuer else (key, subject)
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(signer_name)
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - _DAY).not_valid_after(now + _DAY)
         .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(san_ip))]), False)
         # SKI and AKI as PVE writes them: without them a strict verifier stops at "Missing Authority
         # Key Identifier" before it reaches the keyUsage check.
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(signer_key.public_key()), False))
    if ca:
        # PVE's own root: CA:TRUE, critical, and no keyUsage (the shape of a stock cluster).
        b = b.add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    return b.sign(signer_key, hashes.SHA256()), key


def _pem(cert) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


class _Version(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 -- the stdlib's name
        body = b'{"data":{"version":"9.2","release":"9.2"}}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


@pytest.fixture
def serve(tmp_path):
    """Serve `/version` over TLS on a loopback port with the given leaf; yield its base URL."""
    servers = []

    def start(leaf, key, chain=()):
        crt, k = tmp_path / f"leaf{len(servers)}.pem", tmp_path / f"key{len(servers)}.pem"
        crt.write_bytes(_pem(leaf) + b"".join(_pem(c) for c in chain))
        k.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
        srv = http.server.HTTPServer(("127.0.0.1", 0), _Version)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(crt, k)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        servers.append(srv)
        return f"https://127.0.0.1:{srv.server_address[1]}/api2/json"

    yield start
    for s in servers:
        s.shutdown()


@pytest.fixture
def remote_of(tmp_path, estate):
    """Make the estate one pve remote (`lab/pve`) at `url`, with a pin or a CA bundle, and run the
    doctor. `strict` is the TOML boolean of the field `tls_strict`."""
    token = tmp_path / "token"
    token.write_text("tls@pve!t=" + "0" * 64 + "\n")
    token.chmod(0o600)

    def run(url, *, pin=None, ca=None, strict=None):
        more = {"fingerprint": pin, "ca_bundle": ca, "tls_strict": strict}
        estate.one("pve", base_url=url, token_path=str(token), **{k: v for k, v in more.items() if v is not None})
        report = doctor.run()
        flag = next((f for f in report["flags"] if f.startswith("lab/pve (pve): no reach")), None)
        return report["sites"]["lab"]["pve"]["reach"]["version"], flag, report

    return run


def test_a_pin_the_remote_no_longer_presents_names_both_fingerprints(serve, remote_of):
    leaf, key = _cert("pve0", san_ip="127.0.0.1")
    url = serve(leaf, key)
    presented = hashlib.sha256(leaf.public_bytes(serialization.Encoding.DER)).hexdigest()
    version, flag, _ = remote_of(url, pin="AB:" * 31 + "AB")
    assert version["tls"] == "pin mismatch"
    assert version["observed"] == presented and version["pinned"] == "ab" * 32
    assert presented in flag and "ab" * 32 in flag and "re-pin" in flag, flag


def test_the_right_pin_reaches_the_remote(serve, remote_of):
    leaf, key = _cert("pve0", san_ip="127.0.0.1")
    url = serve(leaf, key)
    version, flag, _ = remote_of(url,
                                       pin=hashlib.sha256(leaf.public_bytes(serialization.Encoding.DER)).hexdigest())
    assert version == "9.2" and flag is None


def test_an_untrusted_certificate_says_why_it_did_not_verify(serve, remote_of, tmp_path):
    leaf, key = _cert("pve0", san_ip="127.0.0.1")
    other, _ = _cert("someone-else", san_ip="127.0.0.1", ca=True)
    url = serve(leaf, key)
    (tmp_path / "other.pem").write_bytes(_pem(other))
    version, flag, _ = remote_of(url, ca=str(tmp_path / "other.pem"))
    assert version["tls"] == "certificate not verified"
    assert isinstance(version["verify_code"], int) and version["verify_message"], version
    assert version["verify_message"] in flag, flag


def test_the_stock_pve_root_is_named_when_a_strict_interpreter_refuses_it(serve, remote_of, tmp_path):
    """A CA bundle holds PVE's root (CA:TRUE, no keyUsage). Where the interpreter verifies strictly, the
    doctor says the reason OpenSSL gives. Python 3.13 sets VERIFY_X509_STRICT by default. Where the
    interpreter does not verify strictly, the same bundle reaches the remote."""
    root, root_key = _cert("pve-root-ca", san_ip="127.0.0.1", ca=True)
    leaf, key = _cert("pve0", san_ip="127.0.0.1", issuer=(root, root_key))
    url = serve(leaf, key)
    (tmp_path / "pve-root-ca.pem").write_bytes(_pem(root))
    version, flag, _ = remote_of(url, ca=str(tmp_path / "pve-root-ca.pem"))
    if ssl.create_default_context().verify_flags & ssl.VERIFY_X509_STRICT:
        assert version["tls"] == "certificate not verified"
        assert "key usage" in version["verify_message"], version
        assert "key usage" in flag, flag
    else:
        assert version == "9.2" and flag is None


def test_a_name_mismatch_keeps_the_code_and_never_the_destination(serve, remote_of, tmp_path):
    """The axis the other cases do not vary: OpenSSL's hostname and IP mismatch messages are the
    ones Python appends the destination to. A cert for another address, trusted as its own anchor, is
    refused by name. The row keeps the code and no part of the address it dialed."""
    leaf, key = _cert("elsewhere", san_ip="192.0.2.10")
    url = serve(leaf, key)
    (tmp_path / "elsewhere.pem").write_bytes(_pem(leaf))
    version, flag, report = remote_of(url, ca=str(tmp_path / "elsewhere.pem"))
    assert version["tls"] == "certificate not verified"
    assert version["verify_code"] in (62, 64) and "verify_message" not in version, version
    assert "127.0.0.1" not in json.dumps(version) and "127.0.0.1" not in flag, flag


# ---- tls_strict = false: the operator's opt-in for PVE's own root ----

def _stock_root(serve, tmp_path):
    root, root_key = _cert("pve-root-ca", san_ip="127.0.0.1", ca=True)
    leaf, key = _cert("pve0", san_ip="127.0.0.1", issuer=(root, root_key))
    (tmp_path / "pve-root-ca.pem").write_bytes(_pem(root))
    return serve(leaf, key), str(tmp_path / "pve-root-ca.pem")


def test_tls_strict_false_trusts_the_stock_pve_root_and_says_so(serve, remote_of, tmp_path):
    url, root = _stock_root(serve, tmp_path)
    version, flag, report = remote_of(url, ca=root, strict=False)
    assert version == "9.2" and flag is None, (version, flag)
    assert report["sites"]["lab"]["pve"]["tls_strict"] is False
    assert any("tls_strict=false" in f for f in report["flags"]), report["flags"]


def test_tls_strict_false_still_checks_the_name(serve, remote_of, tmp_path):
    """Strictness off is not verification off: a certificate for another address is refused."""
    leaf, key = _cert("elsewhere", san_ip="192.0.2.10")
    url = serve(leaf, key)
    (tmp_path / "elsewhere.pem").write_bytes(_pem(leaf))
    version, _, _ = remote_of(url, ca=str(tmp_path / "elsewhere.pem"), strict=False)
    assert version["tls"] == "certificate not verified" and version["verify_code"] in (62, 64), version


@pytest.mark.parametrize("pin", [None, "AB:" * 31 + "AB"])
def test_tls_strict_false_without_a_ca_bundle_refuses_instead_of_meaning_nothing(serve, remote_of, pin):
    leaf, key = _cert("pve0", san_ip="127.0.0.1")
    url = serve(leaf, key)
    version, _, _ = remote_of(url, pin=pin, strict=False)
    assert version["error"] == "refused" and "`tls_strict = false` relaxes" in version["reason"], version


def test_a_remote_reads_tls_strict_from_its_toml_bool(tmp_path):
    from proximo.vendor import wire  # noqa: PLC0415
    token = tmp_path / "token"
    token.write_text("t@pve!x=" + "0" * 64 + "\n")
    token.chmod(0o600)
    base = {"product": "pve", "base_url": "https://192.0.2.10:8006/api2/json", "token_path": str(token),
            "ca_bundle": "x.pem"}
    assert wire.remote("lab", "edge", {**base, "tls_strict": False}).tls_strict is False
    assert wire.remote("lab", "edge", base).tls_strict is True


# ---- a message is text anyone could build; the row reads a table ----

def _verify_error(code, message):
    e = ssl.SSLCertVerificationError(1, "certificate verify failed")
    e.verify_code, e.verify_message = code, message
    return e


def test_an_unknown_code_keeps_the_code_and_never_the_message():
    row = wire_error(_verify_error(99, "Hostname mismatch, certificate is not valid for 'node7.example.invalid'."))
    assert row == {"error": "SSLCertVerificationError", "tls": "certificate not verified", "verify_code": 99}


def test_a_known_code_carries_the_openssl_reason_not_the_exception_text():
    row = wire_error(_verify_error(92, "planted: node7.example.invalid"))
    assert row["verify_message"] == "CA cert does not include key usage extension", row


@pytest.mark.parametrize("code", [None, True, "92"])
def test_a_code_that_is_not_an_int_is_no_code(code):
    row = wire_error(_verify_error(code, "planted: node7.example.invalid"))
    assert "verify_code" not in row and "verify_message" not in row, row


def test_a_hand_built_error_with_no_attributes_or_one_that_raises_still_leaves_a_row():

    class Raises(ssl.SSLCertVerificationError):
        @property
        def verify_code(self):
            raise RuntimeError("a property that will not say")

    assert wire_error(ssl.SSLCertVerificationError("boom"))["tls"] == "certificate not verified"
    assert wire_error(Raises("boom")) == {"error": "Raises"}
