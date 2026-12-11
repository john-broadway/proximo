"""Four minors: how `said` shows a hidden character, the argparse
`error:` line through the seal on the shell and on the network doors, and a lone surrogate in argv."""
from __future__ import annotations

import asyncio
import contextlib
import io
import os
import re

import pytest

from proximo.core.doors import cli
from proximo.core.doors import mcp as door
from proximo.core.engine import rawdoor

H = "a\u202eb\U000e0041c\x1b[31md"          # a right-to-left override, a tag character, an ANSI escape
RAW = ("\u202e", "\U000e0041", "\x1b")


def _shell(argv: list[str]) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(argv)
        except SystemExit as e:
            code = e.code
    return code, out.getvalue() + err.getvalue()


@pytest.fixture
def env_free(monkeypatch, tmp_path):
    for var in [v for v in os.environ if v.startswith("PROXIMO_") and v != "PROXIMO_ENV_FILE"]:
        monkeypatch.delenv(var)
    monkeypatch.setenv("PROXIMO_AUDIT_LOG", str(tmp_path / "audit.log"))
    return tmp_path


@pytest.fixture
def registry(env_free, monkeypatch):
    path = env_free / "targets.toml"
    path.write_text('[targets.east]\nkind = "pve"\nbase_url = "https://east.invalid:8006/api2/json"\n')
    monkeypatch.setenv("PROXIMO_TARGETS", str(path))


# --- M1: a hidden character is shown as ONE escape, as every other site shows it ----------------------

ESC_H = "a\\u202eb\\U000e0041c\\x1b[31md"          # what `plain` gives for H: one backslash each


def test_said_shows_a_hidden_character_as_one_escape_inside_the_quotes():
    assert rawdoor.said(H) == "'" + ESC_H + "'"
    assert rawdoor.said(H) == "'" + rawdoor.plain(H) + "'"


def test_said_keeps_a_quote_and_a_backslash_apart_from_their_escapes():
    assert rawdoor.said("it's") == '"it\'s"'                       # a quote: the other quote wraps it
    assert rawdoor.said("a'b\"c") == "'a\\'b\"c'"                  # both quotes: the backslash marks the one
    assert rawdoor.said("a\\b") == "'a\\\\b'"                      # a literal backslash is two characters


def test_a_literal_backslash_u202e_does_not_say_what_a_real_override_says():
    real = rawdoor.said("x\u202ey")
    spelled = rawdoor.said("x\\u202ey")                             # backslash, u, 2, 0, 2, e: six plain characters
    assert real == "'x\\u202ey'"
    assert spelled == "'x\\\\u202ey'"
    assert real != spelled


def test_the_shell_says_a_target_with_a_hidden_character_as_one_escape(registry):
    got, said = _shell(["pve", "GET", "/version", "--target", H])
    assert got == cli.EXIT_USAGE
    assert "unknown target '" + ESC_H + "'" in said, said
    assert "\\\\u202e" not in said


def test_a_tool_door_says_a_target_with_a_hidden_character_as_one_escape(registry):
    server = door.build_server()
    with pytest.raises(Exception) as e:
        asyncio.run(server.call_tool("proximo_read", {"plane": "pve", "path": "/version", "target": H}))
    assert "unknown target '" + ESC_H + "'" in str(e.value), str(e.value)
    assert "\\\\u202e" not in str(e.value)


def test_a_target_of_a_quote_is_said_whole_on_the_shell(registry):
    got, said = _shell(["pve", "GET", "/version", "--target", "it's"])
    assert got == cli.EXIT_USAGE and "unknown target \"it's\"" in said, said


# --- M2: argparse's own `error:` line, where it quotes an argv item bare, goes through the seal -----------

#: an "ambiguous option" message quotes the operator's argv bare, not by its repr; `mint` has two options that
#: share a prefix. Exit 2 is argparse's own, and what the shell has always returned for it.
AMBIGUOUS = {
    "--token=<H>": lambda v: ["mint", "pve", "--token=" + v],
    "--to=<H> (a shorter prefix of the same two)": lambda v: ["mint", "pve", "--to=" + v],
}


@pytest.mark.parametrize("site", AMBIGUOUS, ids=AMBIGUOUS)
def test_an_argparse_error_that_quotes_argv_bare_is_sealed(env_free, site):
    got, said = _shell(AMBIGUOUS[site](H))
    assert got == 2, said[:300]
    assert "error: ambiguous option" in said and "could match" in said, said[:300]
    assert not any(ch in said for ch in RAW), said[:300]
    assert "\\u202e" in said and "\\x1b" in said                      # shown as their escapes, not dropped


@pytest.mark.parametrize("site", AMBIGUOUS, ids=AMBIGUOUS)
def test_the_exit_of_an_argparse_error_is_unchanged_for_a_plain_value(env_free, site):
    got, said = _shell(AMBIGUOUS[site]("plain"))
    assert got == 2 and "could match" in said and "=plain could match" in said, said[:300]


# --- M3: the network doors' parser is the shell's parser ---------------------------------------------------

def _network_mains():
    from proximo.core.doors import http, mcphttp
    from proximo.core.doors.a2a import door as a2a
    return {"proximo-http": http.main, "proximo-mcp-http": mcphttp.main, "proximo-a2a": a2a.main}


def _door(main, argv: list[str]) -> tuple[int, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(argv)
    return code, out.getvalue() + err.getvalue()


@pytest.mark.parametrize("prog", ["proximo-http", "proximo-mcp-http", "proximo-a2a"])
def test_a_network_doors_unknown_argument_is_sealed(env_free, prog):
    got, said = _door(_network_mains()[prog], ["--nope=" + H])
    assert got == 3, said[:300]                                      # the code a bad argument already got
    assert "unrecognized arguments" in said and "\\u202e" in said, said[:300]
    assert not any(ch in said for ch in RAW), said[:300]


@pytest.mark.parametrize("prog", ["proximo-http", "proximo-mcp-http", "proximo-a2a"])
def test_a_network_doors_60000_character_argument_stays_within_the_bound(env_free, prog):
    got, said = _door(_network_mains()[prog], ["--nope=" + "Z" * 60_000])
    assert got == 3 and "unrecognized arguments" in said, said[:300]
    assert max((len(m) for m in re.findall("Z+", said)), default=0) <= 128
    assert "and 1 more, sha256:" in said, said[:300]                 # said by its count and fingerprint


def test_the_network_doors_parser_is_the_shells_class():
    import inspect

    from proximo.core.doors import network
    assert cli._Parser is network.SealedParser
    assert "argparse.ArgumentParser(" not in inspect.getsource(network)


# --- M4: text that cannot be encoded is said once; a file path with the same byte still opens --------------

BOX = "https://unreachable.invalid:8006/api2/json"
S = "a\udcffb"                                  # what a non-UTF-8 argv byte becomes


def _sentences(said: str) -> list[str]:
    return [line for line in said.splitlines() if line.strip()]


@pytest.fixture
def fed(env_free, monkeypatch):
    """A box the estate memory has been fed from, so `where` and `uses` reach their query."""
    from proximo.core.engine import engine
    from proximo.core.engine.ledger import LedgerConfig
    from proximo.core.vendor import wire

    class _Vendor:
        def call(self, method, path, params=None):
            return [{"id": "node/pve1", "type": "node", "node": "pve1", "status": "online"}]

    monkeypatch.setenv("PROXIMO_API_BASE_URL", BOX)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: _Vendor())
    engine.execute(engine.resolve("pve", "GET", "/cluster/resources"), {}, cfg=wire.Plane("pve", BOX, "/dev/null"),
                   ledger_cfg=LedgerConfig.from_env(), path="/cluster/resources")


@pytest.mark.parametrize("verb", ["where", "uses"])
def test_estate_memory_text_with_a_lone_surrogate_is_said_once_with_the_bad_argument_exit(fed, verb):
    got, said = _shell([verb, S])
    assert got == cli.EXIT_USAGE, said[:300]
    assert len(_sentences(said)) == 1 and "Traceback" not in said, said[:300]
    assert said.startswith("usage: 'utf-8' codec can't encode character '\\udcff'"), said[:300]    # `_run`'s own words
    assert all(ord(ch) < 0xD800 or ord(ch) > 0xDFFF for ch in said)      # the surrogate itself is never printed


#: what acf626bf gives for each (read there, in a clone, under PYTHONIOENCODING=ascii): the UnicodeEncodeError
#: of the print is not caught, so the process ends rc 1 with the interpreter's traceback
OUTPUT_VERBS = {"instructions": ["instructions"], "runbook show": ["runbook", "show", "drain_node"],
                "runbook list": ["runbook", "list"]}


@pytest.mark.parametrize("verb", OUTPUT_VERBS, ids=OUTPUT_VERBS)
def test_an_output_that_cannot_be_encoded_is_never_called_an_argument(env_free, monkeypatch, verb):
    folder = env_free / "books"
    folder.mkdir()
    (folder / "drain_node.md").write_text("# Caf\u00e9 drain\n\nplane: pve\n\n1. proximo_read pve GET "
                                        "/nodes/{node}/status. \u20ac\n", encoding="utf-8")
    words = env_free / "instructions.txt"
    words.write_text("Kaffee: caf\u00e9 \u20ac\n", encoding="utf-8")
    monkeypatch.setenv("PROXIMO_INSTRUCTIONS", str(words))
    monkeypatch.setenv("PROXIMO_RUNBOOKS_DIR", str(folder))
    out, err = io.TextIOWrapper(io.BytesIO(), encoding="ascii"), io.StringIO()      # PYTHONIOENCODING=ascii
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err), pytest.raises(UnicodeEncodeError) as e:
        cli.main(OUTPUT_VERBS[verb])
    assert e.value.encoding == "ascii"
    assert "argument" not in err.getvalue() and "usage" not in err.getvalue()


class _FakeVendor:
    """A real HTTP server on loopback that counts every request it is sent."""

    def __init__(self):
        import http.server
        import threading
        self.requests: list[str] = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def _answer(self):
                outer.requests.append(f"{self.command} {self.path}")
                body = b'{"data":[]}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            do_GET = do_POST = do_PUT = _answer  # noqa: N815 -- the stdlib's names

            def log_message(self, *a):
                pass

        self.server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *a):
        self.server.shutdown()
        self.server.server_close()

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.server.server_address[1]}/api2/json"


@pytest.fixture
def vendor(env_free, monkeypatch):
    token = env_free / "read.tok"
    token.write_text("op@pam!read=22222222-2222-2222-2222-222222222222")
    token.chmod(0o600)
    with _FakeVendor() as fake:
        monkeypatch.setenv("PROXIMO_API_BASE_URL", fake.url)
        monkeypatch.setenv("PROXIMO_TOKEN_PATH", str(token))
        arm = env_free / "arm.tok"                                     # armed: the served token equals the arm source
        arm.write_text(token.read_text())
        arm.chmod(0o600)
        monkeypatch.setenv("PROXIMO_ARM_SOURCE", str(arm))
        yield fake


def test_a_surrogate_in_a_query_value_is_one_sentence_exit_3_and_the_vendor_is_sent_nothing(vendor):
    ok, _ = _shell(["pve", "GET", "/cluster/resources", "type=vm"])
    assert ok == cli.EXIT_OK and len(vendor.requests) == 1               # the fake vendor answers a real read
    vendor.requests.clear()
    got, said = _shell(["pve", "GET", "/cluster/resources", "type=" + S])
    assert got == cli.EXIT_USAGE, said[:300]
    assert len(_sentences(said)) == 1 and "Traceback" not in said, said[:300]
    assert vendor.requests == []


BODY_CALLS = {
    "POST": ["pve", "POST", "/nodes/pve1/qemu/100/status/start", "--confirm", "--wait", "0", "machine=" + S],
    "PUT": ["pve", "PUT", "/nodes/pve1/qemu/100/config", "--confirm", "--wait", "0", "description=" + S],
}


@pytest.mark.parametrize("method", BODY_CALLS, ids=BODY_CALLS)
def test_a_surrogate_in_a_mutation_body_value_is_one_usage_sentence_exit_3_nothing_sent_nothing_written(
        vendor, env_free, method):
    """At acf626bf this was rc 2 "the audit ledger could not be written", with a ledger row (the reach grant;
    on PUT also the undo point) and, on PUT, one vendor read already sent."""
    ledger = env_free / "audit.log"
    got, said = _shell(BODY_CALLS[method])
    assert got == cli.EXIT_USAGE, said[:300]
    assert _sentences(said) == [said.strip()] and said.startswith("usage: 'utf-8' codec can't encode"), said[:300]
    assert vendor.requests == []
    assert not ledger.exists() or ledger.read_bytes() == b"", ledger.read_bytes()[:300]


# a path with a byte that is not UTF-8 is a path the OS opens: argv hands it over as surrogateescape
def _bad_path(directory, stem: str, suffix: str = ".pem") -> str:
    return os.fsdecode(os.fsencode(str(directory)) + b"/" + stem.encode() + b"\xff" + suffix.encode())


def _p256_pem() -> bytes:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())


def test_badge_mint_reads_a_key_whose_path_is_not_utf8_and_writes_a_jwk_whose_path_is_not_utf8(env_free):
    key = _bad_path(env_free, "k")
    with open(key, "wb") as f:
        f.write(_p256_pem())
    os.chmod(key, 0o600)
    out = _bad_path(env_free, "out", ".jwk")
    got, said = _shell(["badge", "mint", "--key", key, "--sub", "tester", "--jwk-out", out])
    assert got == cli.EXIT_OK, said[:300]
    assert os.path.exists(out) and "could not encode" not in said


def test_badge_mint_with_only_the_jwk_path_not_utf8_still_writes_it(env_free):
    key = env_free / "k.pem"
    key.write_bytes(_p256_pem())
    key.chmod(0o600)
    out = _bad_path(env_free, "o", ".jwk")
    got, said = _shell(["badge", "mint", "--key", str(key), "--sub", "tester", "--jwk-out", out])
    assert got == cli.EXIT_OK and os.path.exists(out), said[:300]


#: every flag of the shell that takes a file path, each with a path holding a non-UTF-8 byte, driven alone:
#: the exit and the words are what the same flag gives with a plain path, and never the encode sentence
PATH_FLAGS = {
    "arm --serve": lambda p: ["arm", "--serve", p],
    "disarm --serve": lambda p: ["disarm", "--serve", p],
    "audit verify --path": lambda p: ["audit", "verify", "--path", p],
}


@pytest.mark.parametrize("flag", PATH_FLAGS, ids=PATH_FLAGS)
def test_a_path_flag_takes_a_path_with_a_non_utf8_byte_as_it_takes_any_path(env_free, flag):
    plain_code, plain_said = _shell(PATH_FLAGS[flag](str(env_free / "x.f")))
    odd_code, odd_said = _shell(PATH_FLAGS[flag](_bad_path(env_free, "x", ".f")))
    assert odd_code == plain_code, (odd_code, odd_said[:300])
    assert "not text" not in odd_said and "could not encode" not in odd_said and "Traceback" not in odd_said


def test_parse_with_no_argv_reads_the_process_argv_and_bounds_what_it_quotes(monkeypatch):
    from proximo.core.doors.sealed import SealedParser
    ap = SealedParser(prog="p")
    ap.add_argument("--token-name")
    ap.add_argument("--token-file")
    monkeypatch.setattr("sys.argv", ["p", "--token=" + "Z" * 60_000])
    err = io.StringIO()
    with contextlib.redirect_stderr(err), pytest.raises(SystemExit) as e:
        ap.parse(None)
    assert e.value.code == 2 and "ambiguous option" in err.getvalue()
    assert len(err.getvalue()) < 1000, len(err.getvalue())


@pytest.mark.parametrize("prog", ["proximo-http", "proximo-mcp-http", "proximo-a2a"])
def test_a_network_door_with_a_lone_surrogate_in_an_unknown_argument_says_it_once(env_free, prog):
    got, said = _door(_network_mains()[prog], ["--nope=" + S])
    assert got == 3 and len(_sentences(said)) == 2 and "Traceback" not in said, said[:300]   # usage line, error line
    assert all(ord(ch) < 0xD800 or ord(ch) > 0xDFFF for ch in said)
