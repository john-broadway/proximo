"""The one reader for the operator's words refuses on doubt (`operator/text_file.py`).

The variable of a words file can point at a 0600 token file, at a symlink to it or at
`/proc/self/environ`. A reader with no guard would serve each one to every client. At a named pipe,
it would hang the door with no message. The first tests here hold those cases.
"""
from __future__ import annotations

import os
import subprocess
import sys

import pytest

from proximo.operator import settings, text_file
from proximo.operator.text_file import Refused

TOKEN = "root@pam!agent=6f1c0b9e-0000-4000-8000-000000000000\n"  # noqa: S105 -- a made-up token's shape
CAP = 64


def _refusal(path, cap=CAP) -> Refused:
    with pytest.raises(Refused) as caught:
        text_file.read(str(path), cap)
    return caught.value


@pytest.fixture
def token(tmp_path, estate):
    """A credential that this process is configured to hold: the sites file names it."""
    path = tmp_path / "secrets" / "pve.token"
    path.parent.mkdir()
    path.write_text(TOKEN)
    path.chmod(0o600)
    estate.change("pve", token_path=str(path))
    return path


def test_a_plain_text_file_is_its_text(tmp_path):
    words = tmp_path / "rules.md"
    words.write_text("Every call names a target.\n")
    assert text_file.read(str(words), CAP) == "Every call names a target.\n"


def test_the_token_file_itself_is_never_served(token):
    refused = _refusal(token)
    assert (refused.kind, refused.collides) == (text_file.SECRET, "the sites file")


def test_a_symlink_to_the_token_file_is_the_same_file(token, tmp_path):
    link = tmp_path / "rules.md"
    link.symlink_to(token)
    refused = _refusal(link)
    assert (refused.kind, refused.collides) == (text_file.SECRET, "the sites file")


def test_a_hard_link_to_the_token_file_is_the_same_file(token, tmp_path):
    link = tmp_path / "rules.md"
    os.link(token, link)
    refused = _refusal(link)
    assert (refused.kind, refused.collides) == (text_file.SECRET, "the sites file")


def test_the_ledger_and_its_key_are_never_served(tmp_path, monkeypatch):
    log = tmp_path / "state" / "audit.log"
    log.parent.mkdir()
    log.write_text("{}\n")
    (log.parent / "audit.key").write_text("k" * 32)
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(log))
    monkeypatch.delenv("PROXIMO_LEDGER_KEY_PATH", raising=False)
    assert _refusal(log).collides == "PROXIMO_LEDGER_LOG"
    assert _refusal(log.parent / "audit.key").collides == "PROXIMO_LEDGER_KEY_PATH"


def test_the_words_own_variables_are_not_secrets(tmp_path, monkeypatch):
    """The instructions file may sit inside the runbooks folder, and each names itself."""
    folder = tmp_path / "words"
    folder.mkdir()
    words = folder / "rules.md"
    words.write_text("Site rules.\n")
    monkeypatch.setenv("PROXIMO_RUNBOOKS_DIR", str(folder))
    monkeypatch.setenv("PROXIMO_INSTRUCTIONS", str(words))
    assert text_file.read(str(words), CAP) == "Site rules.\n"


def test_a_folder_a_device_and_a_missing_file_are_refused_by_kind(tmp_path):
    assert _refusal(tmp_path).kind == text_file.NOT_REGULAR
    assert _refusal("/dev/null").kind == text_file.NOT_REGULAR
    assert _refusal(tmp_path / "absent.md").kind == text_file.UNREADABLE


def test_the_read_is_bounded_by_the_cap(tmp_path):
    exact, over = tmp_path / "exact.md", tmp_path / "over.md"
    exact.write_bytes(b"a" * CAP)
    over.write_bytes(b"a" * (CAP + 1))
    assert text_file.read(str(exact), CAP) == "a" * CAP
    assert _refusal(over).kind == text_file.OVER


def test_a_huge_file_costs_one_bounded_read(tmp_path, monkeypatch):
    huge = tmp_path / "huge.md"
    huge.write_bytes(b"a" * 1_000_000)
    asked: list[int] = []
    real = os.read

    def counting(fd, n):
        asked.append(n)
        return real(fd, n)
    monkeypatch.setattr(text_file.os, "read", counting)
    assert _refusal(huge).kind == text_file.OVER
    assert sum(asked) <= CAP + 1 and max(asked) <= CAP + 1


def test_a_byte_order_mark_is_dropped_and_a_mark_alone_is_empty(tmp_path):
    marked, alone = tmp_path / "marked.md", tmp_path / "alone.md"
    marked.write_bytes(b"\xef\xbb\xbfSite rules.\n")
    alone.write_bytes(b"\xef\xbb\xbf")
    assert text_file.read(str(marked), CAP) == "Site rules.\n"
    assert _refusal(alone).kind == text_file.EMPTY


def test_bytes_that_are_not_utf8_and_a_file_of_whitespace_are_refused_by_kind(tmp_path):
    latin, blank = tmp_path / "latin.md", tmp_path / "blank.md"
    latin.write_bytes(b"caf\xe9\n")
    blank.write_bytes(b" \n\t\n")
    assert _refusal(latin).kind == text_file.NOT_UTF8
    assert _refusal(blank).kind == text_file.EMPTY


def test_a_home_relative_path_is_expanded(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / "rules.md").write_text("Site rules.\n")
    assert text_file.read("~/rules.md", CAP) == "Site rules.\n"


def test_a_refusal_carries_no_path_and_no_byte_of_the_file(token, tmp_path):
    link = tmp_path / "rules.md"
    link.symlink_to(token)
    refused = _refusal(link)
    said = f"{refused!s} {refused!r} {refused.args} {refused.collides}"
    assert str(tmp_path) not in said and "6f1c0b9e" not in said and "rules.md" not in said


def test_a_named_pipe_never_blocks_the_read(tmp_path):
    """In a child with a clock: a reader that opens the pipe blocking would hang this suite."""
    pipe = tmp_path / "pipe.md"
    os.mkfifo(pipe)
    code = ("import sys; from proximo.operator import text_file\n"
            "try:\n    text_file.read(sys.argv[1], 64)\n"
            "except text_file.Refused as e:\n    print(e.kind)\n")
    done = subprocess.run([sys.executable, "-c", code, str(pipe)], capture_output=True, text=True,  # noqa: S603
                          timeout=20, check=False, env={**os.environ})
    assert done.stdout.strip() == text_file.NOT_REGULAR, done.stderr[-400:]


def test_the_ledger_at_its_default_path_is_never_served(tmp_path, monkeypatch):
    """No variable names it: the ledger and its key are where the core puts them by default."""
    log = tmp_path / "state" / "audit.log"
    log.parent.mkdir()
    log.write_text("{}\n")
    (log.parent / "audit.key").write_text("k" * 32)
    monkeypatch.delenv("PROXIMO_LEDGER_LOG", raising=False)
    monkeypatch.delenv("PROXIMO_LEDGER_KEY_PATH", raising=False)
    monkeypatch.setattr(settings, "LEDGER_DEFAULT", str(log))
    assert _refusal(log).collides == "PROXIMO_LEDGER_LOG"
    assert _refusal(log.parent / "audit.key").collides == "PROXIMO_LEDGER_KEY_PATH"


def test_a_file_inside_a_folder_a_variable_names_is_never_served(tmp_path, monkeypatch):
    keys = tmp_path / "consent"
    (keys / "deep").mkdir(parents=True)
    (keys / "deep" / "alice.grant").write_text("granted\n")
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(keys))
    assert _refusal(keys / "deep" / "alice.grant").collides == "PROXIMO_CONSENT_DIR"
    reached = tmp_path / "rules.md"
    reached.symlink_to(keys / "deep" / "alice.grant")          # a second road to the same place
    assert _refusal(reached).collides == "PROXIMO_CONSENT_DIR"


def test_a_file_with_a_second_name_is_never_served(tmp_path, monkeypatch):
    """A hard link is how a file in a guarded folder is reached from outside it. No walk of the folder
    is needed to refuse it, because a words file has one name."""
    keys = tmp_path / "consent"
    keys.mkdir()
    (keys / "alice.grant").write_text("granted\n")
    monkeypatch.setenv("PROXIMO_CONSENT_DIR", str(keys))
    outside = tmp_path / "rules.md"
    os.link(keys / "alice.grant", outside)
    assert _refusal(outside).kind == text_file.LINKED
    plain, twin = tmp_path / "plain.md", tmp_path / "twin.md"
    plain.write_text("Site rules.\n")
    os.link(plain, twin)                                     # no secret anywhere: still two names
    assert _refusal(plain).kind == text_file.LINKED


def test_a_credential_named_by_a_relative_path_is_the_file_the_core_would_read(tmp_path, monkeypatch):
    """The core opens `PROXIMO_LEDGER_KEY_PATH=ledger.key` against the working folder; so does
    the guard."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "ledger.key").write_text(TOKEN)
    monkeypatch.setenv("PROXIMO_LEDGER_KEY_PATH", "ledger.key")
    assert _refusal(tmp_path / "ledger.key").collides == "PROXIMO_LEDGER_KEY_PATH"


def test_a_variable_that_names_no_file_and_the_root_guard_nothing(tmp_path, monkeypatch):
    monkeypatch.setenv("PROXIMO_REST_PORT", "8080")
    monkeypatch.setenv("PROXIMO_REST_ALLOWED_HOSTS", "pins.example.invalid")
    monkeypatch.setenv("PROXIMO_STORE_DIR", "/")             # the root is no one's folder
    words = tmp_path / "rules.md"
    words.write_text("Site rules.\n")
    assert text_file.read(str(words), CAP) == "Site rules.\n"


@pytest.mark.skipif(not os.path.exists("/proc/self/environ"), reason="no procfs on this platform")
def test_the_process_environment_is_never_served(tmp_path):
    """`fstat` calls it a regular file; it holds every secret in the environment."""
    assert _refusal("/proc/self/environ", 1 << 20).kind == text_file.NOT_REGULAR
    link = tmp_path / "rules.md"
    link.symlink_to("/proc/self/environ")
    assert _refusal(link, 1 << 20).kind == text_file.NOT_REGULAR


def test_a_sites_file_that_is_set_and_unreadable_proves_nothing_so_nothing_is_served(tmp_path, monkeypatch):
    from proximo.operator import sites
    monkeypatch.setenv(sites.ENV, str(tmp_path / "absent-sites.toml"))
    words = tmp_path / "rules.md"
    words.write_text("Site rules.\n")
    refused = _refusal(words)
    assert (refused.kind, refused.collides) == (text_file.UNPROVEN, sites.ENV)


def test_what_the_core_keeps_beside_the_ledger_is_never_served(tmp_path, monkeypatch):
    """Named by no variable: the memory file and its sidecars, the store folder, a sealed archive."""
    state = tmp_path / "state"
    (state / "store").mkdir(parents=True)
    log = state / "audit.log"
    for name in ("audit.log", "audit.log.unkeyed-20261116-abcdef01", "memory.db", "memory.db-wal"):
        (state / name).write_text("x\n")
    (state / "store" / "answer.json").write_text("{}\n")
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(log))
    for var in ("PROXIMO_MEMORY_PATH", "PROXIMO_STORE_DIR"):
        monkeypatch.delenv(var, raising=False)
    assert _refusal(state / "audit.log.unkeyed-20261116-abcdef01").collides == "PROXIMO_LEDGER_LOG"
    assert _refusal(state / "memory.db").collides == "PROXIMO_MEMORY_PATH"
    assert _refusal(state / "memory.db-wal").collides == "PROXIMO_MEMORY_PATH"
    assert _refusal(state / "store" / "answer.json").collides == "PROXIMO_STORE_DIR"
    beside = state / "rules.md"                              # beside the ledger and none of the above: served
    beside.write_text("Site rules.\n")
    assert text_file.read(str(beside), CAP) == "Site rules.\n"


def test_a_platform_that_cannot_say_where_the_open_file_is_serves_nothing(tmp_path, monkeypatch):
    """The folder guard is decided on where the DESCRIPTOR is. Looking the name up a second time
    would decide it on a name that can be swapped after the open. So there is no such fallback."""
    words = tmp_path / "rules.md"
    words.write_text("Site rules.\n")
    real_isdir = os.path.isdir
    monkeypatch.setattr(text_file.os.path, "isdir", lambda p: False if p == "/proc/self/fd" else real_isdir(p))
    monkeypatch.delattr(text_file.fcntl, "F_GETPATH", raising=False)
    refused = _refusal(words)
    assert (refused.kind, refused.collides) == (text_file.UNPROVEN, "this platform")



@pytest.mark.parametrize("root", ["/proc", "/sys", "/dev"])
def test_each_kernel_filesystem_is_refused_by_where_the_opened_file_really_is(tmp_path, monkeypatch, root):
    """One case per root, so dropping any of the three goes red."""
    path = tmp_path / "words.md"
    path.write_text("text")
    assert text_file.read(str(path), 100) == "text"                     # the control: served where it is
    monkeypatch.setattr(text_file, "_where", lambda fd: f"{root}/self/words.md")
    with pytest.raises(text_file.Refused) as e:
        text_file.read(str(path), 100)
    assert e.value.kind == text_file.NOT_REGULAR
