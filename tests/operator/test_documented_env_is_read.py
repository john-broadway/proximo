"""Every `PROXIMO_*` the operator is told to set is one the core reads, or one it refuses.

A documented name that nothing reads looks like configuration and does nothing. A name the code reads is an exact string
constant (`"PROXIMO_FORBID"`) or one the doors compose from a prefix and a suffix
(`PROXIMO_REST_PORT`). The composed set is over-approximated (every
prefix with every suffix), so this can only miss an unread composed name, never flag a read one.

A remote is one table of the sites file (`PROXIMO_SITES`). Each variable that held a field of
a remote (`PROXIMO_API_BASE_URL`, `PROXIMO_NODE`, each `PROXIMO_PBS_*`) is refused when it is
set. An operator document can name such a variable, to say that it went. It must not tell the operator
to set one.
"""
from __future__ import annotations

import ast
import re
import subprocess
from pathlib import Path

from proximo.operator import settings

ROOT = Path(__file__).parents[2]
SRC = ROOT / "src" / "proximo"
# Every tracked file an operator reads, found from git, never listed by hand: a hand list can miss one,
# such as the man page or the LXC manifest. History (CHANGELOG, debian/changelog) and the
# internal plans and specs are records of what was, not instructions.
_OPERATOR = re.compile(r"^([^/]+\.md|docs/[^/]+\.md|debian/.+|packaging/.+|\.github/CONTRIBUTING\.md)$")
# docs/NAMES.md gives the name of each thing, and it names patterns and old variables too.
# It tells an operator nothing to set.
_HISTORY = {"CHANGELOG.md", "CLAUDE.md", "debian/changelog", "docs/NAMES.md"}


def _documented() -> list[str]:
    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True,  # noqa: S603, S607
                             check=True).stdout
    # `is_file`: a file that git lists and the working tree does not have is not a document.
    return [f for f in tracked.split() if _OPERATOR.match(f) and f not in _HISTORY
            and not f.endswith((".png", ".gz", ".svg")) and (ROOT / f).is_file()]


NAME = re.compile(r"PROXIMO_[A-Z0-9_]*[A-Z0-9]")
FAMILY = re.compile(r"_\*")   # `PROXIMO_PBS_*` names a family, not a variable
SHELL_OWN = {"PROXIMO_VERSION", "PROXIMO_BANNER"}   # an installer variable, a heredoc delimiter: no environment read


def _read_names() -> set[str]:
    exact, suffixes, doors = set(), set(), set()
    for py in SRC.rglob("*.py"):
        for node in ast.walk(ast.parse(py.read_text())):
            if isinstance(node, ast.Constant) and isinstance(node.value, str) and NAME.fullmatch(node.value):
                exact.add(node.value)
            elif isinstance(node, ast.JoinedStr) and node.values:
                head, tail = node.values[0], node.values[-1]
                if isinstance(tail, ast.Constant) and re.fullmatch(r"_?[A-Z][A-Z_]*", str(tail.value)):
                    suffixes.add(str(tail.value).lstrip("_"))
                if isinstance(head, ast.Constant) and re.fullmatch(r"PROXIMO_[A-Z_]+_", str(head.value)):
                    doors.add(str(head.value).removeprefix("PROXIMO_"))   # f"PROXIMO_MCP_HTTP_{name}"
            elif isinstance(node, ast.Call):
                fn = getattr(node.func, "id", getattr(node.func, "attr", ""))
                if (isinstance(node.func, ast.Name) and len(node.args) == 1 and isinstance(node.args[0], ast.Constant)
                        and re.fullmatch(r"[A-Z][A-Z_]*", str(node.args[0].value))):
                    suffixes.add(node.args[0].value)                                 # _flag("STATELESS")
                for kw in node.keywords:
                    if fn == "main_of" and kw.arg == "prefix" and isinstance(kw.value, ast.Constant):
                        doors.add(kw.value.value + "_")
    return exact | {f"PROXIMO_{p}{s}" for p in doors for s in suffixes}


def _refused(name: str) -> bool:
    """True when a door refuses to start while the variable `name` is set."""
    return (name in {*settings.RETIRED_ENV, *settings.RENAMED_ENV, *settings.RENAMED_REST_ENV}
            or name == "PROXIMO_TARGETS"
            or settings.retired_remote_field(name) is not None)


def test_the_reader_sees_a_constant_and_a_composed_name():
    names = _read_names()
    assert "PROXIMO_FORBID" in names and "PROXIMO_SITES" in names and "PROXIMO_REST_PORT" in names
    assert "PROXIMO_MCP_HTTP_STATELESS" in names                       # through `_flag("STATELESS")`
    assert "PROXIMO_LEDGER_REDACT" not in names   # the control: a name that nothing reads
    # no variable of a remote is composed: the name of one is known only as a refused name
    assert "PROXIMO_PBS_TOKEN_PATH" not in names and "PROXIMO_PDM_BASE_URL" not in names
    assert not [n for n in names if n.startswith(settings.RETIRED_REMOTE_PREFIXES)], "a product variable is read"


def test_each_variable_of_a_remote_is_refused_and_not_read(monkeypatch):
    """Driven, for one name of each kind: set, it stops a door. The default node is the
    field `default_node` of a remote, so `PROXIMO_NODE` is refused like the others."""
    for name in ("PROXIMO_API_BASE_URL", "PROXIMO_NODE", "PROXIMO_SSH_TARGET", "PROXIMO_PBS_TOKEN_PATH",
                 "PROXIMO_PMG_CREDENTIAL_PATH", "PROXIMO_PDM_FINGERPRINT", "PROXIMO_TARGETS", "PROXIMO_AUDIT_LOG"):
        assert _refused(name), name
        assert settings.retired_refusal() is None
        monkeypatch.setenv(name, "x")
        refusal = settings.retired_refusal()
        assert refusal is not None and f"{name} is set" in refusal.reason, name
        monkeypatch.delenv(name)
    assert not _refused("PROXIMO_SITES") and not _refused("PROXIMO_FORBID")


#: How a document tells an operator to set a variable: `NAME=value`, `export NAME=`, `"NAME": "value"`.
_SETS = r'(?:=|"\s*:)'


def test_every_documented_proximo_name_is_read_or_refused():
    read = _read_names() | {"PROXIMO_SURFACES"} | SHELL_OWN
    unread, told_to_set = set(), set()
    docs = _documented()
    assert "debian/proximo-mcp-stdio.1" in docs and "packaging/lxc/json/proximo.json" in docs   # two easy to miss
    assert "packaging/sites.example.toml" in docs and "packaging/proximo.env.example" in docs
    for doc in docs:
        text = (ROOT / doc).read_text()
        for m in NAME.finditer(text):
            if FAMILY.match(text, m.end()):
                continue
            if _refused(m.group()):
                # A retired switch is written with its old value where a document says that it went
                # (`PROXIMO_AUDIT_KEYED=off`). A variable of a remote has no such form.
                if m.group() not in settings.RETIRED_ENV and re.match(_SETS, text[m.end():]):
                    told_to_set.add((doc, m.group()))
            elif m.group() not in read:
                unread.add((doc, m.group()))
    assert not unread, sorted(unread)
    assert not told_to_set, f"a document tells the operator to set a variable that stops a door: {sorted(told_to_set)}"


def test_the_check_sees_a_document_that_sets_a_refused_variable():
    """The control for `told_to_set`: the three forms, and a sentence that only names the variable."""
    for line in ("PROXIMO_API_BASE_URL=https://x", "export PROXIMO_PBS_TOKEN_PATH=/x", '"PROXIMO_NODE": "pve1"'):
        m = NAME.search(line)
        assert m and _refused(m.group()) and re.match(_SETS, line[m.end():]), line
    line = "PROXIMO_API_BASE_URL went to the sites file."
    m = NAME.search(line)
    assert m and not re.match(_SETS, line[m.end():])
