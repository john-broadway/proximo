"""The rules of an import (docs/NAMES.md, section 2), held by the suite and not by the page alone.

Every import of every file of Proximo is read from its source, the ones inside a function too: an
import moved into a function to dodge a cycle at load is still an import, and it is where a cycle hides.

Two kinds of rule:

  1. The rules of the folders: which folder may import which.
  2. No loop: no file reaches itself through the files it imports. A loop means no file of it can be
     read, tested or moved alone.

`KNOWN` holds each import that breaks a rule, with the reason. It is empty, and a new import that breaks
a rule is red at once. An import that is in the list and keeps the rules is red too.
"""
from __future__ import annotations

import ast
import functools
import pathlib

SRC = pathlib.Path(__file__).resolve().parent.parent.parent / "src"
TOP = {"proximo", "proximo.errors", "proximo.secret_file", "proximo.echo"}
PRODUCTS = ("pve", "pbs", "pmg", "pdm")

#: An import that breaks a rule of the folders: (importer, imported) -> the step that removes it.
KNOWN: dict[tuple[str, str], str] = {}

#: What a door may name of `vendor/wire.py`: the words of a vendor's error and the types. Nothing that sends.
WIRE_WORDS = frozenset({"vendor_words", "login_words", "vendor_said", "AnswerUnread", "Remote"})


def _modules() -> dict[str, pathlib.Path]:
    found = {}
    for path in (SRC / "proximo").rglob("*.py"):
        parts = path.relative_to(SRC).with_suffix("").parts
        found[".".join(parts[:-1] if parts[-1] == "__init__" else parts)] = path
    return found


@functools.cache
def _graph_cached(runs: bool) -> dict[str, frozenset[str]]:
    return {k: frozenset(v) for k, v in _graph_built(runs).items()}


def _graph(*, runs: bool = False) -> dict[str, set[str]]:
    """A fresh copy each time: a test removes edges from it. `runs`: only the imports that run, without
    those the type checker alone reads (under `if TYPE_CHECKING:`)."""
    return {k: set(v) for k, v in _graph_cached(runs).items()}


def _typed_only(tree: ast.AST) -> set[int]:
    """The ids of the import nodes under `if TYPE_CHECKING:`: the type checker reads them, nothing runs them."""
    out: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.If) and isinstance(node.test, ast.Name) and node.test.id == "TYPE_CHECKING":
            out |= {id(n) for stmt in node.body for n in ast.walk(stmt) if isinstance(n, (ast.Import, ast.ImportFrom))}
    return out


def _graph_built(runs: bool) -> dict[str, set[str]]:
    """Each module of Proximo, and the modules of Proximo it imports anywhere in its source."""
    modules = _modules()

    def known(name: str) -> str | None:
        while name and name not in modules:
            name = name.rpartition(".")[0]
        return name or None

    graph: dict[str, set[str]] = {}
    for name, path in modules.items():
        package = name if path.name == "__init__.py" else name.rpartition(".")[0]
        imported: set[str] = set()
        tree = ast.parse(path.read_text(encoding="utf-8"))
        skip = _typed_only(tree) if runs else set()
        for node in ast.walk(tree):
            if id(node) in skip:
                continue
            if isinstance(node, ast.Import):
                targets = [alias.name for alias in node.names]
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    parts = package.split(".")
                    base = ".".join(parts[: len(parts) - node.level + 1] + ([node.module] if node.module else []))
                # `from proximo.core import gates` imports the module gates, not only the package
                targets = [base, *(f"{base}.{alias.name}" for alias in node.names)]
            else:
                continue
            for to_module in targets:
                if to_module.startswith("proximo") and (found := known(to_module)) and found != name:
                    imported.add(found)
        graph[name] = imported
    return graph


def _folder(name: str) -> str:
    parts = name.split(".")
    if name in TOP:
        return "top"
    if parts[1] == "vendor" and len(parts) > 2 and parts[2] in PRODUCTS:
        return "product"
    return parts[1] if len(parts) > 2 else "top"


#: folder -> the folders it may import. A folder absent from a set may not be imported by it.
MAY = {
    "top": {"top"},
    "vendor": {"top", "vendor"},
    "product": {"top", "vendor", "core", "estate", "product"},
    "operator": {"top", "vendor", "operator", "core"},
    "core": {"top", "vendor", "operator", "estate", "core"},
    "estate": {"top", "vendor", "operator", "core", "estate"},
    "doctor": {"top", "vendor", "operator", "core", "estate", "doctor"},
    "doors": {"top", "vendor", "operator", "core", "estate", "doctor", "doors"},
}


def _broken() -> set[tuple[str, str]]:
    broken = set()
    for importer, imported in ((a, b) for a, targets in _graph().items() for b in targets):
        if imported in ("proximo.core", "proximo.estate", "proximo.operator", "proximo.vendor",
                        "proximo.doors", "proximo.doctor"):
            continue        # a folder's own package file holds nothing
        source, to_module = _folder(importer), _folder(imported)
        if to_module not in MAY[source]:
            broken.add((importer, imported))
        elif source == "product" and to_module == "product" and importer.split(".")[2] != imported.split(".")[2]:
            broken.add((importer, imported))      # a product package drops the other products' folders
        elif to_module == "product" and source != "product":
            broken.add((importer, imported))      # estate/memory.py loads a product folder by its name
    return broken


def _loops(graph: dict[str, set[str]]) -> list[list[str]]:
    """The groups of files that reach each other (Tarjan's strongly connected components)."""
    index: dict[str, int] = {}
    low: dict[str, int] = {}
    stack: list[str] = []
    on: set[str] = set()
    loops: list[list[str]] = []

    def visit(v: str) -> None:
        index[v] = low[v] = len(index)
        stack.append(v)
        on.add(v)
        for w in graph[v]:
            if w not in index:
                visit(w)
                low[v] = min(low[v], low[w])
            elif w in on:
                low[v] = min(low[v], index[w])
        if low[v] == index[v]:
            group = []
            while (w := stack.pop()) != v:
                on.discard(w)
                group.append(w)
            on.discard(v)
            group.append(v)
            if len(group) > 1:
                loops.append(sorted(group))

    for v in graph:
        if v not in index:
            visit(v)
    return loops


def test_each_import_keeps_the_rules_of_the_folders_or_is_known():
    new = sorted(_broken() - set(KNOWN))
    assert not new, f"an import breaks a rule of NAMES.md, section 2: {new}"


def test_each_known_import_is_still_there():
    """An import that is gone or keeps the rules leaves KNOWN, so the list says what is left."""
    gone = sorted(set(KNOWN) - _broken())
    assert not gone, f"these imports are gone or keep the rules now; remove them from KNOWN: {gone}"


def test_no_file_reaches_itself_through_its_imports():
    """An import under `if TYPE_CHECKING:` runs nothing, so it makes no loop. The rules of the folders hold for it."""
    loops = _loops(_graph(runs=True))
    assert not loops, f"files that import each other, around a loop: {loops}"


def test_the_look_for_a_loop_sees_a_planted_one():
    graph = _graph(runs=True)
    graph["proximo.core.row"].add("proximo.core.engine")
    assert any({"proximo.core.row", "proximo.core.engine"} <= set(group) for group in _loops(graph))


def test_the_rules_read_every_file_and_the_imports_inside_a_function():
    """The reader is checked on what it must see: `a2a.py` imports the door itself inside a
    function (it needs an extra), and the graph holds it."""
    graph = _graph()
    assert len(graph) > 60
    assert "proximo.doors.a2a_agent" in graph["proximo.doors.a2a"]


def test_a_door_sends_nothing_to_proxmox():
    """A door names of the wire only the words of a vendor's error and the types (`WIRE_WORDS`): it says
    what the vendor said, and never sends a call itself. The spine sends; `vendor/arm.py` logs in."""
    named = []
    for name, path in _modules().items():
        if _folder(name) != "doors":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        aliases = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == "proximo.vendor":
                aliases |= {a.asname or a.name for a in node.names if a.name == "wire"}
            elif isinstance(node, ast.ImportFrom) and node.module == "proximo.vendor.wire":
                named += [(name, a.name) for a in node.names if a.name not in WIRE_WORDS]
            elif isinstance(node, ast.Import):
                named += [(name, a.name) for a in node.names if a.name == "proximo.vendor.wire"]
        named += [(name, node.attr) for node in ast.walk(tree)
                  if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name)
                  and node.value.id in aliases and node.attr not in WIRE_WORDS]
    assert not named, f"a door names a part of the wire that is not its words or a type: {named}"
