"""Every gate the round neuters is still exactly where the harness expects it.

`scripts/gate_mutations.py` turns gates off by exact-string replacement. A target can be
found zero times (the gate was renamed or moved) or twice (a copy appeared). The round then prints SKIP
and counts the gate as survived. That result says that the gate does nothing, when the harness is stale.
This file holds each target to ONE site, so the drift is red here, at the cost of one read per gate.
It also holds the shape of the tree:

- Each file of the package is in one of the six folders or is a top file.
- Each module imports.
- No test or script names a module that does not exist.
"""
from __future__ import annotations

import ast
import importlib
import importlib.util
import pathlib
import re
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
SRC = ROOT / "src" / "proximo"
TESTS = ROOT / "tests"
_spec = importlib.util.spec_from_file_location("gate_mutations", ROOT / "scripts" / "gate_mutations.py")
gm = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(gm)


@pytest.mark.parametrize("name,rel,old,new", gm.M, ids=[m[0] for m in gm.M])
def test_each_gate_is_at_exactly_one_site_and_the_mutation_changes_it(name, rel, old, new):
    src = (ROOT / rel).read_text(encoding="utf-8")
    assert src.count(old) == 1, f"{name}: the gate text is at {src.count(old)} sites in {rel}"
    assert old != new, f"{name}: the neutered form is the gate itself"


def _type_checking(test: ast.expr) -> bool:
    return (isinstance(test, ast.Name) and test.id == "TYPE_CHECKING") or \
        (isinstance(test, ast.Attribute) and test.attr == "TYPE_CHECKING")


def _imports_of(path: pathlib.Path, *, everywhere: bool, text: str | None = None) -> list[tuple[str, int, bool]]:
    """(dotted module, level, runs on import) for the imports in the file. `everywhere` gives all of
    them, for a test file: a test runs its function bodies. Without it, only those that run on import,
    for a source file: what importing it pulls in. An import runs on import anywhere outside a function
    or lambda, a `try`, an `if` or a class body included. It does not have to be a direct child of the
    module body. The body of `if TYPE_CHECKING:` never runs and is lazy, its `else` runs. A relative
    `from .. import name` names a submodule too, so the aliases are expanded at every level, not only for `proximo.`.
    `text` stands in for the file's bytes so a control can plant a line."""
    tree = ast.parse(path.read_text(encoding="utf-8") if text is None else text)
    out: list[tuple[str, int, bool]] = []

    def names(n: ast.Import | ast.ImportFrom, runs: bool) -> list[tuple[str, int, bool]]:
        if isinstance(n, ast.Import):
            return [(a.name, 0, runs) for a in n.names]
        base = n.module or ""
        found = [(base, n.level, runs)]
        if n.level or base.startswith("proximo"):
            found += [(f"{base}.{a.name}" if base else a.name, n.level, runs) for a in n.names]
        return found                                                # `from proximo import taint`

    def walk(nodes, runs: bool) -> None:
        for n in nodes:
            if isinstance(n, (ast.Import, ast.ImportFrom)):
                if everywhere or runs:
                    out.extend(names(n, runs))
            elif isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef, ast.Lambda)):
                walk(ast.iter_child_nodes(n), False)
            elif isinstance(n, ast.If) and _type_checking(n.test):
                walk(n.body, False)
                walk(n.orelse, runs)
            else:
                walk(ast.iter_child_nodes(n), runs)

    walk(tree.body, True)
    return out


def _resolve(mod: str, level: int, here: pathlib.Path) -> pathlib.Path | None:
    if level:                                                      # relative: inside the package
        pkg = here.parent
        for _ in range(level - 1):
            pkg = pkg.parent
        parts = mod.split(".") if mod else []
        init = pkg.joinpath(*parts, "__init__.py") if parts else pkg / "__init__.py"
        for cand in (init, pkg.joinpath(*parts).with_suffix(".py")):
            if cand.is_file():
                return cand
        return None
    if mod.startswith("proximo"):
        rel = pathlib.Path(*mod.split("."))
        for cand in (SRC.parent / rel / "__init__.py", (SRC.parent / rel).with_suffix(".py")):
            if cand.is_file():
                return cand
        return None
    if mod.startswith("test_"):                                    # a sibling test module, bare
        cand = TESTS / (mod.split(".")[0] + ".py")
        return cand if cand.is_file() else None
    return None


#: the six folders of the package (docs/NAMES.md section 2)
PACKAGES = ("core", "vendor", "doors", "operator", "estate", "doctor")
#: the files that the top of the package can hold: the version, and the three that each folder uses
#: (NAMES section 2: `errors.py`, `secret_file.py` and `echo.py` import no file of Proximo but each other)
TOP_FILES = ("__init__.py", "errors.py", "secret_file.py", "echo.py")


def _is_core(module_path: pathlib.Path) -> bool:
    return (any(module_path.is_relative_to(SRC / d) for d in PACKAGES)
            or module_path in tuple(SRC / f for f in TOP_FILES))


# --- each file of the package is in its place ------------------------------------------

def test_every_file_in_the_package_is_the_core():
    """`src/proximo/` holds its six folders and the files of `TOP_FILES`, and nothing more.
    A file anywhere else under the package is red here by name (a stray
    `__pycache__` included: a leftover `proximo/tools/__pycache__/` would let `import proximo.tools`
    succeed as a namespace package)."""
    stray = sorted(str(p.relative_to(SRC.parent)) for p in SRC.iterdir()
                   if p.name not in (*PACKAGES, "__pycache__", *TOP_FILES))
    stray += sorted(str(p.relative_to(SRC.parent)) for p in SRC.rglob("*")
                    if p.is_file() and "__pycache__" not in p.parts and not _is_core(p))
    assert stray == [], stray


CORE_MODULES = sorted([".".join(("proximo", *p.relative_to(SRC).with_suffix("").parts)).removesuffix(".__init__")
                       for d in PACKAGES for p in (SRC / d).rglob("*.py") if "__pycache__" not in p.parts]
                      + ["proximo.errors", "proximo.secret_file", "proximo.echo"])


@pytest.mark.parametrize("dotted", CORE_MODULES)
def test_every_core_module_imports(dotted):
    """The runtime check the static walk below cannot make: every module of the six folders imports.
    So no file there names a module that does not exist (`from proximo.core import blast` with
    no `blast.py` is an ImportError here, by module name)."""
    importlib.import_module(dotted)


TREE = sorted(p for d in ("src", "tests", "scripts") for p in (ROOT / d).rglob("*.py") if "__pycache__" not in p.parts)
_ON_PATH = [str(TESTS), str(ROOT / "scripts")]           # what pytest and the scripts' own sys.path.insert give them
_NOT_A_MODULE = re.compile(r"\.(env|sh|json|gz|toml|service|log|md|py|txt|yml|yaml|db|pem|jwk|token|crt|example)$")


def _module_exists(dotted: str) -> bool:
    saved = list(sys.path)
    sys.path[:0] = _ON_PATH
    try:
        return importlib.util.find_spec(dotted) is not None
    except (ModuleNotFoundError, ValueError):
        return False
    finally:
        sys.path[:] = saved


def _names_something(dotted: str) -> bool:
    """A module, or a module and an attribute chain on it. The attribute step is taken only for
    `proximo` modules (importing one is what the suite does anyway). A sibling test's or a
    third-party module's attributes are the collector's to find."""
    if _module_exists(dotted):
        return True
    parts = dotted.split(".")
    for k in range(len(parts) - 1, 0, -1):
        head = ".".join(parts[:k])
        if _module_exists(head):
            if not head.startswith("proximo"):
                return True
            obj = importlib.import_module(head)
            for name in parts[k:]:
                if not hasattr(obj, name):
                    return False
                obj = getattr(obj, name)
            return True
    return False


def unresolved_names(path: pathlib.Path, text: str | None = None) -> set[str]:
    """Every name in a file that no module answers to. The names are of two kinds:

    - an import at any level. A bare `import api_coverage` in a script is included, with `scripts/` and
      `tests/` on the path as they are at run time.
    - a string literal shaped like a dotted `proximo` name (an `importlib.import_module` argument, a
      `monkeypatch.setattr` target).

    An import that resolves to no file and a string that
    names no module are the shapes of a stale name."""
    src = path.read_text(encoding="utf-8") if text is None else text
    out: set[str] = set()
    for mod, level, _ in _imports_of(path, everywhere=True, text=src):
        if level:
            if _resolve(mod, level, path) is None and _resolve(mod.rpartition(".")[0], level, path) is None:
                out.add(mod)
            continue
        if not _names_something(mod):
            out.add(mod)
    if path.resolve() == pathlib.Path(__file__).resolve() and text is None:
        return out                                        # this file's own controls spell names of nothing on purpose
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            v = node.value
            if re.fullmatch(r"proximo(\.[A-Za-z_]\w*)+", v) and not _NOT_A_MODULE.search(v) and not _names_something(v):
                out.add(v)
    return out


@pytest.mark.parametrize("path", TREE, ids=[str(p.relative_to(ROOT)) for p in TREE])
def test_every_name_in_the_tree_is_answered_by_a_module(path):
    assert unresolved_names(path) == set(), sorted(unresolved_names(path))


@pytest.mark.parametrize("plant,expect", [
    ("\n\ndef _p():\n    from proximo.backends import ProxmoxClient\n",
     {"proximo.backends", "proximo.backends.ProxmoxClient"}),
    ("\n\ndef _p():\n    from proximo.core import blast\n", {"proximo.core.blast"}),
    ("\n\nimport proximo.server\n", {"proximo.server"}),
    ("\n\nfrom proximo import tools\n", {"proximo.tools"}),
    ("\n\nfrom proximo.core import the\n", {"proximo.core.the"}),
    ("\n\nimport importlib\nm = importlib.import_module(\"proximo.server\")\n", {"proximo.server"}),
    ("\n\nx = (\"proximo.core.engine.no_such_name\", 1)\n", {"proximo.core.engine.no_such_name"}),
    ("\n\nimport api_coverage\n", {"api_coverage"}),
    ("\n\ndef _p():\n    from proximo.errors import ProximoError\n", set()),
    ("\n\nfrom proximo import __version__\n", set()),
    ("\n\nx = \"proximo.doors.mcp.stdio.main\"\n", set()),
    ("\n\nx = \"proximo.env\"\n", set()),
], ids=["lazy-cut-module", "alias-of-a-cut-file", "top-cut-module", "alias-that-is-a-word-in-the-docstring",
        "alias-of-nothing", "string-import", "string-attribute", "bare-script-import", "core-internal", "version",
        "string-that-names-a-function", "a-filename-not-a-module"])
def test_the_control_a_planted_stale_name_is_named(plant, expect):
    """The walk sees its own failure, for each shape of a stale name:

    - a module that does not exist, at any level;
    - a core file that does not exist, named as an alias;
    - an alias that is only a word in the package's docstring;
    - a string-form import;
    - a string attribute target;
    - a bare import of a script that does not exist.

    A core import, the version, a string that names a real function and a filename are not stale names.
    The test plants each shape into a text of one import."""
    me = pathlib.Path(__file__)
    base = "import os\n"                                # a text with no name of its own to answer for
    assert unresolved_names(me, base) == set()
    assert unresolved_names(me, base + plant) == expect


@pytest.mark.parametrize("name,rel,old,new", gm.M, ids=[m[0] for m in gm.M])
def test_each_mutant_still_parses(name, rel, old, new):
    """A mutant that breaks the syntax errors every test, and an error is not a kill. The round
    would print ERROR, but this says so before anyone runs it."""
    src = (ROOT / rel).read_text(encoding="utf-8")
    ast.parse(src.replace(old, new, 1))


def test_the_control_a_planted_second_site_is_caught():
    """The inventory sees its own failure: a copy of one gate makes the count two."""
    name, rel, old, _ = gm.M[0]
    src = (ROOT / rel).read_text(encoding="utf-8")
    assert (src + old).count(old) == 2


# --- the perimeter has no caller of its own ------------------------------------------

@pytest.mark.parametrize(("mod", "builder", "params"), [
    ("proximo.doors.rest", "perimeter", ("token", "record")),
    ("proximo.doors.mcp.http", "perimeter", ("token", "instance")),
    ("proximo.doors.a2a_agent", "perimeter", ("token", "record")),
])
def test_the_perimeter_has_no_default_caller(mod, builder, params):
    """A perimeter has no token of its own, and no row writer (REST, A2A) or server (MCP): a door that is
    built without one is a TypeError."""
    import importlib  # noqa: PLC0415
    import inspect  # noqa: PLC0415
    sig = inspect.signature(getattr(importlib.import_module(mod), builder))
    for name in params:
        assert sig.parameters[name].default is inspect.Parameter.empty, f"{mod}.{builder}({name}=...) has a default"


def test_every_mutant_has_its_own_id():
    """The round reports by id: two mutants that share one id read as one line in a report that a
    person scans for survivors."""
    ids = [m[0].split("-", 1)[0] for m in gm.M]
    assert len(ids) == len(set(ids)), sorted({i for i in ids if ids.count(i) > 1})
