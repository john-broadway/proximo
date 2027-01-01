"""A product package holds one product (`docs/NAMES.md`, section 3).

`scripts/build_product_packages.py` builds `proximo-pve`, `proximo-pbs`, `proximo-pmg` and
`proximo-pdm` from this tree. These tests stage each one and run its code in a new process. So the
code that is tested is the code that a product package holds, and not the code of this tree."""
from __future__ import annotations

import gzip
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tomllib
from importlib import metadata

import pytest

from conftest import DOOR_WAIT_SECONDS
from proximo.operator import sites
from proximo.vendor import api_tree, mint, wire

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
_spec = importlib.util.spec_from_file_location("build_product_packages", ROOT / "scripts/build_product_packages.py")
assert _spec is not None and _spec.loader is not None
build = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build)

WHOLE = json.loads(gzip.decompress((ROOT / build.MAP).read_bytes()))


@pytest.fixture(scope="module")
def staged(tmp_path_factory: pytest.TempPathFactory) -> dict[str, pathlib.Path]:
    """Each product staged, with its `home` made here. A test that writes a file there first must not
    depend on another test having run `_run` before it. The order is not fixed under pytest-xdist."""
    projects = {p: build.stage(p, tmp_path_factory.mktemp(f"proximo-{p}")) for p in api_tree.ALL_PRODUCTS}
    for project in projects.values():
        (project / "home").mkdir(exist_ok=True)
    return projects


def _run(project: pathlib.Path, code: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    """Run `code` on the staged project, in a new process that cannot see the code of this tree."""
    home = project / "home"
    home.mkdir(exist_ok=True)
    base = {"PATH": os.environ["PATH"], "PYTHONPATH": str(project / "src"), "HOME": str(home),
            "PROXIMO_ENV_FILE": str(home / "none"), "PROXIMO_LEDGER_LOG": str(home / "ledger.log")}
    return subprocess.run([sys.executable, "-c", code], env={**base, **(env or {})}, cwd=home,  # noqa: S603
                          capture_output=True, text=True, timeout=DOOR_WAIT_SECONDS, check=False)


_FIND = "import sys; from proximo.doors import shell; sys.exit(shell.main(['find', 'list']))"


def test_this_tree_holds_each_product_that_proxmox_has():
    assert api_tree.PRODUCTS == api_tree.ALL_PRODUCTS == ("pve", "pbs", "pmg", "pdm")


def test_each_list_of_the_products_of_an_install_is_the_one_list():
    assert wire.PRODUCTS is api_tree.PRODUCTS
    assert mint.PRODUCTS is api_tree.PRODUCTS
    assert sites.PRODUCTS is api_tree.PRODUCTS


def test_each_row_of_the_map_is_in_one_product_package_and_no_row_is_changed():
    parts = {p: build.one_product(WHOLE, p) for p in api_tree.ALL_PRODUCTS}
    assert all({row["product"] for row in part["rows"]} == {p} for p, part in parts.items())
    assert [row for p in api_tree.ALL_PRODUCTS for row in parts[p]["rows"]] == \
        [row for p in api_tree.ALL_PRODUCTS for row in WHOLE["rows"] if row["product"] == p]
    assert sum(len(part["rows"]) for part in parts.values()) == len(WHOLE["rows"])
    assert sum(len(part["diagnose"]) for part in parts.values()) == len(WHOLE["diagnose"])
    for part in parts.values():
        assert {k: v for k, v in part.items() if k not in ("rows", "diagnose")} == \
            {k: v for k, v in WHOLE.items() if k not in ("rows", "diagnose")}


def test_the_bytes_of_a_map_are_the_same_each_time():
    part = build.one_product(WHOLE, "pbs")
    assert build.written(part) == build.written(part)
    assert json.loads(gzip.decompress(build.written(part))) == part


@pytest.mark.parametrize("product", api_tree.ALL_PRODUCTS)
def test_the_project_of_a_product_package_changes_the_name_and_the_description_only(product):
    before = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    after = build.project_text(before, product)
    changed = [(a, b) for a, b in zip(before.splitlines(), after.splitlines(), strict=True) if a != b]
    assert [a.split(" = ")[0] for a, _ in changed] == ["name", "description"]
    was, now = tomllib.loads(before)["project"], tomllib.loads(after)["project"]
    assert now["name"] == f"proximo-{product}"
    assert build.PROXMOX_NAME[product] in now["description"]
    for same in ("version", "dependencies", "optional-dependencies", "scripts", "requires-python"):
        assert now[same] == was[same], same


@pytest.mark.parametrize("product", api_tree.ALL_PRODUCTS)
def test_a_staged_product_package_holds_the_folder_of_its_product_only(staged, product):
    vendor = staged[product] / "src/proximo/vendor"
    assert [p for p in api_tree.ALL_PRODUCTS if (vendor / p).exists()] == [product]
    whole = {p.relative_to(ROOT).as_posix() for p in (ROOT / "src/proximo").rglob("*.py")
             if "__pycache__" not in p.parts}
    others = tuple(f"src/proximo/vendor/{p}/" for p in api_tree.ALL_PRODUCTS if p != product)
    here = {p.relative_to(staged[product]).as_posix() for p in (staged[product] / "src/proximo").rglob("*.py")}
    tracked = set(build.tracked(ROOT))
    assert here == {name for name in whole & tracked if not name.startswith(others)}
    for name in sorted(here):                                   # the code is the same in each package
        assert (staged[product] / name).read_bytes() == (ROOT / name).read_bytes(), name


@pytest.mark.parametrize("product", api_tree.ALL_PRODUCTS)
def test_a_product_package_loads_and_knows_its_one_product(staged, product):
    code = """
import json
from proximo.vendor import api_tree
from proximo.core import engine, tools
from proximo.estate import memory
from proximo.operator import sites
rows = api_tree.published()["rows"]
print(json.dumps({"products": api_tree.PRODUCTS, "rows": sorted({r["product"] for r in rows}),
                  "count": len(rows),
                  "found": tools.run("proximo_find", {"query": "list"}, estate={})["matches"][0]["product"]}))
"""
    done = _run(staged[product], code)
    assert done.returncode == 0, done.stderr[-2000:]
    out = json.loads(done.stdout)
    assert out["products"] == [product]
    assert out["rows"] == [product]
    assert out["count"] == sum(1 for row in WHOLE["rows"] if row["product"] == product)
    assert out["found"] == product


@pytest.mark.parametrize("product", api_tree.ALL_PRODUCTS)
def test_a_tool_of_a_product_package_does_not_offer_the_product(staged, product):
    done = _run(staged[product], "import sys; from proximo.doors import shell; "
                                 "sys.exit(shell.main(['find', 'list', '--product', sys.argv[1]]))".replace(
                                     "sys.argv[1]", repr(product)))
    assert done.returncode == 3
    assert "takes no argument named 'product'" in done.stderr + done.stdout


def test_a_sites_file_that_names_a_product_that_is_not_installed_is_refused_with_the_package(staged):
    file = staged["pve"] / "home" / "sites.toml"
    file.parent.mkdir(exist_ok=True)
    file.write_text('[sites.lab.one]\nproduct = "pve"\nbase_url = "https://192.0.2.10:8006/api2/json"\n'
                    '[sites.lab.two]\nproduct = "pbs"\nbase_url = "https://192.0.2.11:8007/api2/json"\n')
    done = _run(staged["pve"], _FIND, {"PROXIMO_SITES": str(file)})
    assert done.returncode == 3
    said = done.stderr + done.stdout
    assert "remote lab/two: the product pbs is not in this install, which holds pve" in said
    assert "install proximo-pbs for that product alone, or proximo-proxmox for each product" in said
    assert "Traceback" not in said


def test_a_word_that_is_not_a_product_of_proxmox_is_refused(staged):
    file = staged["pve"] / "home" / "sites.toml"
    file.write_text('[sites.lab.one]\nproduct = "zfs"\nbase_url = "https://192.0.2.10:8006/api2/json"\n')
    done = _run(staged["pve"], _FIND, {"PROXIMO_SITES": str(file)})
    assert done.returncode == 3
    assert "needs `product`: one of pve" in done.stderr + done.stdout
    assert "not in this install" not in done.stderr + done.stdout


def test_mint_refuses_a_product_that_is_not_installed(staged):
    done = _run(staged["pmg"], "from proximo.vendor import mint\n"
                               "try:\n    mint.build_recipe('pve')\nexcept ValueError as exc:\n    print(exc)\n")
    assert done.returncode == 0, done.stderr[-2000:]
    assert "the product pve is not in this install, which holds pmg: install proximo-pve" in done.stdout


def _installed(monkeypatch: pytest.MonkeyPatch, *names: str) -> None:
    def version(name: str) -> str:
        if name in names:
            return "0.0.0"
        raise metadata.PackageNotFoundError(name)
    monkeypatch.setattr(api_tree.metadata, "version", version)


@pytest.mark.parametrize("names", [(), ("proximo-proxmox",), ("proximo-pdm",)])
def test_one_package_of_proximo_is_not_a_finding(monkeypatch, names):
    _installed(monkeypatch, *names)
    assert api_tree.two_packages() is None


@pytest.mark.parametrize("names", [("proximo-pve", "proximo-pbs"), ("proximo-proxmox", "proximo-pmg")])
def test_two_packages_of_proximo_are_said_by_name(monkeypatch, names):
    _installed(monkeypatch, *names)
    said = api_tree.two_packages()
    assert said is not None and all(name in said for name in names)
    assert said.startswith("this environment holds 2 packages of Proximo")


def test_no_door_starts_when_two_packages_are_installed(monkeypatch, capsys):
    from proximo.doors import shell, start
    from proximo.doors.mcp import stdio
    _installed(monkeypatch, "proximo-pve", "proximo-pbs")
    assert start.refuse_surfaces("proximo-rest") is True
    said = capsys.readouterr().err
    assert "proximo-rest: this environment holds 2 packages of Proximo (proximo-pve, proximo-pbs)" in said
    assert shell.main(["find", "list"]) == 3
    assert "proximo-shell: this environment holds 2 packages" in capsys.readouterr().err
    assert stdio.main([]) == 3
    assert "proximo-mcp-stdio: this environment holds 2 packages" in capsys.readouterr().err


def test_the_doctor_says_two_packages_as_a_finding(monkeypatch, tmp_path):
    from proximo.doctor import doctor
    _installed(monkeypatch, "proximo-pve", "proximo-proxmox")
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "ledger.log"))
    report = doctor.run()
    assert any("holds 2 packages of Proximo (proximo-proxmox, proximo-pve)" in flag for flag in report["flags"])


@pytest.mark.parametrize("product", api_tree.ALL_PRODUCTS)
def test_a_runbook_of_a_product_that_is_not_installed_is_refused_by_name(staged, product):
    """A runbook of the operator names its product. An install that does not hold that product has no
    such path, so the runbook is not served. The refusal names the file, and no door stops."""
    folder = staged[product] / "home" / "runbooks"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "restore_test.md").write_text(        # a path that only PVE publishes
        "# Read the config of a guest\n\nproduct: pve\n\n1. GET /nodes/{node}/qemu/{vmid}/config with fields=name.\n")
    code = ("from proximo.operator import runbooks\nfolder = runbooks.load()\n"
            "print([b.name for b in folder.served], [(r.name, r.reason) for r in folder.refused])")
    done = _run(staged[product], code, {"PROXIMO_RUNBOOKS_DIR": str(folder)})
    assert done.returncode == 0 and "Traceback" not in done.stderr, done.stderr[-2000:]
    if product == "pve":
        assert done.stdout.strip() == "['restore_test'] []"
    else:
        assert done.stdout.startswith("[] [('restore_test', "), done.stdout


@pytest.mark.parametrize("product", api_tree.ALL_PRODUCTS)
def test_the_install_line_that_a_door_says_names_the_package_of_the_install(staged, product):
    code = ("from proximo.vendor import api_tree\nfrom proximo.doors import rest, a2a\n"
            "from proximo.doors.mcp import http\n"
            "print(api_tree.PACKAGE, '|', rest._HELP, '|', a2a._HELP, '|', http._HELP)")
    done = _run(staged[product], code)
    assert done.returncode == 0, done.stderr[-2000:]
    package, *lines = (part.strip() for part in done.stdout.split("|"))
    assert package == f"proximo-{product}"
    assert [line.rsplit("pip install ", 1)[1] for line in lines] == \
        [f"'proximo-{product}[rest]'", f"'proximo-{product}[a2a]'", f"'proximo-{product}[mcp-http]'"]


def test_the_install_line_of_this_tree_names_the_package_with_each_product():
    from proximo.doors.mcp import server
    assert api_tree.PACKAGE == "proximo-proxmox"
    assert server._HELP.endswith("pip install 'proximo-proxmox[mcp-stdio]'")


def test_the_shell_names_the_package_of_a_product_that_mint_cannot_serve(staged):
    done = _run(staged["pve"], "import sys; from proximo.doors import shell; sys.exit(shell.main(['mint', 'pbs']))")
    assert done.returncode == 3
    assert "proximo-shell mint: the product pbs is not in this install, which holds pve: install proximo-pbs" in \
        done.stderr + done.stdout


def test_the_usage_of_find_does_not_offer_the_product_in_a_product_package(staged):
    code = "from proximo.doors import shell; print(shell._FIND_USAGE)"
    assert _run(staged["pdm"], code).stdout.strip() == "usage: proximo-shell find <words> [--limit N]"
    from proximo.doors import shell
    assert shell._FIND_USAGE == "usage: proximo-shell find <words> [--product pve|pbs|pmg|pdm] [--limit N]"
