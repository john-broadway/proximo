#!/usr/bin/env python3
"""Build the product packages: `proximo-pve`, `proximo-pbs`, `proximo-pmg`, `proximo-pdm`.

The rules are in `docs/NAMES.md`, section 3. A product package holds one product: the rows of that
product in the API map, and the folder of that product in `proximo/vendor/`.
These are the same in each package:

- the code of the core and of the doors;
- the version;
- the dependencies;
- the extras;
- the commands.

    this tree (the tracked files)
              |
              v      one copy for each product, in a temporary folder:
       the name and the description in pyproject.toml  ->  the product
       src/proximo/vendor/<each other product>/        ->  removed
       src/proximo/vendor/proximo.json.gz              ->  the rows of the product
              |
              v
    <out>/proximo_<product>-<version>-py3-none-any.whl

A row of a product package is the row of the whole package, with no column changed: the map is built
one time for the four products (`scripts/build_proximo_json.py`), and this script takes rows out of it.
No file of a product package is in the repository.

    uv run python scripts/build_product_packages.py --out dist-products            # the four packages
    uv run python scripts/build_product_packages.py --out dist-products pve        # one package
"""
from __future__ import annotations

import argparse
import gzip
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from proximo.vendor import api_tree  # noqa: E402

MAP = "src/proximo/vendor/proximo.json.gz"
#: The name that Proxmox gives each product.
PROXMOX_NAME = {"pve": "Proxmox VE", "pbs": "Proxmox Backup Server", "pmg": "Proxmox Mail Gateway",
                "pdm": "Proxmox Datacenter Manager"}
#: What a wheel is built from. Each other tracked file stays out of the copy.
_COPIED = ("pyproject.toml", "README.md", "LICENSE", "LICENSES/", "src/proximo/")
_NAME = re.compile(r'^name = "proximo-proxmox"$', re.M)
_DESCRIPTION = re.compile(r'^description = "[^"\n]*"$', re.M)


def one_product(doc: dict[str, Any], product: str) -> dict[str, Any]:
    """The API map with the rows and the DIAGNOSE sections of one product. No row is changed."""
    rows = [row for row in doc["rows"] if row["product"] == product]
    sections = [section for section in doc["diagnose"] if section["key"].startswith(f"{product}:")]
    if not rows or not sections:
        raise SystemExit(f"the API map has no rows or no DIAGNOSE section for {product}")
    return {**doc, "rows": rows, "diagnose": sections}


def written(doc: dict[str, Any]) -> bytes:
    """The bytes of a map file. `mtime=0` gives the same bytes for the same rows each time."""
    return gzip.compress(json.dumps(doc, separators=(",", ":"), sort_keys=True).encode(), 9, mtime=0)


def project_text(text: str, product: str) -> str:
    """`pyproject.toml` for a product package: the name and the description change, and nothing else."""
    text, names = _NAME.subn(f'name = "{api_tree.PACKAGE_OF[product]}"', text)
    described = (f'description = "The governed client for {PROXMOX_NAME[product]}: plans, keeps the receipts, '
                 'puts things back."')
    text, descriptions = _DESCRIPTION.subn(described, text, count=1)
    if (names, descriptions) != (1, 1):
        raise SystemExit("pyproject.toml does not have one name line and one description line to change")
    return text


def tracked(root: pathlib.Path) -> list[str]:
    out = subprocess.run(["git", "ls-files", "-z", *_COPIED], cwd=root, capture_output=True, check=True)  # noqa: S603, S607
    return [name for name in out.stdout.decode().split("\0") if name]


def stage(product: str, dest: pathlib.Path, root: pathlib.Path = ROOT) -> pathlib.Path:
    """Write the project of one product package into `dest`, from the tracked files of `root`."""
    others = tuple(f"src/proximo/vendor/{p}/" for p in api_tree.ALL_PRODUCTS if p != product)
    for name in tracked(root):
        if name.startswith(others):
            continue
        out_path = dest / name
        out_path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / name, out_path)
    (dest / "pyproject.toml").write_text(
        project_text((root / "pyproject.toml").read_text(encoding="utf-8"), product), encoding="utf-8")
    doc = json.loads(gzip.decompress((root / MAP).read_bytes()))
    (dest / MAP).write_bytes(written(one_product(doc, product)))
    return dest


def build(product: str, out: pathlib.Path, root: pathlib.Path = ROOT) -> pathlib.Path:
    """Build the wheel of one product package into `out`. The path of the wheel comes back."""
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f"proximo-{product}-") as tmp:
        staged = stage(product, pathlib.Path(tmp), root)
        before = set(out.glob("*.whl"))
        subprocess.run(["uv", "build", "--quiet", "--wheel", "--out-dir", str(out.resolve()), str(staged)],  # noqa: S603, S607
                       check=True)
    (wheel,) = set(out.glob("*.whl")) - before or {None}
    if wheel is None:
        raise SystemExit(f"the build of {api_tree.PACKAGE_OF[product]} wrote no new wheel into {out}")
    return wheel


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n", 1)[0])
    parser.add_argument("--out", type=pathlib.Path, required=True, help="the folder for the wheels")
    parser.add_argument("products", nargs="*", choices=[*api_tree.ALL_PRODUCTS, []], default=[],
                        help="the products to build (each product when none is given)")
    args = parser.parse_args(argv)
    for product in args.products or api_tree.ALL_PRODUCTS:
        print(build(product, args.out))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
