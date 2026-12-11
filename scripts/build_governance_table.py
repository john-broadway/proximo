#!/usr/bin/env python3
"""Generate the vendor stage: every published Proxmox address, governed, from the vendor schema.

THE TABLE IS GENERATED, NEVER HAND-EDITED. Governance that a human retypes is governance that
drifts; the whole point of keying on the vendor's own schema is that coverage tracks the vendor
instead of tracking whoever last had time. It writes `records/vendor.json.gz`, which
`scripts/build_proximo_json.py` joins with the authored records into the one JSON the package
ships; `tests/test_engine.py` pins the per-product operation counts, so a generator that drops
addresses is a red test, not a silent 61%.

Sources are the four api-viewer `apidoc.js` files named in `proximo.core.vendor.apitree.SOURCES`. They are
NOT vendored (15.7 MB); this reads a local cache and `--fetch` refreshes it.

    python scripts/build_governance_table.py --cache .apidoc-cache [--fetch]
"""
from __future__ import annotations

import argparse
import gzip
import json
import pathlib
import sys
import urllib.request

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "src"))

from proximo.core.engine import rawdoor  # noqa: E402
from proximo.core.vendor import apitree  # noqa: E402

OUT = pathlib.Path(__file__).resolve().parent.parent / "records" / "vendor.json.gz"


def fetch(cache: pathlib.Path) -> None:
    cache.mkdir(parents=True, exist_ok=True)
    for product, url in apitree.SOURCES.items():
        with urllib.request.urlopen(url, timeout=120) as r:  # noqa: S310 - vendor doc, https
            (cache / f"{product}-apidoc.js").write_bytes(r.read())
        print(f"fetched {product}")


def parse(path: pathlib.Path) -> list:
    """The file is `const apiSchema = [...]` followed by viewer JS; decode only the array."""
    text = path.read_text()
    return json.JSONDecoder().raw_decode(text[text.index("["):])[0]


def walk(node: dict, path: str = "") -> list[tuple[str, str, dict]]:
    here = node.get("path", path)
    out = [(here, method, info) for method, info in (node.get("info") or {}).items()]
    for child in node.get("children") or []:
        out.extend(walk(child, here))
    return out


def properties(params: dict) -> dict:
    """Every parameter an address publishes, its `allOf` blocks merged in, recursively.

    PBS (and one PVE address) nest the body: `{"allOf": [{"properties": {...}}, {"allOf": [...]}]}`
    with no top-level `properties`. Reading the top level alone gave 78 addresses an EMPTY table
    entry, so the engine refused every argument there: the core could not update a PBS datastore,
    a remote or a user, and no restore reached them (parity B19, 2026-10-02 / 2026-10-05). A name
    published twice keeps its first spec: the outer block is the address's own.
    """
    out: dict = {}
    for name, spec in (params.get("properties") or {}).items():
        out.setdefault(name, spec)
    # A TYPED body (`oneOf` keyed by `type-property`, PVE's HA rules): the discriminator is a
    # parameter the vendor requires, published with its own schema; each variant's parameters are
    # merged as a union (one a variant does not take is still refused by the vendor, as now).
    if params.get("type-property") and isinstance(params.get("type-property-schema"), dict):
        out.setdefault(params["type-property"], params["type-property-schema"])
    for block in params.get("allOf") or []:
        if isinstance(block, dict):
            for name, spec in properties(block).items():
                out.setdefault(name, spec)
    # A UNION IS OPTIONAL WHERE ANY VARIANT IS. Keeping the first variant's spec made `nodes`
    # (required by node-affinity only) required for every HA rule, and refused a resource-affinity
    # rule the vendor takes. A name is required only when every variant requires it.
    variants = [properties(b) for b in params.get("oneOf") or [] if isinstance(b, dict)]
    for name in dict.fromkeys(n for v in variants for n in v):
        if name in out:
            continue
        carrying = [v[name] for v in variants if name in v]
        spec = carrying[0]
        # A word the variants do not all publish with the same value is not this parameter's word.
        spec = {k: x for k, x in spec.items()
                if k not in _VARIANT_WORDS or all(c.get(k, _ABSENT) == x for c in carrying)}
        if not all(name in v and not v[name].get("optional") for v in variants):
            spec = {**spec, "optional": 1}
        out[name] = spec
    return out


#: Every keyword the four api-viewers write on a list's row schema (surveyed 2026-11-13). `properties`,
#: `allOf`, `oneOf` and `type-property` say what a row carries and are read; the rest describe it.
_ROW_WORDS = frozenset({"type", "description", "additionalProperties", "properties", "allOf", "oneOf",
                        "type-property", "type-property-schema", "instance-type", "links", "format"})


def _is_optional(spec: object) -> bool:
    """The vendor writes `optional` as 1, 0, "1" or leaves it out; only a set flag is optional."""
    return isinstance(spec, dict) and spec.get("optional") in (1, True, "1", "true")


def _required(schema: dict, where: str) -> set[str] | None:
    """The fields the vendor publishes as present on every object this schema describes, or None when it
    names no field at all. `properties`: each field not marked optional. `allOf` (PBS and PDM nest a
    row this way): every block describes the row, so the union. `oneOf` (a row that is one of several
    kinds): only what every kind requires, so the intersection; a kind that names no field requires
    nothing; and the field the vendor names the kind by (`type-property`), which every such row carries
    unless its own schema marks it optional. A keyword outside the ones the four trees carry (`_ROW_WORDS`)
    is a shape this reader does not know and refuses the build: never read past, never guessed."""
    if unknown := sorted(k for k in schema if k not in _ROW_WORDS):
        raise SystemExit(f"{where}: the vendor's returns uses {', '.join(unknown)}, a form this build does not read")
    found: set[str] | None = None
    props = schema.get("properties")
    if props is not None:
        if not isinstance(props, dict):
            raise SystemExit(f"{where}: the vendor's returns carries properties that are not a table")
        found = {name for name, spec in props.items() if not _is_optional(spec)}
    for combinator in ("allOf", "oneOf"):
        blocks = schema.get(combinator)
        if blocks is None:
            continue
        if not (isinstance(blocks, list) and blocks and all(isinstance(b, dict) for b in blocks)):
            raise SystemExit(f"{where}: the vendor's returns carries a {combinator} that is not a list of schemas")
        parts = [_required(b, where) for b in blocks]
        if combinator == "allOf":
            named = [x for x in parts if x is not None]
            got = set().union(*named) if named else None
        else:
            got = set.intersection(*(x or set() for x in parts))
        if got is not None:
            found = got if found is None else found | got
    kind = schema.get("type-property")
    if kind is not None:
        if not (isinstance(kind, str) and kind and "oneOf" in schema):
            raise SystemExit(f"{where}: the vendor's returns names a type-property that is not a field of a oneOf")
        if not _is_optional(schema.get("type-property-schema")):
            found = (found or set()) | {kind}
    return found


def row_fields(returns: object, where: str) -> list[str] | None:
    """THE VENDOR'S ROW, as published: for a call whose `returns` is an array of objects, the fields the
    vendor says every row carries (not marked `optional`), sorted. None when the answer is not a list of
    objects or the vendor names no field for its rows; `[]` when it names fields and requires none."""
    if not isinstance(returns, dict) or returns.get("type") != "array":
        return None
    items = returns.get("items")
    if not isinstance(items, dict):
        return None
    found = _required(items, where)
    return None if found is None else sorted(found)


def gates() -> dict[str, list[tuple[str, str]]]:
    """The address-independent policy Proximo ALREADY enforces, read out of the code that owns it.

    Lifted programmatically from `rawdoor._GATED` rather than retyped: two copies of a policy are
    one check, and the copy always loses.
    """
    return {product: list(entries) for product, entries in rawdoor._GATED.items()}


#: THE VENDOR'S OWN WORDS ABOUT A PARAMETER, kept as published and under the vendor's own keys (John,
#: 2026-11-27: "if we are gating shouldnt it use the proxomox corpus to the letter ... that means we
#: are offering a configurable wihtout explaining its use"). Until then the build kept the type, the
#: optional flag and the first 200 characters of the description, so a plan could not show that a
#: rollback's `start` defaults to 0.
_PARAM_WORDS = ("default", "enum", "minimum", "maximum", "requires")

#: The words a merged parameter keeps only when every variant that carries it publishes the same value.
_VARIANT_WORDS = ("description", *_PARAM_WORDS)
_ABSENT = object()


def _param(spec: dict) -> dict:
    """One parameter as the row carries it: type, optional, the vendor's whole sentence, and each of
    `_PARAM_WORDS` the vendor published for it."""
    out = {"type": spec.get("type"), "optional": bool(spec.get("optional")),
           "description": spec.get("description") or ""}
    out.update({k: spec[k] for k in _PARAM_WORDS if k in spec})
    return out


def build(cache: pathlib.Path) -> list[dict]:
    gated = gates()
    rows: list[dict] = []
    for product in apitree.PRODUCTS:
        source = cache / f"{product}-apidoc.js"
        if not source.exists():
            raise SystemExit(f"missing {source} - run with --fetch")
        for node in parse(source):
            for path, method, info in walk(node):
                props = properties(info.get("parameters") or {})
                rule = info.get("permissions")   # never `or None`: a published {} is refused, not read as none
                if wrong := apitree.rule_problem(rule, product):
                    raise SystemExit(f"{product} {method} {path}: the vendor's permission rule: {wrong}")
                gate = next((why for prefix, why in gated.get(product, ())
                             if path.startswith(prefix)), None)
                rows.append({
                    "product": product,
                    "path": path,
                    "method": method,
                    # DERIVED, TOTAL, CANNOT DRIFT. This one column replaces 924 docstring markers.
                    "access": "read" if method == "GET" else "mutate",
                    # Not REST reads/writes (console + migration tunnels, protocol roots).
                    "excluded": bool(apitree.excluded(product, path)),
                    # A curated tool already stands guard here; the door points at it.
                    "gate": gate,
                    # The vendor's own parameter schema. Argument validation is PUBLISHED.
                    "params": {name: _param(spec) for name, spec in props.items()},
                    # THE ONLY HUMAN-AUTHORED COLUMN. None = untiered = strictest handling.
                    "tier": None,
                    # The vendor's sentence for the address: what `find` ranks on.
                    "description": " ".join((info.get("description") or "").split()),   # one line, as find ranks it
                    # THE VENDOR'S PERMISSION RULE, VERBATIM: what a token must hold for this call (the
                    # may/never map lines it up with what the token holds). Never guessed: a shape the
                    # map does not know refuses the build.
                    "permissions": rule,
                    # THE VENDOR'S ROW: the fields it publishes as present on every row a list read
                    # answers (`returns.items`, each not marked optional). None = not a list of objects, or
                    # no field named. What the estate memory holds a list to before it may retire by it.
                    "row": row_fields(info.get("returns"), f"{product} {method} {path}") if method == "GET" else None,
                })
    rows.sort(key=lambda r: (r["product"], r["path"], r["method"]))
    return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--cache", default=".apidoc-cache", type=pathlib.Path)
    ap.add_argument("--fetch", action="store_true")
    args = ap.parse_args()
    if args.fetch:
        fetch(args.cache)
    rows = build(args.cache)
    blob = json.dumps(rows, separators=(",", ":"), sort_keys=True).encode()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_bytes(gzip.compress(blob, mtime=0))  # mtime=0 -> byte-reproducible
    print(f"{len(rows)} rows -> {OUT} ({OUT.stat().st_size:,} B gz, {len(blob):,} B raw)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
