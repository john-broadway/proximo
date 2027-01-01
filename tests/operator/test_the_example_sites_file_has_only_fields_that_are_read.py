"""The example sites file that ships gives only fields that the core reads.

`packaging/sites.example.toml` is the file that README and SETUP send a new operator to.
An operator copies it, so a field in it that nothing reads would be a setting that does nothing.
This drives the real loader. A field that the core reads changes the Remote that it builds,
or the loader refuses the change. A field whose value can change with no change in the
Remote is dead, and the example must not teach it. (Removal is the wrong probe: the
example sets `verify_tls = true`, the default, and its removal changes nothing.)
"""
from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from proximo.errors import ProximoError
from proximo.operator import sites

EXAMPLE = Path(__file__).resolve().parents[2] / "packaging" / "sites.example.toml"


def _other(v: object) -> object:
    if isinstance(v, bool):
        return not v
    if isinstance(v, int):
        return v + 1
    if isinstance(v, dict):
        return {k: _other(x) for k, x in v.items()}
    return f"{v}x"


def _each(tables: dict[str, dict[str, dict]]):
    return [(site, name, fields) for site, remotes in tables.items() for name, fields in remotes.items()]


def dead_fields(tables: dict[str, dict[str, dict]], estate) -> list[tuple[str, str, str]]:
    """Each (site, remote, field) whose value can change while the Remote stays the same."""
    dead: list[tuple[str, str, str]] = []
    for site, name, fields in _each(tables):
        estate.write(tables)
        whole = sites.remote(site, name)
        for key, value in fields.items():
            if key == "product":
                continue          # a different product is a different remote: the loader checks it first
            altered = {s: {n: ({**f, key: _other(value)} if (s, n) == (site, name) else f) for n, f in i.items()}
                       for s, i in tables.items()}
            estate.write(altered)
            try:
                if sites.remote(site, name) == whole:
                    dead.append((site, name, key))
            except ProximoError:
                continue   # the core read it, and held it to a rule
    return dead


@pytest.fixture
def example() -> dict[str, dict[str, dict]]:
    with EXAMPLE.open("rb") as f:
        return tomllib.load(f)["sites"]


def test_the_example_is_a_sites_file_that_the_loader_accepts(example, estate):
    estate.write(example)
    assert sites.estate() == {"home": {"main": "pve", "backup": "pbs", "mail": "pmg", "dc": "pdm"},
                              "edge": {"main": "pve"}}


def test_the_example_gives_no_field_that_the_core_ignores(example, estate):
    assert dead_fields(example, estate) == []


def test_the_check_sees_a_dead_field_when_one_is_planted(example, estate, monkeypatch):
    """The control. The loader refuses a field that it does not know, so a dead field is planted by
    making the loader know it: `fingerprint_note` is then accepted and read by nothing."""
    from proximo.vendor import wire
    monkeypatch.setattr(wire, "FIELDS", wire.FIELDS | {"fingerprint_note"})
    planted = {s: {n: dict(f) for n, f in i.items()} for s, i in example.items()}
    planted["home"]["main"]["fingerprint_note"] = "pve"
    assert dead_fields(planted, estate) == [("home", "main", "fingerprint_note")]


@pytest.mark.parametrize("field", ["ssh_target", "node", "forbit", "kind"])
def test_a_file_with_a_field_that_the_core_does_not_read_is_refused(field, example, estate):
    """The core reads none of these names, so the loader refuses the file. A wrong name for
    `forbid` is the dangerous case: the limit that the operator wrote would not apply."""
    planted = {s: {n: dict(f) for n, f in i.items()} for s, i in example.items()}
    planted["home"]["main"][field] = "x"
    estate.write(planted)
    with pytest.raises(ProximoError, match=f"a field that Proximo does not read: {field}"):
        sites.load()


@pytest.mark.parametrize("site,node,destination", [
    ("home", "pve-01", "home-pve01"), ("home", "pve-02", "home-pve02"),
    ("edge", "edge-01", "root@edge-01.example.com"),
])
def test_each_node_destination_of_the_example_is_loaded(site, node, destination, example, estate):
    estate.write(example)
    before = sites.remote(site, "main")
    assert dict(before.nodes)[node] == destination
    changed = {s: {n: dict(f) for n, f in i.items()} for s, i in example.items()}
    changed[site]["main"]["nodes"] = {**changed[site]["main"]["nodes"], node: destination + "-changed"}
    estate.write(changed)
    after = sites.remote(site, "main")
    assert dict(after.nodes)[node] == destination + "-changed"
