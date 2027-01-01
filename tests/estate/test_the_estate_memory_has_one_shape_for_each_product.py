"""The memory knows a product only through its shape (`vendor/<product>/memory.py`). A product with no shape
feeds nothing, finds nothing and learns nothing."""
from __future__ import annotations

import subprocess
import sys

import pytest

from estate_memory_remote import _put_meta, _shape
from proximo.core import engine, path_check
from proximo.estate import memory
from proximo.vendor import api_tree


@pytest.mark.parametrize("product", api_tree.PRODUCTS)
def test_the_memory_and_the_shape_can_each_be_imported_first(product):
    of = f"proximo.vendor.{product}.memory"
    for first, second in ((of, "proximo.estate.memory"), ("proximo.estate.memory", of)):
        code = f"import {first}, {second}, sys; from proximo.estate import memory; " \
               f"sys.exit(memory.shape({product!r}) is not sys.modules[{of!r}].SHAPE)"
        subprocess.run([sys.executable, "-c", code], check=True)      # noqa: S603 -- the code is above


def test_a_product_with_no_shape_feeds_nothing_and_finds_nothing(estate):
    assert memory.feeds("nope") == frozenset()
    assert memory.resolve("x", product="nope", url="https://pve.invalid:8006/api2/json") == {
        "source": "memory", "verdict": "not_in_memory", "found": False, "paths": []}
    with pytest.raises(memory.Unusable, match="nope"):
        engine.learn("nope", config=estate.remote("pve"))


def test_a_path_is_checked_on_its_own_product(monkeypatch):
    memory._published.cache_clear()
    asked = []
    monkeypatch.setattr(path_check, "published", lambda p, m, path: asked.append(p) or None)
    try:
        memory._published("pbs", "/admin/datastore")
    finally:
        memory._published.cache_clear()          # the answer of the fake does not live on
    assert asked == ["pbs"]


@pytest.fixture
def found(tmp_path, monkeypatch):
    """What `where` finds for some words, in a memory with these things and a shape with these rules."""
    ledger = str(tmp_path / "audit.log")

    def ask(words, things, **rules):
        monkeypatch.setitem(memory.SHAPES, "zz", _shape(**{
            "kinds": ("group", "store"), "show": lambda r: {"id": r["key"]}, **rules,
            "things": lambda read: [memory.Thing(kind, key, ident=ident, name=name)
                                    for kind, key, ident, name in things]}))
        memory.feed(ledger, "zz", "box", "/a", {}, {}, [], source="s", untrusted=False)
        out = memory.where(ledger, "zz", "box", words, receipt=False)
        return [(m["kind"], m["id"]) for m in out.get("matches", ())]
    return ask


def test_the_kinds_are_shown_in_the_order_of_the_shape(found):
    things = [("other", "4", "x", "x"), ("store", "3", "x", "x"), ("group", "2", "x", "x"), ("another", "1", "x", "x")]
    assert [k for k, _ in found("x", things)] == ["group", "store", "another", "other"]     # not named: last, by name


def test_digits_are_a_name_only_for_a_kind_whose_name_is_an_id(found):
    things = [("group", "a/vm/105", "vm/105", "105"), ("store", "105x", "s1", "105")]
    assert found("105", things, id_names=frozenset({"group"})) == [("group", "a/vm/105")]
    assert found("10", things, id_names=frozenset({"group"})) == []                         # no part of an id
    assert found("105", things) == []


def test_a_kind_can_keep_its_id_or_its_name_out(found):
    things = [("group", "g1", "gid", "same"), ("store", "s1", "sid", "same")]
    rules = {"no_ident_kinds": frozenset({"group"}), "no_name_kinds": frozenset({"store"})}
    assert found("same", things, **rules) == [("group", "g1")]
    assert found("sid", things, **rules) == [("store", "s1")] and found("gid", things, **rules) == []


def test_a_key_that_is_an_id_of_proxmox_is_found_and_no_other_key(found):
    things = [("group", "remote/a/guest/105", "105", "web"), ("store", "remote/a/store/s1", "s1", "s1")]
    rules = {"global_ids": frozenset({"group"})}
    for words in ("remote/a/guest/105", "group remote/a/guest/105"):
        assert found(words, things, **rules) == [("group", "remote/a/guest/105")]
        assert found(words, things) == []
    for words in ("store remote/a/guest/105", "remote/a/store/s1", "remote/a/guest/10", "REMOTE/a/guest/105"):
        assert found(words, things, **rules) == []


def test_a_key_comes_before_an_id_and_an_id_before_a_name_and_each_thing_once(found):
    things = [("store", "s3", "y", "same"), ("group", "g2", "same", "x"), ("group", "same", "same", "same")]
    assert found("same", things, global_ids=frozenset({"group"})) == [
        ("group", "same"), ("group", "g2"), ("store", "s3")]


def test_a_shape_that_does_not_answer_uses_refuses_it(tmp_path, monkeypatch):
    monkeypatch.setitem(memory.SHAPES, "zz", _shape())
    with pytest.raises(memory.Unusable, match="relates nothing on zz"):
        memory.uses(str(tmp_path / "audit.log"), "zz", "box", "tank", receipt=False)


@pytest.mark.parametrize("sights", [{}, {"/a": ("a_sight",)}])
def test_uses_says_that_the_last_learn_did_not_see_all(tmp_path, monkeypatch, sights):
    monkeypatch.setitem(memory.SHAPES, "zz", _shape(uses_list="A", sights=sights))
    ledger = str(tmp_path / "audit.log")
    for sight in ("partial", "whole"):
        _put_meta(ledger, "zz", "box", last_fed=1.0, learn_sight=sight)
        why = memory.uses(ledger, "zz", "box", "tank", receipt=False)["why"]
        assert ("partial_sight" in why) is (sight == "partial")
