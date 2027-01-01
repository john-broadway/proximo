"""proximo_find: the operator's words to the published path.

A small local model cannot do a job whose path it cannot find. The bench is the vocabulary of
Proximo 0.44: its tool names and its docstring sentences (`tests/data/find-bench-0.44.json`).
The gate below holds the search to that vocabulary, per product (a slice install) and without
one (the bundle). A control proves the gate can fail: the every-word rule, run through the same
gate, does.
"""
from __future__ import annotations

import json
import pathlib

import pytest

from proximo.core import governance, search
from proximo.core import tools as door
from proximo.errors import ProximoError
from proximo.vendor import api_tree
from test_a_record_that_does_not_parse_refuses_the_build import bj  # the records, built with their checks

BENCH = json.loads((pathlib.Path(__file__).parent.parent / "data" / "find-bench-0.44.json").read_text())

#: hit@5 in percent over all 449 cases, (product, bundle): the floor (every word in the path) gives
#: names 74/71, lines 7/7; this search gives names 94/90, lines 86/84. The gate sits under the
#: search and over the floor.
GATE = {("name", True): 0.88, ("name", False): 0.84, ("line", True): 0.78, ("line", False): 0.77}


def _hit5(field: str, with_product: bool, find=door.find) -> float:
    hits = 0
    for c in BENCH["cases"]:
        got = find(c[field], c["plane"] if with_product else None, 5)["matches"]
        hits += (c["method"], c["path"]) in [(m["method"], api_tree.normalized(m["published_path"])) for m in got]
    return hits / len(BENCH["cases"])


@pytest.mark.parametrize("field,with_product", list(GATE))
def test_the_04_vocabulary_finds_its_path(field, with_product):
    assert len(BENCH["cases"]) == 449 and BENCH["source"].startswith("v0.44.0")
    got = _hit5(field, with_product)
    assert got >= GATE[(field, with_product)], f"{field} {'product' if with_product else 'bundle'}: hit@5 {got:.0%}"


def test_the_gate_fails_a_rule_that_wants_every_word():
    """The control: the every-word rule (every word in the path) through the same gate."""
    def every_word(query, product=None, limit=5):
        try:
            return search.find(query, product=product, limit=limit, strict=True)
        except ProximoError:
            return {"matches": []}
    assert _hit5("name", True, every_word) < GATE[("name", True)]
    assert _hit5("line", True, every_word) < GATE[("line", True)]


# --- the hard cases, and the rules, each on its own -----------------------------------------------

def _addrs(out):
    return [(m["product"], m["method"], m["published_path"]) for m in out["matches"]]


def test_guest_status_finds_both_kinds_of_guest():
    got = _addrs(door.find("guest status", product="pve"))
    assert ("pve", "GET", "/nodes/{node}/qemu/{vmid}/status") in got
    assert ("pve", "GET", "/nodes/{node}/lxc/{vmid}/status") in got


def test_node_status_on_a_product_is_the_nodes_status():
    assert _addrs(door.find("node status", product="pve"))[0] == ("pve", "GET", "/nodes/{node}/status")


def test_on_the_bundle_a_question_every_product_answers_says_so():
    out = door.find("node status")
    assert len(out["products"]) > 1 and "name the product you mean" in out["note"]
    assert "products" not in door.find("node status", product="pve")


def test_a_verb_picks_the_method():
    assert _addrs(door.find("delete user", product="pbs"))[0][1] == "DELETE"
    assert _addrs(door.find("list users", product="pbs"))[0][1] == "GET"


def test_plurals_fold_and_a_parenthetical_or_a_possessive_is_not_a_word():
    assert _addrs(door.find("list datastores", product="pbs"))[0][2] in ("/admin/datastore", "/config/datastore")
    assert _addrs(door.find("get a PBS user's config (userid, enable, expire)", product="pbs"))[0] == \
        ("pbs", "GET", "/access/users/{userid}")


@pytest.mark.parametrize("plural,singular", [("nodes", "node"), ("statuses", "status"), ("boxes", "box"),
                                             ("entries", "entry"), ("datastores", "datastore"),
                                             ("viruses", "virus"), ("addresses", "address")])
def test_a_plural_and_its_singular_fold_to_one_word(plural, singular):
    assert search.stem(plural) == search.stem(singular)


def test_nonsense_finds_nothing_rather_than_a_handful_of_junk():
    out = door.find("zxqv wombat")
    assert out["matches"] == [] and "no published path matched" in out["note"]


def test_a_word_the_table_spells_is_never_filler():
    assert not (search._stopwords() & {t for _, segs, _, _ in search._index() for t in segs})
    assert "current" in search._STOP and "current" not in search._stopwords()     # the control


def test_the_descriptions_never_ship_in_the_answer():
    m = door.find("list datastores", product="pbs")["matches"][0]
    assert {"product", "method", "published_path", "access"} <= set(m)
    assert set(m) <= {"product", "method", "published_path", "access", "params"}
    assert "description" not in m


def test_every_row_of_the_table_has_the_vendors_sentence_or_none_published():
    desc = search.descriptions()
    rows = {(r.product, r.method, r.path) for r in governance.table().values()}
    assert rows == set(desc), sorted(rows ^ set(desc))[:5]
    assert sum(1 for v in desc.values() if v) >= 1780


# --- the vocabulary record ----------------------------------------------------------------------

def test_every_synonym_means_a_word_the_table_spells():
    segs = {t for _, s, _, _ in search._index() for t in s}
    for word, means in search.synonyms().items():
        assert {search.stem(m) for m in means} <= segs, word


@pytest.mark.parametrize("body", [
    b'[synonym]\nguest = { means = [] }\n',
    b'[synonym]\nguest = { means = ["qemu"], why = "x y z" }\n',
])
def test_a_synonym_without_a_meaning_or_with_another_key_is_refused(records, body):
    """The BUILD refuses it (the records fixture is the real build); the wheel never carries it."""
    with pytest.raises(ProximoError, match="without a meaning|`means` and nothing else"):
        records(**{"vocab.toml": body.decode()})


def test_a_planted_synonym_reaches_find():
    """THE CONTROL on the plumbing: a word planted in the record is served by `synonyms()`. Red when
    `synonyms` is missing from the caches the fixture clears (the stale real vocabulary would answer)."""
    real = (bj.RECORDS / "vocab.toml").read_text()
    assert "\nhost = " not in real
    vendor, texts, _ = bj.read_inputs()
    doc = bj.build(vendor, {**texts, "vocab.toml": real + '\nhost = { means = ["nodes"] }\n'})
    assert search.compile_vocabulary(doc["vocab"])["host"] == frozenset({"nodes"})


def test_a_planted_synonym_is_served_through_the_fixture(records):
    """The cache is PRIMED with the real vocabulary first; the plant must still be what is served.
    Without the priming, this test passes with `synonyms` missing from the fixture's cache list."""
    assert "host" not in search.synonyms()
    real = (bj.RECORDS / "vocab.toml").read_text()
    records(**{"vocab.toml": real + '\nhost = { means = ["nodes"] }\n'})
    assert search.synonyms()["host"] == frozenset({"nodes"})


# --- plan acts on words: it must never land on a different path ----------------------------------

def _wrong_singles(query_of) -> list[tuple[str, str, str, str]]:
    wrong = []
    for r in governance.table().values():
        words = " ".join(s for s in r.path.strip("/").split("/") if s and not s.startswith("{"))
        if not words:
            continue
        try:
            out = door.words_to_path(r.product, r.method, query_of(r, words).split())
        except ProximoError:          # every word is filler ("/" and the like): no match, no plan
            continue
        if out.get("total") == 1 and (out["matches"][0]["method"],
                                      out["matches"][0]["published_path"]) != (r.method, r.path):
            wrong.append((r.product, r.method, r.path, out["matches"][0]["published_path"]))
    return wrong


def test_planning_a_path_by_its_own_words_never_lands_on_another():
    """Over the WHOLE table: a row's own path words, with its method, resolve to that row
    or to a choice, never silently to a different one. The literal "post" is not a
    word to find: "POST create subscription keys" must not plan /auto-install/prepared."""
    assert _wrong_singles(lambda r, words: words) == []


def test_the_control_the_sweep_sees_a_wrong_single(monkeypatch):
    """The sweep is not vacuous: a find that answers ONE path with another, singly, is caught."""
    real = search.find

    def misplans(query, product=None, limit=5, *, strict=False, method=None):
        out = real(query, product=product, limit=limit, strict=strict, method=method)
        if query == "subscriptions keys" and method == "POST" and product == "pdm":
            return {"matches": [{"method": "POST", "published_path": "/auto-install/prepared"}], "total": 1}
        return out

    monkeypatch.setattr(search, "find", misplans)
    assert _wrong_singles(lambda r, words: words) == [("pdm", "POST", "/subscriptions/keys", "/auto-install/prepared")]


def test_plan_on_words_gives_a_choice_rather_than_a_guess(estate):
    out = door.plan(estate.remote("pdm"), "POST", "create subscription keys")
    assert "published_path" not in out
    assert ("POST", "/subscriptions/keys") in [(m["method"], m["published_path"]) for m in out["matches"]]


def test_the_stopword_cache_is_cleared_with_every_other_cache_built_from_the_table(monkeypatch):
    """`_stopwords` is built from `_index`, so the clear of the data caches clears it too. Else a
    plant that puts a filler word in a path segment leaves the stale set in place."""
    import functools

    from conftest import _clear_data_caches

    assert "the" in search._stopwords()                         # primed: the real table spells no /the/
    row = next(iter(governance.table().values()))
    index = ((row, frozenset({"the"}), frozenset(), frozenset()),)
    monkeypatch.setattr(search, "_index", functools.cache(lambda: index))
    _clear_data_caches()
    try:
        assert "the" not in search._stopwords(), "the stopword cache survived the clear"
    finally:
        # the cache now holds the PLANTED table's stopwords, and the patch's undo restores `_index` only.
        # Clear again after it, or the next file ranks against a one-row table
        monkeypatch.undo()
        _clear_data_caches()


@pytest.mark.parametrize("words, path", [
    ("stop vm", "/nodes/{node}/qemu/{vmid}/status/stop"),
    ("migrate vm", "/nodes/{node}/qemu/{vmid}/migrate"),
    ("start container", "/nodes/{node}/lxc/{vmid}/status/start"),
    ("clone container", "/nodes/{node}/lxc/{vmid}/clone"),
])
def test_a_verb_the_path_spells_ranks_it_first(words, path):
    """`stop vm` does not answer the create-VM path first. `stop` picks POST and is also a word to
    find in the path. Without that, every POST under qemu ties and the shallowest path wins."""
    top = search.find(words, product="pve")["matches"][0]
    assert (top["method"], top["published_path"]) == ("POST", path)


def test_a_verb_two_paths_spell_ranks_both_over_the_rest():
    """`shutdown vm` is two paths (the guest's power and the guest agent's own); both lead,
    and neither is the create-VM path."""
    top = search.find("shutdown vm", product="pve")["matches"][:2]
    assert {m["published_path"] for m in top} == {"/nodes/{node}/qemu/{vmid}/status/shutdown",
                                        "/nodes/{node}/qemu/{vmid}/agent/shutdown"}


def test_a_verb_orders_rows_and_admits_none():
    """The verb is a bonus on rows the other words admitted: the matches are the same set with
    or without it, and a question that is only junk and a verb still finds nothing."""
    with_verb = search.find("stop vm", product="pve", limit=500)
    terms, methods, _ = search._terms("stop vm")
    without = search._rank(terms, methods, "pve", None, False)
    found = {(m["method"], m["published_path"]) for m in with_verb["matches"]}
    assert found == {(h.row.method, h.row.path) for h in without}
    assert search.find("stop flurble")["matches"] == []
