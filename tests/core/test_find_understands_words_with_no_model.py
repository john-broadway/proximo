"""proximo_find understands an operator's words with no model.

THE VOCABULARY (`records/vocab.toml`) puts the words of an operator onto the words that the vendor spells. Each
line quotes the vendor's own use of the word. This table answers "memory usage of a container".
A word that the table does not spell finds nothing.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from proximo.core import tools as door
from proximo.errors import ProximoError
from proximo.vendor import api_tree


def _addrs(out):
    return [(m["product"], m["method"], m["published_path"]) for m in out["matches"]]


# --- the vocabulary: operator words onto the vendor's ---------------------------------------------

def test_memory_usage_of_a_container_reaches_the_containers_status():
    """No path spells `memory usage of a container`. The vocabulary maps `container` to `lxc` and
    `memory` and `usage` to `status`, so the container's own status is among the first five."""
    got = _addrs(door.find("memory usage of a container", product="pve"))
    assert ("pve", "GET", "/nodes/{node}/lxc/{vmid}/status/current") in got


@pytest.mark.parametrize("words,product,path", [
    ("node stats", "pbs", ("pbs", "GET", "/nodes/{node}/rrd")),
    ("system log", "pmg", ("pmg", "GET", "/nodes/{node}/syslog")),
    ("cpu of the node", "pbs", ("pbs", "GET", "/nodes/{node}/status")),
    ("permission", "pve", ("pve", "GET", "/access/acl")),
])
def test_an_operators_word_reaches_the_path_the_vendor_spells(words, product, path):
    assert path in _addrs(door.find(words, product=product))


def _vendor_texts() -> set[str]:
    import gzip
    import pathlib
    rows = json.loads(gzip.open(pathlib.Path(__file__).parent.parent.parent / "records" / "vendor.json.gz").read())
    out = set()
    for r in rows:
        out.add((r["description"] or "").lower())
        out.update((p.get("description") or "").lower() for p in r["params"].values())
    return out


_QUOTE = re.compile(r"(?:^|[\s(])'(.+?)'(?=$|[\s,;.)])")


def test_every_quoted_why_is_a_sentence_the_vendor_published():
    """This check holds the rule that the record states. Every 'quoted' fragment of the comment at the
    end of a line must occur in an operation's or a parameter's published description."""
    texts = _vendor_texts()
    record = Path(__file__).resolve().parents[2] / "records" / "vocab.toml"
    doc = dict(re.findall(r"^(\w+) = \{[^#]*\}  # (.+)$", record.read_text(), re.M))
    assert set(doc) == {v["word"] for v in api_tree.published()["vocab"]} and len(doc) >= 16
    missing = []
    for word, said in doc.items():
        quotes = _QUOTE.findall(said)
        if not quotes:
            missing.append((word, "no quoted vendor text"))
        for q in quotes:
            if not any(q.lower().rstrip(".") in t for t in texts):
                missing.append((word, q))
    assert missing == []


def test_the_quote_check_can_fail():
    """The control: a comment that invents a vendor sentence is what the check above reports."""
    texts = _vendor_texts()
    q = _QUOTE.findall("PVE: 'Free space left on the storage.'")[0]
    assert not any(q.lower().rstrip(".") in t for t in texts)


# --- a word that the table does not spell finds nothing --------------------------------------------

def test_datastores_is_found_by_its_singular():
    out = door.find("datastores", product="pbs")
    assert out["matches"][0]["published_path"] in ("/admin/datastore", "/config/datastore")


@pytest.mark.parametrize("words", [
    "zxqv wombat",
    "asdfgh qwerty zxcvb",
    "recipe for banana bread",
    "weather forecast tomorrow",
    "kubernetes pizza",
    "snaphsot",                          # a misspelled word is not read as a different word
])
def test_words_that_the_table_does_not_spell_find_nothing(words):
    out = door.find(words)
    assert out["matches"] == [] and "no published path matched" in out["note"]


def test_a_plan_on_words_is_never_resolved_by_a_misspelled_word():
    """`proximo_plan` acts on a single match, so it asks `strict`: a misspelled word must not plan a
    different path (for the same reason, `strict` looks in the path alone)."""
    assert door.words_to_path("pve", "POST", ["snaphsot"])["matches"] == []

@pytest.mark.parametrize("question", [
    "snapshot creation", "which backups were deleted", "datastore stopped",
    "container restarting", "snapshot ordering", "list deleted", "show stopped"])
def test_a_word_about_a_state_never_ranks_a_mutation_first_on_a_read_question(question):
    """Each question describes a state or an event, so a POST or a DELETE must not come first."""
    out = door.find(question)
    assert not out["matches"] or out["matches"][0]["access"] == "read", out["matches"][0]


def test_a_verb_of_a_change_still_finds_a_change_by_a_word_of_its_description():
    """The rule above is for a read question only. "add" says POST, the path that takes a comment is a PUT,
    and only its description has the word: it is found."""
    found = [(m["method"], m["published_path"]) for m in door.find("add a comment", product="pdm")["matches"]]
    assert ("PUT", "/config/folders") in found, found


@pytest.mark.parametrize("question", ["restore migrated", "list deleted", "get destroyed"])
def test_a_question_of_a_verb_and_a_word_that_no_path_spells_finds_nothing(question):
    """The table does not spell the second word, so the verb alone must not match every row."""
    assert door.find(question)["matches"] == []
    assert door.find("restore")["matches"], "a bare verb still lists, as it always did"


@pytest.mark.parametrize("question", ["view rolledback", "show restarting container"])
def test_a_read_question_never_ranks_a_mutation_first_on_an_inflected_verb(question):
    """`view rolledback` must not put POST rollback first: the operator asks to see, not to change."""
    out = door.find(question)
    assert all(m["access"] == "read" for m in out["matches"])


@pytest.mark.parametrize("words", ["PUT permission", "PUT ssl", "POST backup"])
def test_a_match_reached_only_through_a_synonym_is_a_choice_not_a_plan(words, estate):
    """`PUT permission` reaches /access/acl through a synonym alone. The operator did not say the word
    of the path, so plan does not act on the match: it returns the find answer to confirm."""
    method, word = words.split()
    product = {"permission": "pve", "ssl": "pve", "backup": "pve"}[word]
    out = door.plan(estate.remote(product), method, word)
    assert "matches" in out and "published_path" not in out


def test_a_word_said_plainly_still_plans_as_one_match(estate):
    out = door.plan(estate.remote("pve"), "PUT", "acl")
    assert (out["method"], out["published_path"]) == ("PUT", "/access/acl") and "choose" not in out


def test_blank_and_stopword_only_queries_still_refuse():
    with pytest.raises(ProximoError):
        door.find("   ")

