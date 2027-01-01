"""proximo_find: from the words of an operator to the path that the vendor publishes.

A caller asks "list the datastores" or "guest status", and the table has `/admin/datastore` and
`/nodes/{node}/qemu/{vmid}/status/current`. The search uses no model:

  * Verbs pick the method (HTTP semantics): `list`, `get` and `show` mean GET, `create`, `add` and `start`
    POST, `update` and `set` PUT, `delete` and `remove` DELETE. A verb adds weight for its method and removes
    weight from the others. A row does not have to match a verb.
  * A verb that the path spells ranks the row: `stop vm` asks for `.../status/stop`, not each POST under
    qemu. A verb that is a segment of the path adds the weight of a segment. It only orders the rows that the
    other words admit, and the sentence of the vendor or a parameter name does not count.
  * Words score by where they match: a path segment 3, the vendor description of the operation 2, a
    parameter name 1. Paths split on `/`, `-` and `_`, and plurals become singular ("datastores" is
    `datastore`).
  * Enough of the question must match: a third of its words, at least one in a segment or the description.
    Else nothing comes back, so a nonsense query gives no junk.
  * The search drops text in parentheses, because it is detail about the answer.
  * Synonyms are a record (`records/vocab.toml`, in the one JSON file), each with a use of the word by the
    vendor.

The descriptions rank the rows but are not in the answer.
"""
from __future__ import annotations

import math
import re
from functools import cache
from typing import Any

from proximo import echo
from proximo.core import governance
from proximo.core.row import READ, Row
from proximo.errors import ProximoError
from proximo.vendor import api_tree

# What each verb asks the vendor to do, by HTTP semantics.
_VERBS = {
    "GET": {"list", "get", "read", "show", "view", "fetch", "query", "describe", "info", "retrieve", "check",
            "see", "display", "inspect", "look"},
    "POST": {"create", "add", "new", "start", "stop", "run", "trigger", "send", "upload", "execute",
             "shutdown", "reboot", "suspend", "resume", "restore", "migrate", "clone", "order",
             "renew", "generate", "apply", "reload", "restart"},
    "PUT": {"update", "set", "edit", "modify", "change", "configure", "rename", "move", "resize"},
    "DELETE": {"delete", "remove", "destroy", "purge", "drop", "forget", "revoke", "unregister"},
}
_VERB_OF = {w: m for m, ws in _VERBS.items() for w in ws}
_STOP = {"the", "an", "of", "for", "to", "in", "on", "and", "or", "all", "by", "with", "is", "this",
         "its", "from", "at", "as", "be", "via", "per", "one", "single", "each", "every", "any",
         "current", "given"}
_SEGMENT, _DESCRIPTION, _PARAM = 3, 2, 1


def stem(word: str) -> str:
    """Make a plural singular: datastores to datastore, entries to entry, boxes to box, statuses to status.
    It removes `es` only after s, x, z or sh, so `nodes` becomes `node`, not `nod`. Words that end in `ss`,
    `us` or `is` keep their s."""
    if len(word) <= 4 or word.endswith(("ss", "us", "is")):     # status, virus, analysis
        return word
    if word.endswith("ies"):
        return word[:-3] + "y"
    if word.endswith("es") and word[:-2].endswith(("s", "x", "z", "sh")):
        return word[:-2]
    return word[:-1] if word.endswith("s") else word


def verb_methods(words: list[str]) -> set[str]:
    """The HTTP methods that the verbs in `words` ask for ("delete", "stop", "list"). A caller that must not
    act on words that ask for something else uses this to see what the operator said."""
    return {_VERB_OF[w.lower()] for w in words if w.lower() in _VERB_OF}


def tokens(text: str) -> list[str]:
    return [stem(t) for t in re.split(r"[^a-z0-9]+", text.lower()) if t]


@cache
def synonyms() -> dict[str, frozenset[str]]:
    """The vocabulary from the one JSON file, checked with `compile_vocabulary` as the build checks
    `records/vocab.toml`, in the order of the record."""
    return compile_vocabulary(api_tree.published()["vocab"])


def compile_vocabulary(section: list[dict[str, Any]]) -> dict[str, frozenset[str]]:
    """Compile the record, and refuse by name a line with no meaning. `section` is the `vocab` list
    of the one JSON file (`{word, means}` for each entry). It has no side effects, so the build and the load
    both use it."""
    bad = [v.get("word") for v in section
           if not (isinstance(v, dict) and isinstance(v.get("word"), str) and v["word"]
                   and isinstance(v.get("means"), list) and v["means"]
                   and all(isinstance(m, str) and m for m in v["means"]))]
    if bad:
        raise ProximoError(f"vocab.toml carries lines without a meaning: {sorted(str(b) for b in bad)}")
    return {v["word"]: frozenset(v["means"]) for v in section}


@cache
def descriptions() -> dict[tuple[str, str, str], str]:
    """A dict from (product, METHOD, path) to the sentence of the vendor. Each authored row of the shell lane
    has its own sentence, so `find` reaches it by meaning."""
    return {(r["product"], r["method"], r["path"]): r["description"] for r in api_tree.published()["rows"]}


@cache
def _index() -> tuple[tuple[Row, frozenset[str], frozenset[str], frozenset[str]], ...]:
    desc = descriptions()
    out = []
    for row in governance.table().values():
        segs = frozenset(t for s in row.path.strip("/").split("/") if not s.startswith("{") for t in tokens(s))
        said = frozenset(tokens(desc.get((row.product, row.method, row.path), ""))) - _STOP
        params = frozenset(t for p in row.params for t in tokens(p))
        out.append((row, segs, said, params))
    return tuple(out)


def _said(alts: frozenset[str], said: frozenset[str]) -> bool:
    """True if the sentence of the vendor uses a word or starts a word with it (4 letters or more): `config`
    matches "configuration" and `stat` "statistics". A path segment must match whole."""
    return bool(alts & said) or any(len(a) >= 4 and w.startswith(a) for a in alts for w in said)


@cache
def _stopwords() -> frozenset[str]:
    """Filler words, without each one that the table has as a path segment: `current` is filler in "the current
    config" but a path word in `/status/current`, and the search never drops a path word."""
    return frozenset(_STOP - {t for _, segs, _, _ in _index() for t in segs})


# A term: (the said word with its synonyms), (the said word alone).
Term = tuple[frozenset[str], frozenset[str]]


def _terms(query: str) -> tuple[list[Term], set[str], set[str]]:
    """The parts of the question, in this order:
    - the terms: its words, each with its synonyms
    - the methods of its verbs
    - each named product"""
    q = re.sub(r"\([^)]*\)?", " ", query.lower())
    raw = [t for t in re.split(r"[^a-z0-9]+", q) if len(t) > 1]    # a lone letter is the end of a possessive
    syn = synonyms()
    stop = _stopwords()
    named = {t for t in raw if t in api_tree.PRODUCTS}
    methods = {_VERB_OF[t] for t in raw if t in _VERB_OF}
    said = [t for t in raw if t not in api_tree.PRODUCTS and t not in _VERB_OF and t not in stop]
    terms = [(frozenset({stem(t)} | {stem(m) for m in syn.get(t, ())}), frozenset({stem(t)}))
             for t in said]
    return terms, methods, named


class _Hit:
    """A row with a score, and whether the score used only a synonym."""
    __slots__ = ("score", "row", "by_synonym")

    def __init__(self, score: int, row: Row, by_synonym: bool):
        self.score, self.row, self.by_synonym = score, row, by_synonym


def _rank(terms: list[Term], methods: set[str], product: str | None, method: str | None,
          strict: bool, verbs: frozenset[str] = frozenset(),
          products: tuple[str, ...] | None = None) -> list[_Hit]:
    """Score the rows. `verbs` are the verbs that the operator said. A verb that the path spells orders the rows
    that the terms admit, but admits none. `products`, if given, are the only products whose rows can match."""
    need = len(terms) if strict else max(1, math.ceil(len(terms) / 3))
    scored = []
    for row, segs, said, params in _index():
        if (product and row.product != product) or (method and row.method != method):
            continue
        if products is not None and row.product not in products:
            continue
        score = matched = 0
        by_synonym = landed = in_path = False
        for alts, own in terms:
            weight = (_SEGMENT if alts & segs else 0 if strict
                      else _DESCRIPTION if _said(alts, said) else _PARAM if alts & params else 0)
            in_path = in_path or weight == _SEGMENT
            if weight == _SEGMENT and strict and not own & segs:
                by_synonym = True
            landed = landed or bool(alts & (segs | said))
            score += weight
            matched += weight > 0
        if terms and (matched < need or not landed):
            continue
        # The caller said a verb of a read, and this row is a change. It matches only when its path spells a
        # word: a word in its description alone ("stopped" in the text of a PUT) does not answer "show stopped".
        if terms and methods == {"GET"} and row.method != "GET" and not in_path:
            continue
        if methods:
            score += 2 if row.method in methods else -2
        for verb in verbs:
            score += _SEGMENT if verb in segs else 0
        scored.append(_Hit(score, row, by_synonym))
    return scored


def find(query: str, product: str | None = None, limit: int = 5, *, strict: bool = False,
         method: str | None = None, products: tuple[str, ...] | None = None) -> dict[str, Any]:
    """Find the published paths for the words. `products`, if given, are the only products whose paths can
    match. `method` keeps one HTTP method and is never a word to find. With `strict`, each word must be a segment
    of the path, so a parameter name cannot make a match. It is for a caller that acts on one match (proximo_plan
    with words). One strict match that only a synonym reaches has the mark `choose`, and plan does not act on it."""
    terms, methods, named = _terms(query)
    quoted = echo.said(query, "words")         # the words of the caller, or their length if over the limit
    if not terms and not methods:
        raise ProximoError("give proximo_find one or more words to look for")
    verbs = frozenset(stem(t) for t in re.split(r"[^a-z0-9]+", re.sub(r"\([^)]*\)?", " ", query.lower()))
                      if t in _VERB_OF)
    scored = _rank(terms, methods, product, method, strict, verbs, products)
    if not scored:
        return {"matches": [], "note": f"no published path matched {quoted}; try other words "
                                       f"(a verb and a noun: 'list datastores') or a product filter"}
    scored.sort(key=lambda h: (-h.score, bool(named) and h.row.product not in named,
                               not methods and h.row.access != READ,
                               h.row.path.count("/"), len(h.row.path), h.row.product, h.row.method, h.row.path))
    top = scored[:limit]
    out: dict[str, Any] = {
        "matches": [{"product": h.row.product, "method": h.row.method, "published_path": h.row.path,
                     "access": h.row.access,
                     "params": sorted(h.row.params)}
                    for h in top],
        "total": len(scored), "truncated": len(scored) > limit}
    if strict and len(scored) == 1 and scored[0].by_synonym:
        out["choose"] = "reached only through a synonym; confirm the path before acting on it"
    # If several products share the best score and the question names none, say which. The caller picks one,
    # because the words cannot set an order.
    best = {h.row.product for h in scored if h.score == scored[0].score}
    if not product and not named and len(best) > 1:
        out["products"] = sorted(best)
        out["note"] = f"{', '.join(sorted(best))} each publish this; name the product you mean"
    return out
