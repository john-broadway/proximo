"""`proximo_find` answers with the concrete paths that memory knows for the
thing ("lxc 105" -> `GET /nodes/pve1/lxc/105/status/current`) and keeps the published paths for the
words. The seam is `memory.resolve`.

The rules this file holds the door to:

- The block is under ONE key, `memory`, and only when memory found the thing. Find makes no claim about
  a thing it does not know.
- Each remote of the sites file whose product has a memory shape gives its own block, in the order
  of the file.
- A memory failure never fails the find. The answer is then the one that memory-off gives.
- A recall row is written for an answer that memory gave and for nothing else.
- The answer is whole, and a path is never cut.
"""
from __future__ import annotations

import json
import os
import sqlite3

import pytest

from estate_memory_remote import LISTS, URL, _Wire
from proximo.core import engine, gates
from proximo.core import tools as mcp
from proximo.core.ledger import LedgerConfig
from proximo.errors import ProximoError
from proximo.estate import memory
from proximo.operator import sites
from proximo.vendor import api_tree
from test_the_estate_memory_holds_pbs_in_the_vendors_words import PBS
from test_the_estate_memory_holds_pbs_in_the_vendors_words import URL as PBS_URL
from test_the_estate_memory_holds_pbs_in_the_vendors_words import _Wire as _PbsWire
from test_the_estate_memory_holds_pdm_in_the_vendors_words import PDM
from test_the_estate_memory_holds_pdm_in_the_vendors_words import URL as PDM_URL
from test_the_estate_memory_holds_pdm_in_the_vendors_words import _Wire as _PdmWire
from test_the_estate_memory_holds_pmg_in_the_vendors_words import PMG
from test_the_estate_memory_holds_pmg_in_the_vendors_words import URL as PMG_URL
from test_the_estate_memory_holds_pmg_in_the_vendors_words import _Wire as _PmgWire

FEEDS = ("/cluster/resources", "/nodes/pve1/lxc/105/pending", "/nodes/pve1/qemu/100/pending",
         "/storage", "/cluster/backup", "/pools", "/access/acl", "/nodes/pve1/network")


def _hold(estate, product, url):
    """Give the estate a remote of `product` at `url`. The first one that a test holds
    replaces the default estate, so the estate has the remotes that the test names and no
    other. Each is in the site `lab`, with the name of its product, in the order they were held."""
    held = dict(estate.tables["lab"]) if getattr(estate, "held", False) else {}
    held[product] = estate.fields(product, base_url=url)
    estate.held = True
    estate.write({"lab": held})
    return url


def _config(product):
    return sites.remote("lab", product)


@pytest.fixture
def remote(estate):
    """The pve remote that find consults: the same base URL the engine feeds memory under."""
    return _hold(estate, "pve", URL)


@pytest.fixture
def vendor(monkeypatch):
    w = _Wire(LISTS)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    return w


@pytest.fixture
def pbs_remote(estate):
    """A pbs remote in the estate."""
    return _hold(estate, "pbs", PBS_URL)


@pytest.fixture
def pbs_vendor(monkeypatch):
    """PBS's wire beside whichever wire the other products already have."""
    w = _PbsWire(PBS)
    other = engine._client
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w if product == "pbs" else other(product, c))
    return w


@pytest.fixture
def pmg_remote(estate):
    """A pmg remote in the estate."""
    return _hold(estate, "pmg", PMG_URL)


def _pmg_vendor(monkeypatch, bodies):
    w = _PmgWire(bodies)
    other = engine._client
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w if product == "pmg" else other(product, c))
    return w


@pytest.fixture
def pmg_vendor(monkeypatch):
    """PMG's wire beside whichever wire the other products already have."""
    return _pmg_vendor(monkeypatch, PMG)


@pytest.fixture
def pdm_remote(estate):
    """A pdm remote in the estate."""
    return _hold(estate, "pdm", PDM_URL)


def _pdm_vendor(monkeypatch, bodies):
    w = _PdmWire(bodies)
    other = engine._client
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w if product == "pdm" else other(product, c))
    return w


@pytest.fixture
def pdm_vendor(monkeypatch):
    """PDM's wire beside whichever wire the other products already have."""
    return _pdm_vendor(monkeypatch, PDM)


#: The PDM lists find is proven on: the remotes, each PVE remote's resources, and the combined list (a PBS
#: remote's node). No sight is needed to add: find reads what memory holds, owned or not.
PDM_FEEDS = ("/remotes/remote", "/pve/remotes/alpha/resources", "/pve/remotes/beta/resources", "/resources/list")


def _feed_pdm(paths=PDM_FEEDS):
    for p in paths:
        engine.execute(engine.resolve("pdm", "GET", p), {}, path=p, config=_config("pdm"))


#: The PMG lists find is proven on: a relay domain, its transport and its DKIM domain share one spelling.
PMG_FEEDS = ("/config/domains", "/config/transport", "/config/dkim/domains", "/config/pbs")


def _feed_pmg(paths=PMG_FEEDS):
    for p in paths:
        engine.execute(engine.resolve("pmg", "GET", p), {}, path=p, config=_config("pmg"))


def _feed_pbs():
    for p in ("/admin/datastore", "/admin/datastore/tank/groups"):
        engine.execute(engine.resolve("pbs", "GET", p), {}, path=p, config=_config("pbs"))


def _feed(paths=FEEDS):
    for p in paths:
        engine.execute(engine.resolve("pve", "GET", p), {}, path=p, config=_config("pve"))


def _ledger():
    return LedgerConfig.from_environment().ledger_log_path


def _recalls():
    try:
        with open(_ledger()) as fh:
            return [json.loads(line) for line in fh if '"recall"' in line]
    except FileNotFoundError:
        return []




# --- the block: concrete paths for a thing memory knows -------------------------------------------

def test_find_names_the_concrete_path_memory_knows(remote, vendor):
    _feed()
    out = mcp.find("lxc 105")
    block = out["memory"][0]
    assert block["verdict"] == "found" and block["source"] == "memory"
    assert block["paths"][0] == "GET /nodes/pve1/lxc/105/status/current"
    assert "age_seconds" in block and "as_of" in block
    assert out["matches"], "the addresses for the words are kept beside the target"


def test_find_by_a_name_finds_the_guest(remote, vendor):
    _feed()
    assert mcp.find("web")["memory"][0]["paths"][0] == "GET /nodes/pve1/lxc/105/status/current"


def test_every_path_in_the_block_is_a_published_read(remote, vendor):
    _feed()
    for words in ("lxc 105", "web", "db", "nas", "pve1"):
        block = (mcp.find(words).get("memory") or [None])[0]
        assert block, words
        for p in block["paths"]:
            method, path = p.split(" ", 1)
            assert method == "GET" and "{" not in path
            assert engine.resolve("pve", "GET", path).access == "read"


def test_words_memory_does_not_know_add_no_block(remote, vendor):
    """find makes no claim about a thing it does not know: no block, not an empty one."""
    _feed()
    assert "memory" not in mcp.find("list datastores")


def test_an_empty_memory_adds_no_block(remote, vendor):
    assert "memory" not in mcp.find("lxc 105")


# --- when find asks memory, and when it does not ----------------------------------------------------

def test_a_product_with_no_shape_is_never_asked_even_with_a_remote(remote, vendor, monkeypatch):
    """Every product has a shape, so pve stands for one that has none while `memory.shape` says so.
    The seam `_recall` is driven directly, with a remote of that product in the estate and its
    memory fed. Nothing is asked and no block comes back."""
    _feed()
    asked = []
    real_resolve, real_where, real_shape = memory.resolve, memory.where, memory.shape
    monkeypatch.setattr(memory, "resolve",
                        lambda w, product, **k: asked.append(product) or real_resolve(w, product=product, **k))
    monkeypatch.setattr(memory, "where", lambda *a, **k: asked.append(a[1]) or real_where(*a, **k))
    monkeypatch.setattr(memory, "shape", lambda p: None if p == "pve" else real_shape(p))
    assert mcp._recall("web", "pve", ("pve",)) is None and asked == []
    monkeypatch.setattr(memory, "shape", real_shape)
    assert mcp._recall("web", "pve", ("pve",)) and asked == ["pve", "pve"]   # the control: with its shape it is asked


def test_resolve_on_a_product_with_no_shape_opens_nothing(remote, vendor, monkeypatch):
    """`resolve`'s own guard, below the door's: a product with no shape is not found, `where` is never called."""
    _feed()
    asked = []
    monkeypatch.setattr(memory, "where", lambda *a, **k: asked.append(a) or {"found": True, "paths": ["x"]})
    assert memory.resolve("web", product="nope", url=URL) == {"source": "memory", "verdict": "not_in_memory",
                                                             "found": False, "paths": []}
    assert asked == []
    memory.resolve("web", product="pve", url=URL)
    assert len(asked) == 1                                            # the control: a product with a shape asks


@pytest.mark.parametrize("product", api_tree.PRODUCTS)
def test_a_named_product_with_no_remote_is_never_asked(estate, monkeypatch, product):
    """Memory is asked for a product only when the sites file has a remote of it, named or
    not: no remote, no `resolve`, no `where`, and no block (the answer memory-off gives). The
    estate here has one remote, of a different product."""
    other = next(p for p in api_tree.PRODUCTS if p != product)
    estate.one(other)
    assert product not in {f["product"] for f in sites.load()["lab"].values()}
    asked = []
    real_resolve, real_where = memory.resolve, memory.where
    monkeypatch.setattr(memory, "resolve", lambda w, product, **k: asked.append(("resolve", product))
                        or real_resolve(w, product=product, **k))
    monkeypatch.setattr(memory, "where", lambda *a, **k: asked.append(("where", a[1])) or real_where(*a, **k))
    out = mcp.find("105", product=product)
    assert asked == [] and "memory" not in out
    monkeypatch.setenv("PROXIMO_MEMORY", "0")
    assert out == mcp.find("105", product=product)                     # what memory-off answers, word for word


@pytest.mark.parametrize("product", api_tree.PRODUCTS)
def test_a_named_product_with_its_remote_is_asked(estate, monkeypatch, product):
    """The control for the test above: the same find, a remote of that product, asks memory on it."""
    estate.one(product, base_url="https://unreachable.invalid:8006/api2/json")
    asked = []
    real = memory.resolve
    monkeypatch.setattr(memory, "resolve",
                        lambda w, product, **k: asked.append(product) or real(w, product=product, **k))
    mcp.find("105", product=product)
    assert asked == [product]


def test_the_pve_product_consults_memory(remote, vendor):
    """The control for the test above: the same words on pve do answer from memory."""
    _feed()
    assert mcp.find("web", product="pve")["memory"][0]["verdict"] == "found"


# --- PBS, and every product this caller holds a token for -------------------------------------------

def test_the_pbs_product_consults_pbs_memory(pbs_remote, pbs_vendor):
    _feed_pbs()
    [block] = mcp.find("tank", product="pbs")["memory"]
    assert block["product"] == "pbs" and block["verdict"] == "found"
    assert block["paths"] == ["GET /admin/datastore/tank/status"]
    assert all(m["product"] == "pbs" for m in block["matches"])


def test_no_product_asks_every_product_this_caller_holds_a_token_for(
        remote, vendor, pbs_remote, pbs_vendor):
    _feed()                                           # guest 105 on pve
    _feed_pbs()                                       # group vm/105 on pbs
    blocks = mcp.find("105")["memory"]
    assert [b["product"] for b in blocks] == ["pve", "pbs"]
    assert all(m["product"] == b["product"] for b in blocks for m in b["matches"])


def test_a_product_without_a_remote_is_never_asked(remote, vendor, monkeypatch):
    assert list(sites.load()["lab"]) == ["pve"]                       # no pbs remote here
    asked = []
    real = memory.resolve
    monkeypatch.setattr(memory, "resolve",
                        lambda w, product, **k: asked.append(product) or real(w, product=product, **k))
    _feed()
    mcp.find("105")
    assert asked == ["pve"]


def test_with_both_tokens_both_products_are_asked(remote, vendor, pbs_remote, monkeypatch):
    """The control for the test above: the same seam, a pbs remote in the file, asks both in order."""
    asked = []
    real = memory.resolve
    monkeypatch.setattr(memory, "resolve",
                        lambda w, product, **k: asked.append(product) or real(w, product=product, **k))
    mcp.find("105")
    assert asked == ["pve", "pbs"]


def test_one_products_failure_drops_only_its_block(remote, vendor, pbs_remote, pbs_vendor, monkeypatch):
    _feed()
    _feed_pbs()
    real = memory.resolve
    def flaky(w, product, **k):
        if product == "pbs":
            raise OSError("disk")
        return real(w, product=product, **k)
    monkeypatch.setattr(memory, "resolve", flaky)
    assert [b["product"] for b in mcp.find("105")["memory"]] == ["pve"]


def test_a_pbs_group_whose_taint_marker_cannot_be_written_drops_the_block_not_the_find(pbs_remote, pbs_vendor,
                                                                                      monkeypatch):
    """A group is guest text; no marker, no block, the published paths stay."""
    _feed_pbs()
    monkeypatch.setenv("PROXIMO_MEMORY", "0")
    off = mcp.find("105", product="pbs")
    monkeypatch.delenv("PROXIMO_MEMORY")
    monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")
    assert mcp.find("105", product="pbs")["memory"][0]["product"] == "pbs"     # the control: it answers when marked

    def cannot(*a, **k):
        raise OSError("read-only")
    monkeypatch.setattr(gates, "mark_tainted", cannot)
    assert mcp.find("105", product="pbs") == off                            # the find answers, as memory-off does


# --- PMG: find answers from PMG's memory in the vendor's words ------------------------------------

def test_the_pmg_product_consults_pmg_memory(pmg_remote, pmg_vendor, monkeypatch):
    """The pin for find on product=pmg: memory is ASKED on pmg and its block comes back. A find that
    does not consult memory on pmg (no shape, or the product left out) answers with no block."""
    _feed_pmg()
    asked = []
    real = memory.resolve
    monkeypatch.setattr(memory, "resolve",
                        lambda w, product, **k: asked.append(product) or real(w, product=product, **k))
    [block] = mcp.find("example.com", product="pmg")["memory"]
    assert asked == ["pmg"]
    assert block["product"] == "pmg" and block["verdict"] == "found" and block["source"] == "memory"
    assert [(m["product"], m["kind"], m["id"]) for m in block["matches"]] == [
        ("pmg", "domain", "example.com"), ("pmg", "transport", "example.com"), ("pmg", "dkim-domain", "example.com")]
    assert block["paths"] == ["GET /config/domains/example.com", "GET /config/transport/example.com",
                              "GET /config/dkim/domains/example.com"]


def test_a_pmg_type_word_narrows_the_block_to_that_kind(pmg_remote, pmg_vendor):
    _feed_pmg()
    [block] = mcp.find("dkim-domain example.com", product="pmg")["memory"]
    assert [m["kind"] for m in block["matches"]] == ["dkim-domain"]
    assert block["paths"] == ["GET /config/dkim/domains/example.com"]


def test_every_path_in_a_pmg_block_is_a_published_read(pmg_remote, pmg_vendor):
    _feed_pmg()
    for words in ("example.com", "example.org", "offsite"):
        [block] = mcp.find(words, product="pmg")["memory"]
        for p in block["paths"]:
            method, path = p.split(" ", 1)
            assert method == "GET" and engine.resolve("pmg", method, path).access == "read", p


@pytest.mark.parametrize("words", ["nowhere.example", "example", "example.co", "domain nowhere.example",
                                   "transport example.org"])
def test_a_word_not_in_pmg_memory_adds_no_block_and_no_recall_row(pmg_remote, pmg_vendor, words):
    """Exact or nothing: a word the remote never answered, a prefix, a near miss, or a type word on the
    wrong kind gives the answer memory-off gives."""
    _feed_pmg()
    assert mcp.find("example.com", product="pmg")["memory"]          # the control: a word that memory holds answers
    n = len(_recalls())
    assert "memory" not in mcp.find(words, product="pmg")
    assert len(_recalls()) == n


def test_a_found_pmg_block_writes_one_recall_row(pmg_remote, pmg_vendor):
    _feed_pmg()
    n = len(_recalls())
    mcp.find("example.org", product="pmg")
    rows = _recalls()[n:]
    assert len(rows) == 1 and rows[0]["part"] == "memory"


def test_pmg_memory_off_gives_todays_answer(pmg_remote, pmg_vendor, monkeypatch):
    before = mcp.find("example.com", product="pmg")
    _feed_pmg()
    monkeypatch.setenv("PROXIMO_MEMORY", "0")
    assert mcp.find("example.com", product="pmg") == before


def test_no_product_asks_pmg_after_pbs_in_the_products_order(
        remote, vendor, pbs_remote, pbs_vendor, pmg_remote, monkeypatch):
    """Remotes of pbs and pmg in the file, no product named: one block for each remote that
    knows the word, in the order of the file. `tank` is a PBS datastore and, here, a PMG PBS remote of that name."""
    _pmg_vendor(monkeypatch, {**PMG, "/config/pbs": [{"remote": "tank", "server": "192.0.2.20",
                                                      "datastore": "store1"}]})
    _feed_pbs()
    _feed_pmg(("/config/pbs",))
    blocks = mcp.find("tank")["memory"]
    products = [b["product"] for b in blocks]
    assert products == ["pbs", "pmg"]
    assert all(m["product"] == b["product"] for b in blocks for m in b["matches"])
    assert blocks[1]["paths"] == ["GET /config/pbs"]


def test_with_pve_pbs_and_pmg_credentials_each_product_is_asked_in_the_products_order(
        remote, vendor, pbs_remote, pmg_remote,
                                                                                    monkeypatch):
    asked = []
    real = memory.resolve
    monkeypatch.setattr(memory, "resolve",
                        lambda w, product, **k: asked.append(product) or real(w, product=product, **k))
    mcp.find("105")
    assert asked == list(sites.load()["lab"]) == ["pve", "pbs", "pmg"]
    assert memory.shape("pdm") is not None                            # a shape, no remote: never asked


def test_without_a_pmg_remote_pmg_is_never_asked(remote, vendor, pbs_remote, monkeypatch):
    """The control for the test above: no pmg remote, the same find never asks PMG."""
    asked = []
    real = memory.resolve
    monkeypatch.setattr(memory, "resolve",
                        lambda w, product, **k: asked.append(product) or real(w, product=product, **k))
    mcp.find("105")
    assert asked == ["pve", "pbs"]


def test_a_pmg_failure_drops_only_its_block(pbs_remote, pbs_vendor, pmg_remote, monkeypatch):
    _pmg_vendor(monkeypatch, {**PMG, "/config/pbs": [{"remote": "tank", "server": "192.0.2.20",
                                                      "datastore": "store1"}]})
    _feed_pbs()
    _feed_pmg(("/config/pbs",))
    real = memory.resolve

    def flaky(w, product, **k):
        if product == "pmg":
            raise sqlite3.OperationalError("disk I/O error")
        return real(w, product=product, **k)
    monkeypatch.setattr(memory, "resolve", flaky)
    assert [b["product"] for b in mcp.find("tank")["memory"]] == ["pbs"]


# --- a memory failure never fails the find ----------------------------------------------------------

def test_memory_off_answers_without_memory(remote, vendor, monkeypatch):
    before = mcp.find("lxc 105")                     # nothing fed yet: no block
    _feed()
    monkeypatch.setenv("PROXIMO_MEMORY", "0")
    assert mcp.find("lxc 105") == before


@pytest.mark.parametrize("exc", [sqlite3.OperationalError("disk I/O error"), OSError("gone"),
                                 memory.Unusable("refused"), RuntimeError("anything")])
def test_a_memory_that_raises_gives_the_answer_memory_off_gives(remote, vendor, monkeypatch, exc):
    _feed()
    monkeypatch.setenv("PROXIMO_MEMORY", "0")
    off = mcp.find("lxc 105")
    monkeypatch.delenv("PROXIMO_MEMORY")

    def boom(*a, **k):
        raise exc
    monkeypatch.setattr(memory, "where", boom)
    assert mcp.find("lxc 105") == off


def test_a_taint_marker_that_cannot_be_written_drops_the_block_not_the_find(remote, vendor, monkeypatch):
    """The marker refusal protects the model from guest text it was not marked for: the block goes,
    the published paths stay."""
    _feed()
    monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")

    def cannot(*a, **k):
        raise OSError("read-only")
    monkeypatch.setattr(gates, "mark_tainted", cannot)
    out = mcp.find("lxc 105")                        # lxc 105 came from /cluster/resources: guest text
    assert "memory" not in out and out["matches"]


# --- receipts: a row for an answer memory gave, nothing else ---------------------------------------

def test_a_found_block_writes_one_recall_row(remote, vendor):
    _feed()
    n = len(_recalls())
    mcp.find("lxc 105")
    rows = _recalls()[n:]
    assert len(rows) == 1 and rows[0]["part"] == "memory"


def test_words_memory_does_not_know_write_no_recall_row(remote, vendor):
    _feed()
    n = len(_recalls())
    mcp.find("list datastores")
    mcp.find("container 999")
    assert len(_recalls()) == n


# --- taint and the fence ----------------------------------------------------------------------------

def test_a_block_from_guest_text_marks_the_session(remote, vendor, monkeypatch):
    _feed(("/cluster/resources",))
    monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")
    ledger_dir = __import__("os").path.dirname(_ledger())
    assert not gates.is_tainted(ledger_dir)
    out = mcp.find("web")
    assert out["memory"][0]["untrusted"] is True and gates.is_tainted(ledger_dir)


def test_a_fenced_block_keeps_its_paths_readable(remote, vendor, monkeypatch):
    _feed(("/cluster/resources",))
    monkeypatch.setenv("PROXIMO_TAINT_FENCE", "1")
    block = mcp.find("web")["memory"][0]
    assert block["paths"][0] == "GET /nodes/pve1/lxc/105/status/current"
    assert block["matches"]["proximo_untrusted"] is True


# --- a thing that is gone ----------------------------

def _gone_105(monkeypatch):
    """lxc 105 listed, then a whole read without it: memory knows it, gone, with no path to read."""
    first = _Wire(LISTS)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: first)
    _feed(("/cluster/resources",))
    rows = [r for r in LISTS["/cluster/resources"] if r.get("vmid") != 105]
    w = _Wire({**LISTS, "/cluster/resources": rows})
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    _feed(("/cluster/resources",))


def test_a_gone_thing_gives_no_block_and_writes_no_recall_row(remote, monkeypatch):
    _gone_105(monkeypatch)
    n = len(_recalls())
    out = mcp.find("lxc 105")
    assert "memory" not in out
    assert len(_recalls()) == n, "a recall row for a block find never gave"


def test_a_gone_thing_never_marks_the_session(remote, monkeypatch):
    _gone_105(monkeypatch)
    monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")
    ledger_dir = __import__("os").path.dirname(_ledger())
    out = mcp.find("lxc 105")
    assert "memory" not in out
    assert not gates.is_tainted(ledger_dir), "marked by a find that showed no guest text"



def test_the_door_serves_no_block_without_a_path_whatever_the_seam_says(remote, vendor, monkeypatch):
    """`resolve` finds nothing with no path. The door has its own guard, in case `resolve` does."""
    monkeypatch.setattr(memory, "resolve", lambda *a, **k: {"source": "memory", "verdict": "found",
                                                             "found": True, "paths": [], "matches": []})
    assert "memory" not in mcp.find("lxc 105")


# --- an id is never answered by a name; one query decides --------------------

def _estate(monkeypatch, *readings):
    """Feed `/cluster/resources` once per reading, in order: what memory holds after the last."""
    for rows in readings:
        w = _Wire({**LISTS, "/cluster/resources": rows})
        monkeypatch.setattr(engine, "_client", lambda product, c=None, w=w: w)
        _feed(("/cluster/resources",))


NODE = {"id": "node/pve1", "type": "node", "node": "pve1", "status": "online"}
WEB = {"id": "lxc/105", "type": "lxc", "vmid": 105, "node": "pve1", "name": "web", "status": "running"}


def test_a_guest_named_after_a_gone_id_never_takes_its_path(remote, monkeypatch):
    squat = {"id": "lxc/300", "type": "lxc", "vmid": 300, "node": "pve1", "name": "105", "status": "running"}
    _estate(monkeypatch, [NODE, WEB], [NODE, squat])
    out = mcp.find("lxc 105")
    assert "memory" not in out, out.get("memory")
    assert memory.where(_ledger(), "pve", URL, "105", receipt=False)["matches"][0]["id"] == "105"


def test_find_matches_the_vendor_name_exactly_never_a_prefix(remote, monkeypatch):
    two = {"id": "lxc/106", "type": "lxc", "vmid": 106, "node": "pve1", "name": "web-two", "status": "running"}
    _estate(monkeypatch, [NODE, WEB, two], [NODE, two])
    assert mcp.find("web-two")["memory"][0]["paths"][0] == "GET /nodes/pve1/lxc/106/status/current"
    for words in ("web", "we", "web-tw", "Web-two", "WEB-TWO"):       # web is gone; the rest are not the vendor's
        assert "memory" not in mcp.find(words), words


def test_a_live_row_beside_a_gone_one_of_the_same_name_is_served(remote, monkeypatch):
    again = {"id": "lxc/106", "type": "lxc", "vmid": 106, "node": "pve1", "name": "web", "status": "running"}
    _estate(monkeypatch, [NODE, WEB], [NODE, again])
    block = mcp.find("lxc web")["memory"][0]
    assert block["paths"] == ["GET /nodes/pve1/lxc/106/status/current", "GET /nodes/pve1/lxc/106/config"]


def test_a_feed_racing_the_find_never_marks_or_receipts_an_unserved_block(remote, monkeypatch):
    """A whole read that makes 105 gone lands between find's question and memory's answer."""
    _estate(monkeypatch, [NODE, WEB])
    monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")
    ledger_dir = __import__("os").path.dirname(_ledger())
    real = memory._found

    def racing(*a, **k):
        rows = real(*a, **k)                              # memory answered from what it held...
        monkeypatch.setattr(memory, "_found", real)
        monkeypatch.delenv("PROXIMO_TAINT_TRACK")         # ...then the vendor's whole read lands (not find's)
        _estate(monkeypatch, [NODE])
        monkeypatch.setenv("PROXIMO_TAINT_TRACK", "1")
        return rows
    monkeypatch.setattr(memory, "_found", racing)
    n = len(_recalls())
    out = mcp.find("lxc 105")
    served = "memory" in out
    assert served == gates.is_tainted(ledger_dir), "marked iff served"
    assert len(_recalls()) - n == int(served), "a recall row iff served"


# --- a word of digits is an id ------------------------------------------------

def test_find_never_hands_a_longer_id_for_an_id_memory_lacks(remote, monkeypatch):
    _estate(monkeypatch, [NODE, {"id": "lxc/1050", "type": "lxc", "vmid": 1050, "node": "pve1", "name": "app",
                                 "status": "running"}])
    for words in ("105", "lxc 105"):
        assert "memory" not in mcp.find(words), words
    assert mcp.find("lxc 1050")["memory"][0]["paths"][0] == "GET /nodes/pve1/lxc/1050/status/current"


def test_find_never_hands_a_guest_named_after_an_id_memory_never_held(remote, monkeypatch):
    _estate(monkeypatch, [NODE, {"id": "lxc/300", "type": "lxc", "vmid": 300, "node": "pve1", "name": "105",
                                 "status": "running"}])
    assert "memory" not in mcp.find("lxc 105")


# --- vendor words only: memory answers exactly; a fuzzy match is the caller's -----------

def test_only_the_vendors_kind_words_open_memory(remote, vendor):
    _feed()
    assert mcp.find("lxc 105")["memory"][0]["paths"][0] == "GET /nodes/pve1/lxc/105/status/current"
    assert mcp.find("qemu 100")["memory"][0]["paths"][0] == "GET /nodes/pve1/qemu/100/status/current"
    assert mcp.find("storage nas")["memory"][0]["paths"]
    assert mcp.find("pool core")["memory"][0]["paths"] == ["GET /pools/core"]
    for words in ("container 105", "ct 105", "vm 100", "LXC 105", "job backup-nightly", "guest 105"):
        assert "memory" not in mcp.find(words), words


@pytest.mark.parametrize("words", ["lxc 105?", "105.", "#105", "(105)", "lxc 105 status", "snapshot lxc 105",
                                   "lxc lxc 105", "１０５", "10", "1050"])
def test_anything_but_kind_and_word_exactly_is_no_block(remote, vendor, words):
    """No block; a few of these find itself refuses as having no words to search (its own rule)."""
    _feed()
    try:
        out = mcp.find(words)
    except ProximoError as exc:
        assert "one or more words" in str(exc)
        return
    assert "memory" not in out


def test_a_vendor_id_ranks_before_a_name_that_spells_it(remote, monkeypatch):
    """Both are the vendor's facts: the node's id first, the guest that took its name after.
    A hidden name would let an id that is gone or has no path hide a live guest."""
    squat = {"id": "lxc/300", "type": "lxc", "vmid": 300, "node": "pve1", "name": "pve1", "status": "running"}
    _estate(monkeypatch, [NODE, squat])
    block = mcp.find("pve1")["memory"][0]
    assert block["paths"][0] == "GET /nodes/pve1/status"
    assert "GET /nodes/pve1/lxc/300/status/current" in block["paths"]
    assert mcp.find("lxc pve1")["memory"][0]["paths"][0] == "GET /nodes/pve1/lxc/300/status/current"


def test_a_gone_id_never_hides_a_live_name(remote, monkeypatch):
    app = {"id": "lxc/107", "type": "lxc", "vmid": 107, "node": "pve1", "name": "app", "status": "running"}
    _estate(monkeypatch, [NODE, app])
    w = _Wire({**LISTS, "/cluster/resources": [NODE, app], "/pools": [{"poolid": "app"}]})
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    _feed(("/pools",))
    w2 = _Wire({**LISTS, "/cluster/resources": [NODE, app], "/pools": []})
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w2)
    _feed(("/pools",))                                        # pool app is gone
    assert mcp.find("app")["memory"][0]["paths"][0] == "GET /nodes/pve1/lxc/107/status/current"


def test_digits_are_an_id_or_nothing(remote, monkeypatch):
    _estate(monkeypatch, [NODE, {"id": "lxc/300", "type": "lxc", "vmid": 300, "node": "pve1", "name": "105",
                                 "status": "running"},
                          {"id": "lxc/1050", "type": "lxc", "vmid": 1050, "node": "pve1", "name": "app",
                           "status": "running"}])
    for words in ("105", "lxc 105"):
        assert "memory" not in mcp.find(words), words
    assert mcp.find("lxc 300")["memory"][0]["paths"][0] == "GET /nodes/pve1/lxc/300/status/current"


# --- find shows only what it can hand a path for --------------------------------

def test_find_shows_only_rows_with_a_path_and_the_first_path_is_the_first_match(remote, monkeypatch):
    media = {"id": "lxc/108", "type": "lxc", "vmid": 108, "node": "pve1", "name": "media", "status": "running"}
    w = _Wire({**LISTS, "/cluster/resources": [NODE, media], "/storage": [{"storage": "media", "type": "dir"}]})
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    _feed(("/cluster/resources", "/storage"))                 # storage media: known, no node, no path
    block = mcp.find("media")["memory"][0]
    assert [(m["kind"], m["id"]) for m in block["matches"]] == [("lxc", "108")]
    assert block["paths"][0] == "GET /nodes/pve1/lxc/108/status/current"


def test_a_pathless_row_never_marks_the_session(remote, monkeypatch):
    """Only rows find can serve are rendered, so only they can mark. A row that is gone or has no
    path does not mark the session."""
    w = _Wire({**LISTS, "/cluster/resources": [NODE], "/storage": [{"storage": "media", "type": "dir"}]})
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    _feed(("/cluster/resources", "/storage"))
    monkeypatch.setattr(memory, "_mark", lambda rows, lp: bool(rows) and (_ for _ in ()).throw(AssertionError(rows)))
    assert "memory" not in mcp.find("media")


# --- a match with args leaves only with the paths it explains; the cut across blocks -----------------






def test_one_recall_row_per_product_block(remote, vendor, pbs_remote, pbs_vendor):
    _feed()
    _feed_pbs()
    n = len(_recalls())
    assert [b["product"] for b in mcp.find("105")["memory"]] == ["pve", "pbs"]
    rows = _recalls()[n:]
    assert len(rows) == 2 and all(r["part"] == "memory" for r in rows)
    n = len(_recalls())
    mcp.find("105", product="pbs")
    assert len(_recalls()) - n == 1


# --- PDM: every match names its remote, and every path carries it ----------------------------------

def test_the_pdm_product_answers_a_vmid_with_one_block_whose_matches_name_their_remotes(pdm_remote, pdm_vendor):
    _feed_pdm()
    [block] = mcp.find("105", product="pdm")["memory"]
    assert block["product"] == "pdm" and block["verdict"] == "found"
    assert [(m["product"], m["kind"], m["id"], m["remote"]) for m in block["matches"]] == [
        ("pdm", "qemu", "105", "alpha"), ("pdm", "lxc", "105", "beta")]
    assert block["paths"] == ["GET /pve/remotes/alpha/qemu/105/status", "GET /pve/remotes/beta/lxc/105/status"]
    assert [m["paths"] for m in block["matches"]] == [["GET /pve/remotes/alpha/qemu/105/status"],
                                                      ["GET /pve/remotes/beta/lxc/105/status"]]   # each match whole


def test_the_pdm_product_answers_the_vendors_one_string_id_with_that_one_thing(pdm_remote, pdm_vendor):
    _feed_pdm()
    [block] = mcp.find("remote/beta/guest/105", product="pdm")["memory"]
    assert [(m["kind"], m["id"], m["remote"]) for m in block["matches"]] == [("lxc", "105", "beta")]
    assert block["paths"] == ["GET /pve/remotes/beta/lxc/105/status"]


@pytest.mark.parametrize("words", ["106", "remote/alpha/guest/10", "remote/gamma/guest/105",
                                   "qemu remote/beta/guest/105", "remote/alpha/guest/105/", "Web", "we"])
def test_a_word_not_in_pdm_memory_adds_no_block_and_no_recall_row(pdm_remote, pdm_vendor, words):
    _feed_pdm()
    assert mcp.find("105", product="pdm")["memory"]                   # the control: a word that memory holds answers
    n = len(_recalls())
    assert "memory" not in mcp.find(words, product="pdm")
    assert len(_recalls()) == n


def test_every_path_in_a_pdm_block_is_a_published_read(pdm_remote, pdm_vendor):
    _feed_pdm()
    for words in ("105", "web", "n1", "local", "localhost", "alpha", "remote/alpha/storage/n1/local"):
        [block] = mcp.find(words, product="pdm")["memory"]
        for p in block["paths"]:
            method, path = p.split(" ", 1)
            assert method == "GET" and "{" not in path and engine.resolve("pdm", "GET", path).access == "read", p


def test_with_each_product_in_the_file_each_is_asked_in_the_order_of_the_file_and_blocks_follow_it(
        remote, vendor, pbs_remote, pbs_vendor, pmg_remote, pdm_remote, pdm_vendor,
        monkeypatch):
    _feed()                                                           # guest 105 on pve
    _feed_pbs()                                                       # group vm/105 on pbs
    _feed_pdm()                                                       # 105 on two PDM remotes
    asked = []
    real = memory.resolve
    monkeypatch.setattr(memory, "resolve",
                        lambda w, product, **k: asked.append(product) or real(w, product=product, **k))
    blocks = mcp.find("105")["memory"]
    assert asked == list(sites.load()["lab"]) == ["pve", "pbs", "pmg", "pdm"]
    assert [b["product"] for b in blocks] == ["pve", "pbs", "pdm"]       # pmg holds no 105: no block
    whole = mcp._recall("105", None, tuple(api_tree.PRODUCTS))
    assert whole and [b["product"] for b in whole] == ["pve", "pbs", "pdm"]
    assert all(m["product"] == b["product"] for b in whole for m in b["matches"])


def test_with_pbs_pmg_and_pdm_remotes_and_no_pve_one_pve_is_never_asked(
        pbs_remote, pbs_vendor, pmg_remote, pdm_remote, pdm_vendor, monkeypatch):
    assert "pve" not in sites.load()["lab"]
    _feed_pbs()
    _feed_pdm()
    asked = []
    real = memory.resolve
    monkeypatch.setattr(memory, "resolve",
                        lambda w, product, **k: asked.append(product) or real(w, product=product, **k))
    blocks = mcp.find("105")["memory"]
    assert asked == ["pbs", "pmg", "pdm"]
    assert [b["product"] for b in blocks] == ["pbs", "pdm"]


def test_without_a_pdm_remote_pdm_is_never_asked(
        remote, vendor, pbs_remote, pbs_vendor, pmg_remote, monkeypatch):
    """The control for the two above: no pdm remote, the same find never asks PDM."""
    assert "pdm" not in sites.load()["lab"]
    asked = []
    real = memory.resolve
    monkeypatch.setattr(memory, "resolve",
                        lambda w, product, **k: asked.append(product) or real(w, product=product, **k))
    mcp.find("105")
    assert asked == ["pve", "pbs", "pmg"]


@pytest.mark.parametrize("broken", ["pve", "pbs", "pdm"])
def test_one_products_failure_drops_only_its_block_pdm_among_them(
        remote, vendor, pbs_remote, pbs_vendor, pdm_remote,
                                                                 pdm_vendor, monkeypatch, broken):
    _feed()
    _feed_pbs()
    _feed_pdm()
    assert [b["product"] for b in mcp.find("105")["memory"]] == ["pve", "pbs", "pdm"]    # the control
    real = memory.resolve

    def flaky(w, product, **k):
        if product == broken:
            raise sqlite3.OperationalError("disk I/O error")
        return real(w, product=product, **k)
    monkeypatch.setattr(memory, "resolve", flaky)
    assert [b["product"] for b in mcp.find("105")["memory"]] == [p for p in ("pve", "pbs", "pdm") if p != broken]



def test_no_answer_of_memory_has_the_old_name_of_the_product(remote, vendor, pbs_remote, pbs_vendor):
    """A block of memory in a find answer, and the row of each recall, say `product`. The key `plane`
    is in none of them, plain or inside a fenced text."""
    _feed()
    _feed_pbs()
    n = len(_recalls())
    out = mcp.find("105")
    assert [b["product"] for b in out["memory"]] == ["pve", "pbs"]
    for text in (json.dumps(out), json.dumps(_recalls()[n:])):
        assert '"plane"' not in text and '\\"plane\\"' not in text


def test_a_find_whose_own_row_is_not_written_says_so(estate, remote, vendor, monkeypatch):
    """The row of what memory told (`recall`) is one of the rows of the call."""
    config = _config("pve")
    for path in FEEDS:
        engine.execute(engine.resolve("pve", "GET", path), {}, config=config, path=path)
    whole = mcp.run("proximo_find", {"query": "web"}, estate=estate.names())
    assert whole["memory"] and "rows_not_written" not in whole
    log = os.environ["PROXIMO_LEDGER_LOG"]
    os.rename(log, log + ".kept")
    os.mkdir(log)
    out = mcp.run("proximo_find", {"query": "web"}, estate=estate.names())
    assert out["memory"] and out["rows_not_written"] == len(out["memory"])
