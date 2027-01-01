"""What a model with a small window uses to keep an answer short. Three rules:

  1. a list read has a COUNT (`total`); `fields="a,b"` gives those keys only, and with no `fields`, or
     `fields="all"`, the rows are the vendor's, whole
  2. find puts a product that the words name first, a read before a mutation, then the shortest path,
     and hands back five by default
  3. plan takes words: an argument with no leading slash is a query, not a path
"""
from __future__ import annotations

import json
import pathlib
from dataclasses import dataclass

import pytest

from proximo.core import engine, envelope
from proximo.core import tools as door
from proximo.errors import ProximoError
from proximo.vendor import wire

# THE REAL SHAPE of GET /cluster/resources. It has 37 rows:
# - 29 guests
# - 6 storages
# - a node
# - a network zone
#
# A placeholder of the same kind and encoded length replaces each value. So the fixture has almost the size of
# the real answer (11,301 bytes against 11,323 real), and it carries no name.
_DATA = pathlib.Path(__file__).parent.parent / "data"
_SHAPE = json.loads((_DATA / "cluster-resources-shape.json").read_text())["rows"]


def _value(spec: str):
    kind, n = spec[0], int(spec[1:])
    if kind == "s":
        return "x" * (n - 2)
    if kind == "b":
        return n == 4
    if kind == "z":
        return None
    if kind == "f":
        return float("1." + "1" * (n - 2)) if n > 2 else 1.0
    return int("1" * n)


def _resources(n: int = 37) -> list[dict]:
    return [{k: _value(v) for k, v in _SHAPE[i % len(_SHAPE)].items()} for i in range(n)]


class _Body:
    def __init__(self, body):
        self.body = body
        self.calls = []

    def call(self, method, path, params=None):
        self.calls.append((method, path, params))
        return self.body


@dataclass(frozen=True)
class _Config(wire.Remote):
    ledger_log_path: str = ""
    ledger_key_path: str | None = None


@pytest.fixture
def config(tmp_path):
    return _Config("pve", "https://unreachable.invalid:8006/api2/json", "/dev/null",
                ledger_log_path=str(tmp_path / "audit.log"))


@pytest.fixture
def big(monkeypatch):
    """The byte limit of the operator is set. Proximo does not read it: every answer is whole."""
    monkeypatch.setenv("PROXIMO_RAW_MAX_BYTES", "65536")


def _serve(monkeypatch, config, body, **kw):
    monkeypatch.setattr(engine, "_client", lambda product, c: _Body(body))
    return engine.execute(engine.resolve("pve", "GET", "/cluster/resources"), {}, config=config,
                          ledger_config=config, path="/cluster/resources", **kw)


# --- rule 1: a count, and the keys that `fields` names -----------------------------------------


def test_fields_all_returns_the_vendors_rows_untouched(monkeypatch, config, big):
    rows = _resources(3)
    out = _serve(monkeypatch, config, rows, fields="all")
    assert out["data"] == rows and out["total"] == 3


def test_fields_names_exact_keys_in_order_and_refuses_a_name_no_row_carries(monkeypatch, config, big):
    out = _serve(monkeypatch, config, _resources(), fields="status,name")
    assert list(out["data"][0]) == ["status", "name"] and list(out["data"][-1]) == ["status"]   # the zone has no name
    with pytest.raises(ProximoError, match="no row carries 'nme'") as e:
        _serve(monkeypatch, config, _resources(), fields="nme")
    # /cluster/resources is untrusted: a refusal is the door's own words, so it counts the keys and
    # names none; it says how to see them
    assert "keys" in str(e.value) and "fields='all'" in str(e.value) and "'name'" not in str(e.value)


def test_a_row_keeps_each_key_with_no_fields(monkeypatch, config):
    """With no `fields`, a row keeps each key, whatever its name."""
    rows = [{"n": i, "m": i * 2} for i in range(3)]
    out = _serve(monkeypatch, config, rows)
    assert out["data"] == rows and out["total"] == 3


def test_the_count_comes_from_the_raw_rows_whatever_fields_says(monkeypatch, config):
    for fields in (None, "all", "name"):
        assert _serve(monkeypatch, config, _resources(), fields=fields)["total"] == 37


def test_a_dict_read_is_not_projected(monkeypatch, config):
    body = {"cpu": 0.5, "memory": {"used": 1, "total": 2}, "kversion": "6.x"}
    out = _serve(monkeypatch, config, body)
    assert out["data"] == body and "total" not in out


# --- rule 2: find ranks the shortest path first, five by default -------------------------------

def test_find_ranks_the_shortest_path_first_and_hands_back_a_handful():
    out = door.find("pbs GET datastore")
    assert out["matches"][0]["published_path"] == "/admin/datastore"
    assert len(out["matches"]) == 5 and out["truncated"] is True
    assert len(door.find("pbs GET datastore", limit=25)["matches"]) > 5      # the control


# --- rule 3: plan takes words -------------------------------------------------------------------

def test_plan_takes_words_when_the_path_has_no_leading_slash(estate):
    out = door.plan(estate.remote("pve"), "GET", "lxc status current")
    assert (out["method"], out["published_path"]) == ("GET", "/nodes/{node}/lxc/{vmid}/status/current")


def test_plan_on_words_that_match_several_paths_returns_the_matches(estate):
    out = door.plan(estate.remote("pbs"), "GET", "datastore")
    assert "matches" in out
    assert out["matches"][0]["published_path"] == "/admin/datastore"
    assert "published_path" not in out


def test_plan_on_words_that_match_nothing_refuses_like_an_unknown_path(estate):
    with pytest.raises(ProximoError, match="no published path matched"):
        door.plan(estate.remote("pve"), "GET", "zorblax frobnicate")


# --- the edges of the three rules -------------------------------------------------------------------


def test_empty_fields_is_refused_not_an_empty_row(monkeypatch, config):
    """`fields=""` and `","` name no key. Without the refusal, each row would be `{}`."""
    for fields in ("", ",", " , "):
        with pytest.raises(ProximoError, match="fields: give"):
            _serve(monkeypatch, config, _resources(3), fields=fields)


def test_fields_all_is_recognised_however_it_is_spelled(monkeypatch, config, big):
    rows = _resources(3)
    for fields in (" all ", "ALL"):
        assert _serve(monkeypatch, config, rows, fields=fields)["data"] == rows


def test_the_shell_door_takes_fields_and_defaults_to_the_whole_rows(monkeypatch, config, capsys):
    """The shell gives the vendor's rows with no `--fields` and with `--fields all`, and refuses a key that no
    row carries."""
    from proximo.doors import shell as shell
    monkeypatch.setattr(engine, "_client", lambda product, c: _Body(_resources(3)))
    monkeypatch.setattr(engine, "execute", lambda row, args, **kw: envelope._envelope(row, "/cluster/resources",
                                                                                     _resources(3), kw.get("fields")))
    assert shell.main(["GET", "/cluster/resources", "--remote", "pve"]) == shell.EXIT_OK
    lean_out = json.loads(capsys.readouterr().out)
    assert "mem" in lean_out["data"][0] and lean_out["total"] == 3          # unnamed: the vendor's rows
    assert shell.main(["GET", "/cluster/resources", "--fields", "all", "--remote", "pve"]) == shell.EXIT_OK
    raw_out = json.loads(capsys.readouterr().out)
    assert "mem" in raw_out["data"][0]
    assert shell.main(["GET", "/cluster/resources", "--fields", "nme", "--remote", "pve"]) == shell.EXIT_REFUSED
    assert "no row carries 'nme'" in capsys.readouterr().err


def test_find_puts_the_named_product_and_reads_before_a_shorter_mutation_elsewhere():
    """pmg publishes POST /config/pbs, which is shorter and disruptive. 'pbs datastore' does not put it first."""
    first = door.find("pbs datastore")["matches"][0]
    assert first["product"] == "pbs" and first["access"] == "read" and first["published_path"] == "/admin/datastore"


def test_plan_refuses_a_blank_query_instead_of_listing_every_path(estate):
    for path in ("", " ", "GET"):
        with pytest.raises(ProximoError, match="give proximo_plan a /path or words"):
            door.plan(estate.remote("pve"), "GET", path)


def test_the_no_match_refusal_says_a_path_starts_with_a_slash(estate):
    with pytest.raises(ProximoError, match="a path starts with '/'"):
        door.plan(estate.remote("pve"), "GET", "nodes/x/zorblax")


def test_a_list_of_strings_is_counted_and_refuses_fields(monkeypatch, config):
    lines = [f"line {i}" for i in range(4)]
    out = _serve(monkeypatch, config, lines)
    assert out["data"] == lines and out["total"] == 4
    with pytest.raises(ProximoError, match="rows are not records"):
        _serve(monkeypatch, config, lines, fields="name")
