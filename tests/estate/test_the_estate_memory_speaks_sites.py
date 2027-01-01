"""The estate memory speaks sites, as each other part of Proximo does.

The key of the memory is the URL of a remote. A name narrows an answer and never chooses for the
caller: with no name, `where` and `uses` answer for each remote of the estate, one block
for each. A `recall` row of the memory names its site and its remote. The doctor gives the memory
of each remote in the section of that remote."""
from __future__ import annotations

import json

import pytest

from estate_memory_remote import LISTS, OTHER_URL, URL, _Config, _feed_all, _Wire
from proximo.core import engine, tools
from proximo.doctor import doctor
from proximo.doors import shell as shell
from proximo.estate import memory

TWO_SITES = ("lab", "edge")


@pytest.fixture
def config(tmp_path):
    return _Config("pve", URL, "/dev/null", ledger_log_path=str(tmp_path / "audit.log"))


@pytest.fixture
def vendor(monkeypatch):
    w = _Wire(LISTS)
    monkeypatch.setattr(engine, "_client", lambda product, c=None: w)
    return w


@pytest.fixture
def two(config, vendor, monkeypatch, estate):
    """Two sites with one PVE each. Only `lab` is fed: `edge` is at another URL, and its memory is empty."""
    estate.write({"lab": {"pve": estate.fields("pve", base_url=URL)},
                  "edge": {"pve": estate.fields("pve", base_url=OTHER_URL)}})
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", config.ledger_log_path)
    _feed_all(config)
    return config


def _said(capsys):
    return json.loads(capsys.readouterr().out)


def _recalls(config):
    rows = [json.loads(line) for line in open(config.ledger_log_path, encoding="utf-8") if line.strip()]
    return [r for r in rows if r.get("action") == "recall" and r.get("part") == "memory"]


def test_with_no_name_where_answers_for_each_remote_of_the_estate(two, capsys):
    assert shell.main(["where", "105"]) == shell.EXIT_OK
    blocks = _said(capsys)["blocks"]
    assert [(b["site"], b["remote"], b["product"]) for b in blocks] == [
        ("lab", "pve", "pve"), ("edge", "pve", "pve")]
    lab, edge = blocks
    assert lab["found"] is True and lab["matches"][0]["paths"][0] == "GET /nodes/pve1/lxc/105/status/current"
    assert edge["found"] is False and edge["verdict"] == "not_in_memory"   # its own URL, its own memory


def test_a_site_alone_narrows_the_answer_to_that_site(two, capsys):
    assert shell.main(["where", "105", "--site", "edge"]) == shell.EXIT_OK
    out = _said(capsys)
    assert "blocks" not in out                                      # one remote: its block
    assert (out["site"], out["remote"], out["found"]) == ("edge", "pve", False)
    assert shell.main(["uses", "local", "--site", "lab", "--remote", "pve"]) == shell.EXIT_OK
    out = _said(capsys)
    assert (out["site"], out["remote"], out["source"]) == ("lab", "pve", "memory")


def test_a_wrong_name_is_refused_and_names_nothing(two, capsys):
    assert shell.main(["where", "105", "--site", "nope"]) == shell.EXIT_USAGE
    err = capsys.readouterr().err
    assert "unknown site" in err and not any(site in err for site in TWO_SITES)


def test_a_recall_row_of_the_memory_names_its_site_and_its_remote(two, capsys):
    assert shell.main(["where", "105"]) == shell.EXIT_OK
    capsys.readouterr()
    assert {(r["site"], r["remote"]) for r in _recalls(two)} == {("lab", "pve"), ("edge", "pve")}
    before = len(_recalls(two))
    found = tools.find("105")
    assert [(b["site"], b["remote"]) for b in found["memory"]] == [("lab", "pve")]
    assert [(r["site"], r["remote"], r["detail"]["verb"]) for r in _recalls(two)[before:]] == [
        ("lab", "pve", "find")]


def test_uses_for_several_remotes_has_no_block_for_another_product(config, vendor, monkeypatch, estate,
                                                                          capsys):
    estate.write({"lab": {"pve": estate.fields("pve", base_url=URL), "backup": estate.fields("pbs")}})
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", config.ledger_log_path)
    _feed_all(config)
    assert shell.main(["uses", "local"]) == shell.EXIT_OK
    blocks = _said(capsys)["blocks"]
    assert [(b["remote"], b["product"]) for b in blocks] == [("pve", "pve")]
    assert blocks[0]["guests"][0]["guest"] == "lxc/105"
    capsys.readouterr()
    assert shell.main(["uses", "local", "--remote", "backup"]) == shell.EXIT_USAGE   # asked by name: said
    assert "uses is PVE's" in capsys.readouterr().err


def test_learn_with_no_name_learns_each_remote(two, capsys):
    assert shell.main(["learn"]) == shell.EXIT_OK
    blocks = _said(capsys)["blocks"]
    assert [(b["site"], b["source"]) for b in blocks] == [("lab", "live"), ("edge", "live")]
    for url in (URL, OTHER_URL):
        held = memory.of_remote(two.ledger_log_path, "pve", url)
        assert held is not None and held["learned"] in ("complete", "incomplete") and held["entities"] > 0, held


def test_the_doctor_gives_the_memory_of_each_remote(two):
    report = doctor.run(ledger_config=_Config("pve", URL, "/dev/null", ledger_log_path=two.ledger_log_path))
    lab, edge = report["sites"]["lab"]["pve"]["memory"], report["sites"]["edge"]["pve"]["memory"]
    assert lab["entities"] > 0 and edge == {"learned": "never", "entities": 0}
    assert "learned" not in report["memory"] and "boxes" not in report["memory"]


def test_two_names_for_one_url_share_one_memory_and_each_gets_its_own_block(config, vendor, monkeypatch, estate,
                                                                             capsys):
    estate.write({"lab": {"pve": estate.fields("pve", base_url=URL)},
                  "edge": {"same": estate.fields("pve", base_url=URL)}})
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", config.ledger_log_path)
    _feed_all(config)
    assert shell.main(["where", "105"]) == shell.EXIT_OK
    blocks = _said(capsys)["blocks"]
    assert [(b["site"], b["remote"], b["found"]) for b in blocks] == [
        ("lab", "pve", True), ("edge", "same", True)]
