"""The untrusted-channel RECORD: `records/taint.toml`, one line for each path, exact, and read by
the engine as `Row.untrusted`/`Row.channel`.

The doors serve paths, so the record classifies paths. Without its line, `GET /nodes/{node}/syslog`
would be served with no mark, and a caller would read untrusted text as clean. These tests pin the shape of the
record:

- every key is a live path the engine serves;
- every line is a sentence, and no line is a shorthand;
- the count is exact;
- a file that does not parse refuses by name.
"""
from __future__ import annotations

import pathlib
import tomllib

import pytest

from proximo.core import engine, governance
from proximo.core.row import Row
from proximo.errors import ProximoError
from test_a_record_that_does_not_parse_refuses_the_build import bj  # the record is built, with its checks, by the build

RECORD = pathlib.Path(__file__).resolve().parent.parent.parent / "records" / "taint.toml"

#: pve 71 · pmg 36 · pbs 27 · pdm 40. The lines of an opt-in lane count too, because the engine serves
#: them when the operator opts in: 19 of the guest agent, 4 of the container shell, 1 of the node shell
#: and 1 of the download lane.
EXACT_LINES = 174


def _lines() -> list[tuple[str, str]]:
    parsed = tomllib.loads(RECORD.read_text())["untrusted"]
    return [(k, v.get("why", "").strip()) for k, v in parsed.items()]


def test_the_record_is_exact_and_names_only_paths_the_engine_serves():
    live = {f"{r.product}:{r.method} {r.path}": r for r in governance.table().values()}
    keys = [k for k, _ in _lines()]
    assert not (set(keys) - set(live)), sorted(set(keys) - set(live))[:5]
    # an OPT-IN gated row (the guest-agent lane) is served when the operator opts in. So a taint
    # line on one is live, not inert. A line on a HARD gate or a tunnel is inert.
    inert = [k for k in keys if (live[k].gate and live[k].lane is None)
             or live[k].excluded]
    assert not inert, inert[:5]
    assert len(keys) == EXACT_LINES, f"the record holds {len(keys)} lines, the pin says {EXACT_LINES}"


def test_every_line_is_a_sentence():
    bad = [(k, s) for k, s in _lines() if len(s.split()) < 3]
    assert not bad, bad[:3]


def test_no_line_is_a_shorthand():
    """`{}` fits any segment, and `{qemu|lxc}` names two paths: one line has one published spelling."""
    bad = [k for k, _ in _lines() if "{}" in k or "|" in k]
    assert not bad, bad


def test_the_engine_reads_the_record_onto_the_row():
    row = engine.resolve("pve", "GET", "/nodes/{node}/syslog")
    assert row.untrusted is True and "log" in row.channel
    clean = engine.resolve("pve", "GET", "/nodes/{node}/status")
    assert clean.untrusted is False and clean.channel is None
    assert {r.key for r in governance.table().values() if r.untrusted} == {k for k, _ in _lines()}


@pytest.mark.parametrize("body,match", [
    (b'"pve:GET /x" = { why = "a" }\n"pve:GET /x" = { why = "b" }\n', "not a readable TOML table"),
    (b'"pve:GET /nodes/{node}/syslog" = { why = "" }\n', "without a why"),
    (b'"pve:GET /nodes/{node}/syslog" = "yes"\n', "without a why"),
])
def test_a_record_that_cannot_be_read_refuses_the_table_by_name(body, match):
    with pytest.raises(ProximoError, match=match):
        bj.untrusted((b"[untrusted]\n" + body).decode())


def test_a_line_for_a_path_the_engine_never_serves_is_refused_at_load(monkeypatch):
    """A HARD-gated or excluded row is refused before taint is read; a line for it does nothing
    and says it did. Every gated row of the table is on a lane (agent, shell, node, download), so the
    test puts a hard gate on a live row. A tunnel is a real excluded row."""
    rows = dict(governance.table())
    assert not [r for r in rows.values() if r.gate and r.lane is None]
    tunnel = next(f"{r.product}:{r.method} {r.path}" for r in rows.values() if r.excluded)
    with pytest.raises(ProximoError, match="match no path the engine serves"):
        bj.refuse_inert_untrusted(rows, {tunnel: "a sentence [tool]"})
    key = ("pve", "GET", "/version")
    planted = {**rows, key: Row(**{**rows[key].__dict__, "gate": "a planted hard gate"})}
    with pytest.raises(ProximoError, match="match no path the engine serves"):
        bj.refuse_inert_untrusted(planted, {"pve:GET /version": "a sentence [tool]"})
    with pytest.raises(ProximoError, match="match no path the engine serves"):
        bj.refuse_inert_untrusted(rows, {"pve:GET /nodes/{n}/syslog": "the wrong placeholder [tool]"})


def test_the_build_itself_refuses_an_inert_taint_line(records):
    """Not the function: the BUILD. A test that drives `refuse_inert_untrusted` directly stays green when
    `build()` does not call it."""
    real = bj.read_inputs()[1]["taint.toml"]
    line = '"pve:GET /nodes/{node}/not-a-thing" = { why = "a sentence for an address nobody publishes [review]" }'
    inert = real + "\n" + line + "\n"
    with pytest.raises(ProximoError, match="taint.toml names 1 key"):
        records(**{"taint.toml": inert})
