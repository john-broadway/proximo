"""A record that TOML cannot read refuses the build by the name of its file."""
from __future__ import annotations

import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import build_proximo_json as bj  # noqa: E402, F401 -- other tests import the build from here

HELD_RECORD = ROOT / "records" / "held.toml"


def test_a_record_that_does_not_parse_refuses_the_build_by_name(records):
    """`tomllib` raises on a duplicate key. The build turns that into a refusal that names the file, not a
    traceback."""
    from proximo.errors import ProximoError

    line = '"pve:POST /access/ticket" = { why = "a sentence of four words" }\n'
    with pytest.raises(ProximoError, match="held.toml is not a readable TOML table"):
        records(**{"held.toml": "[held]\n" + line + line})      # a duplicate key: TOML refuses it
