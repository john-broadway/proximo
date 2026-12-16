"""A registered secret the vendor's JSON body wrote with escapes is withheld as the raw one is.

Every value here is made up, built from parts so no scanner reads a whole one as a credential.
"""
from __future__ import annotations

import json

import pytest

from proximo.core.engine import secretfile
from proximo.core.engine.secretfile import clear_registered_secrets, redact, register_secret

HIDE = "<redacted>"

# --- a registered secret the vendor wrote JSON-escaped -------------------------------------------------------------
@pytest.fixture
def clean_registry():
    clear_registered_secrets()
    yield
    clear_registered_secrets()


SECRET = 'fake/sec"ret\\é' + "-FAKEPW123"


def _spellings(secret: str):
    dumped = json.dumps(secret)[1:-1]
    return {"dumps": dumped, "slash": dumped.replace("/", "\\/"), 
            "no-ascii": json.dumps(secret, ensure_ascii=False)[1:-1],
            "all-u": "".join(f"\\u{ord(c):04x}" for c in secret), "all-U": "".join(f"\\u{ord(c):04X}" for c in secret),
            "slash-no-ascii": json.dumps(secret, ensure_ascii=False)[1:-1].replace("/", "\\/")}


@pytest.mark.parametrize("which", list(_spellings(SECRET)))
def test_a_registered_secret_the_vendor_wrote_json_escaped_is_withheld(clean_registry, which):
    register_secret(SECRET)
    written = _spellings(SECRET)[which]
    body = '{"data":{"note":"the token was ' + written + ' here"}}'
    out = redact(body)
    assert written not in out and HIDE in out, out
    assert out == '{"data":{"note":"the token was ' + HIDE + ' here"}}'


def test_the_raw_secret_is_still_withheld_and_a_plain_text_stands(clean_registry):
    register_secret(SECRET)
    assert redact("x " + SECRET + " y") == "x " + HIDE + " y"
    assert redact("nothing here") == "nothing here"
    assert secretfile.registered_count() == 1


@pytest.mark.parametrize("secret", ["abécdefghij", "abécdefghijKLM", "ab/écd\\u00e9efgh"])
def test_upper_hex_escapes_leave_the_literal_letters_alone(clean_registry, secret):
    register_secret(secret)
    import re
    ascii_form = json.dumps(secret)[1:-1]
    upper = re.sub(r"\\\\|\\u([0-9a-f]{4})", lambda m: m.group(0) if m.group(1) is None else "\\u" + m.group(1).upper(),
                   ascii_form)
    assert upper != ascii_form
    for written in (upper, upper.replace("/", "\\/")):
        assert redact("x " + written + " y") == "x " + HIDE + " y"


def test_every_character_escaped_with_upper_hex_only_in_the_escapes(clean_registry):
    secret = "abKLMcdefghij"
    register_secret(secret)
    written = "".join(f"\\u{ord(c):04X}" for c in secret)
    assert redact("x " + written + " y") == "x " + HIDE + " y"
