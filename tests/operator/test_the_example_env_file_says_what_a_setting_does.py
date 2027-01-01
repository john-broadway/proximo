"""
Structural tests for packaging/proximo.env.example.

The runtime behavior of a setting can differ from what its name implies. These tests
guard that such a setting in the published example config has an honest note.
They read the file as text: no env parsing, no imports.

The certificate pin is the field `fingerprint` of a remote in the sites file.
The example describes that field in its list of the fields of a remote.
"""

from __future__ import annotations

import pathlib
import re

_EXAMPLE = pathlib.Path(__file__).parent.parent.parent / "packaging" / "proximo.env.example"
#: What the example must say of the pin, with the comment marks and the line breaks taken out.
_ENFORCED = "the wire enforces an exact match"


def _example_text() -> str:
    return _EXAMPLE.read_text(encoding="utf-8")


def _field_lines(lines: list[str]) -> list[int]:
    """The lines that start the description of the field `fingerprint` (`#   fingerprint  ...`)."""
    return [i for i, line in enumerate(lines) if re.match(r"#\s+fingerprint\s", line)]


def _plain(lines: list[str]) -> str:
    """Comment lines as one line of text: no `#`, and one space where there was a break or a run of spaces."""
    return " ".join(" ".join(line.lstrip("#").split()) for line in lines)


def test_the_fingerprint_field_is_described():
    """Sanity: the example describes the field `fingerprint`."""
    assert _field_lines(_example_text().splitlines()), (
        "Expected the field `fingerprint` to be described in proximo.env.example; "
        "remove this test if the line is intentionally dropped."
    )


def test_no_removed_fingerprint_variable_is_advertised():
    """No variable holds the pin: a door refuses to start while one of these is set. The example
    may name them only in its section of retired settings, never as a line to copy."""
    for line in _example_text().splitlines():
        assert not re.match(r"#?\s*PROXIMO_(PBS_|PMG_|PDM_)?FINGERPRINT\s*=", line), line


def test_the_fingerprint_is_documented_as_wire_enforced():
    """The example must say that the wire enforces the pin, and must not say "not yet wire-enforced".

    The handshake enforces the pin. A caveat that says otherwise would UNDERSELL a live
    security control.
    """
    text = _example_text()
    assert "not yet wire-enforced" not in text, (
        "proximo.env.example still carries the stale 'not yet wire-enforced' caveat: "
        "fingerprint pinning IS wire-enforced now; the docs must say so"
    )
    assert _ENFORCED in _plain(text.splitlines()), (
        "proximo.env.example describes the field `fingerprint` and does not say that "
        f"the pin is enforced on the wire ({_ENFORCED!r})."
    )


def test_the_wire_enforced_note_is_near_the_fingerprint_field():
    """The note must be near the description of the field `fingerprint`.

    This guards against a note that is elsewhere in the file and not near the
    setting it refers to. An operator who reads the field must see the note.
    """
    lines = _example_text().splitlines()
    indices = _field_lines(lines)
    assert indices, "the field `fingerprint` is not described in the example file"

    # Look for the note within ±5 lines of the description of the field.
    window = 5
    found_nearby = any(_ENFORCED in _plain(lines[max(0, idx - window):idx + window + 1]) for idx in indices)
    assert found_nearby, (
        f"{_ENFORCED!r} not found within {window} lines of the description of the "
        "field `fingerprint`.  Put the note beside the field so operators see it in context."
    )
