"""A URL's password is withheld in every form it is written.

Every value here is made up (FAKEPW123 and friends), built from parts so no scanner reads a whole one as a credential.
"""
from __future__ import annotations

import pytest

from proximo.core.engine.secretfile import redact

PW = "FAKE" + "PW123"
HIDE = "<redacted>"
AT = "@"
COLON = ":"

# --- the forms a password is still written in ---------------------------------------------------------------------
FORMS = [
    ("plain-at-in-the-user", "https://u" + AT + "x.com" + COLON + PW + AT + "h.example",
     "https://u@x.com:" + HIDE + "@h.example"),
    ("plain-at-in-the-user-path", "https://u" + AT + "x.com" + COLON + PW + AT + "h.example/p",
     "https://u@x.com:" + HIDE + "@h.example/p"),
    ("plain-at-in-the-user-port", "https://u" + AT + "x.com" + COLON + PW + AT + "h.example:8006/p",
     "https://u@x.com:" + HIDE + "@h.example:8006/p"),
    ("escaped-at", "https://u" + COLON + PW + "\\u0040h.example", "https://u:" + HIDE + "\\u0040h.example"),
    ("hex-at", "https://u" + COLON + PW + "\\x40h.example", "https://u:" + HIDE + "\\x40h.example"),
    ("escaped-colon", "https://u\\u003a" + PW + AT + "h.example", "https://u\\u003a" + HIDE + "@h.example"),
    ("escaped-colon-upper", "https://u\\u003A" + PW + AT + "h.example", "https://u\\u003A" + HIDE + "@h.example"),
    ("hex-colon", "https://u\\x3a" + PW + AT + "h.example", "https://u\\x3a" + HIDE + "@h.example"),
    ("escaped-both", "https://u\\u003a" + PW + "\\u0040h.example", "https://u\\u003a" + HIDE + "\\u0040h.example"),
    ("escaped-at-in-the-user", "https://u\\u0040x.com:" + PW + AT + "h", "https://u\\u0040x.com:" + HIDE + "@h"),
    ("backslash-in-the-user", "https://u\\" + COLON + PW + AT + "h", "https://u\\:" + HIDE + "@h"),
    ("json-scheme-plain-at-user", "https:\\/\\/u" + AT + "x.com:" + PW + AT + "h.example\\/x",
     "https:\\/\\/u@x.com:" + HIDE + "@h.example\\/x"),
]


@pytest.mark.parametrize("name,text,held", FORMS, ids=[f[0] for f in FORMS])
def test_a_password_is_withheld_in_the_form_(name, text, held):
    out = redact(text)
    assert out == held, out
    assert PW not in out
    assert redact(out) == out


UNCHANGED = [
    "UPID:node:0000ABCD:00012345:5F3E4A12:qmstart:100:root" + AT + "pam:",
    "local-zfs:vm-100-disk-0" + AT + "snap", "root" + AT + "pam!tok", "user" + AT + "realm!name",
    "host:8006/api2/json/access/users/root" + AT + "pam", "https://h:8006/a/b/root" + AT + "pam",
    "pve1:8006" + AT + "x", "storage:iso/foo" + AT + "bar", "from:alice" + AT + "example.com",
    "https://alice" + AT + "example.com/path", "https://alice" + AT + "example.com:8006/path",
    "https://alice" + AT + "example.com:8006?x=1" + AT + "2",
    "see https://h.example:8006 then root" + AT + "pam",
    # fullwidth lookalikes are no URL syntax: not withheld (docs/known-issues.md)
    "https://u：" + PW + "＠h.example", "https://u" + COLON + PW + "＠h.example",
    "https://u：" + PW + AT + "h.example",
]


@pytest.mark.parametrize("text", UNCHANGED)
def test_text_that_is_no_password_stands(text):
    assert redact(text) == text




# --- a `[` in the user (not a bracketed IPv6 host) -------------------------------------------------------------------
BRACKET_USER = [
    ("bracketed-user", "https://[u]:" + PW + AT + "h", "https://[u]:" + HIDE + "@h"),
    ("bracket-in-the-user", "https://a[b:" + PW + AT + "h", "https://a[b:" + HIDE + "@h"),
    ("hex-only-bracketed-user", "https://[a]:" + PW + AT + "h", "https://[a]:" + HIDE + "@h"),
    ("ipv6-host-after-the-password", "https://u:" + PW + AT + "[::1]:8006/x", "https://u:" + HIDE + "@[::1]:8006/x"),
]


@pytest.mark.parametrize("name,text,held", BRACKET_USER, ids=[f[0] for f in BRACKET_USER])
def test_a_password_after_a_bracket_in_the_user_is_withheld(name, text, held):
    out = redact(text)
    assert out == held, out
    assert PW not in out


@pytest.mark.parametrize("text", [
    "https://[::1]:8006/x", "https://[::1]:8006?who=root" + AT + "pam", "https://[fe80::1]:8006/a/root" + AT + "pam",
    "https://[::1]:8006",
])
def test_a_bracketed_ipv6_host_stands(text):
    assert redact(text) == text


def test_an_ampersand_after_the_password_hides_the_host_on_purpose():
    # `&` is legal, raw, in a URL's userinfo, so it cannot end the authority: the password runs to the last `@`
    # of the text and the host between is withheld with it (docs/known-issues.md)
    out = redact("https://u:" + PW + AT + "h.example&x=y" + AT + "z")
    assert out == "https://u:" + HIDE + "@z"
    assert redact("https://u:pa&ss" + AT + "h.example") == "https://u:" + HIDE + "@h.example"
