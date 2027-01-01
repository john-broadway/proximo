"""The vendor's text beside a number JSON cannot write is passed through the registered-secret filter.

The fact `text` (`vendor_text` in the engine's answer) is the vendor's body as it sent it. A door hands it beside the
sentence when the answer holds `inf` or `nan`. It is the vendor's words, so it stands as sent, with one exception. A
literal that Proximo registered (a token read by path) is withheld in it, as in every other sentence a door writes. The
loopback vendor echoes the served token's own secret half, which the door registers when it reads the token file.
"""
from __future__ import annotations

import pytest

import test_an_answer_holding_inf_or_nan_reaches_every_door as inf
import test_the_vendors_reason_reaches_every_door as rv

vendor = rv.vendor
loopback = rv.loopback
DOORS = rv.DOORS

#: the secret half of the served token line (`USER@REALM!ID=SECRET`), which `read_secret` registers
SECRET = rv.deep.TOKEN.split("=", 1)[1]
ECHO = ('{"data":{"v":inf,"note":"the token was ' + SECRET + ' here","ok":1}}').encode()


@pytest.mark.parametrize("door", DOORS)
def test_a_registered_secret_in_the_vendors_text_is_withheld_on_a_read(door, loopback, tmp_path):
    loop = loopback(inf._ok(ECHO), "read")
    got = rv._door(door, "read", loop, tmp_path)
    facts = inf._facts(got)
    text = facts.get("text")
    assert isinstance(text, str) and '"ok":1' in text and "<redacted>" in text, (facts, got["said"][:600])
    assert SECRET.encode() not in got["raw"], got["raw"][:600]
    assert SECRET not in text


@pytest.mark.parametrize("door", DOORS)
def test_a_registered_secret_in_the_vendors_text_is_withheld_on_a_confirmed_write(door, loopback, tmp_path):
    loop = loopback(inf._ok(ECHO, "PUT"), "put")
    got = rv._door(door, "put", loop, tmp_path)
    facts = inf._facts(got)
    text = facts.get("text")
    assert isinstance(text, str) and '"ok":1' in text and "<redacted>" in text, (facts, got["said"][:600])
    assert SECRET.encode() not in got["raw"], got["raw"][:600]
    assert SECRET.encode() not in open(got["ledger"], "rb").read()
    assert loop.writes == 1


def test_a_text_with_no_secret_stands_as_the_vendor_sent_it(loopback, tmp_path):
    """The control: the filter takes out a registered literal and edits nothing else."""
    loop = loopback(inf._ok(inf.ODD), "read")
    got = rv._door("shell", "read", loop, tmp_path)
    assert inf._facts(got)["text"] == inf.ODD.decode()
