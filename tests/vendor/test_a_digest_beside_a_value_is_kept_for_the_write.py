"""The digest that Proxmox gives beside an answer is kept for the write that needs it.

PBS and PDM answer `{"data": ..., "digest": hex}`. For a record, the client puts the digest inside the record.
For one value (the notes of a PDM folder are one text) it keeps the digest in `wire.ANSWER_DIGEST`, and
`wire.beside` gives it to the plan, the change and the restore. This file holds the client itself, with the
body as PDM sends it.
"""
from __future__ import annotations

import httpx

from proximo.vendor import wire

DIGEST = "a15e0b8f5c321964c6eecb0daae9a95f836f1874288341457c4c5085c076dcf8"


def _client(tmp_path, bodies):
    token = tmp_path / "token"
    token.write_text("u@pam!t:00000000-0000-0000-0000-000000000000")
    token.chmod(0o600)
    left = list(bodies)
    client = wire.Client(wire.Remote("pdm", "https://pdm.invalid:8443", str(token)))
    client._client = httpx.Client(base_url=client._client.base_url,
                                  transport=httpx.MockTransport(lambda request: httpx.Response(200, json=left.pop(0))))
    return client


def test_a_text_with_a_digest_beside_it_keeps_the_digest(tmp_path):
    client = _client(tmp_path, [{"data": "walk-notes", "digest": DIGEST}])
    data = client.call("GET", "/config/folders/notes", {"folder": "walk"})
    assert data == "walk-notes"                                  # the answer is the text, as Proxmox gave it
    assert wire.ANSWER_DIGEST.get() == DIGEST and wire.beside(data) == {"digest": DIGEST}


def test_a_record_takes_its_digest_inside_and_the_next_answer_starts_with_none(tmp_path):
    client = _client(tmp_path, [{"data": "text", "digest": DIGEST}, {"data": {"a": 1}, "digest": DIGEST},
                                {"data": "no digest"}, {"data": [1, 2], "digest": DIGEST}])
    client.call("GET", "/config/folders/notes", {"folder": "walk"})
    assert client.call("GET", "/version") == {"a": 1, "digest": DIGEST} and wire.ANSWER_DIGEST.get() is None
    assert wire.beside(client.call("GET", "/version")) is None    # a digest of an older answer is never used
    assert wire.beside(client.call("GET", "/version")) is None    # a collection gives no lock
