"""The A2A door serves its agent card over HTTP. (The executor of the door is driven end to end in
`test_an_a2a_client_drives_the_a2a_door_whole.py`.)"""
from __future__ import annotations

import pytest

DOOR = "a2a"  # which perimeter this file tests: see conftest `build_app`

pytest.importorskip("a2a")


def test_agent_card_served_over_http(build_app):
    from a2a.utils.constants import AGENT_CARD_WELL_KNOWN_PATH
    from starlette.testclient import TestClient


    # The DNS-rebind Host guard (TrustedHostMiddleware) is always installed. So the client must
    # present a loopback Host, as a real client of a door on loopback does. The guard refuses (400)
    # TestClient's default "testserver" Host.
    client = TestClient(build_app(token="t0k"), base_url="http://localhost")       # the card is open
    resp = client.get(AGENT_CARD_WELL_KNOWN_PATH)
    assert resp.status_code == 200, f"card endpoint returned {resp.status_code}"
    body = resp.json()
    assert "Proximo" in body.get("name", ""), f"unexpected card name: {body.get('name')!r}"
    # exactly the six core tools, as skills
    assert len(body.get("skills", [])) == 6, len(body.get("skills", []))
