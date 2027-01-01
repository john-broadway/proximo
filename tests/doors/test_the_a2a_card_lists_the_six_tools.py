"""The agent card of the A2A door (`build_agent_card` in src/proximo/doors/a2a_agent.py).

The card advertises the six tools as A2A skills: the same list an MCP client
sees, not a part of it. Verifies: it builds; name/version/capabilities/interface/modes; every
tool appears once as a skill (id == tool name).
"""

from __future__ import annotations

from proximo.core import tools
from proximo.doors.a2a_agent import build_agent_card


def _card(url, **kw):
    """The card of the door: one skill for each tool of `proximo.core.tools.TOOLS`."""
    return build_agent_card(url, **kw)

_TEST_URL = "http://localhost:9000/rpc"


def _governed_names() -> set[str]:
    return {t.name for t in tools.TOOLS}


def test_card_builds() -> None:
    assert _card(_TEST_URL) is not None


def test_card_name() -> None:
    assert _card(_TEST_URL).name == "Proximo"


def test_card_version_is_set() -> None:
    card = _card(_TEST_URL)
    assert isinstance(card.version, str) and card.version


def test_card_capabilities_present() -> None:
    assert _card(_TEST_URL).HasField("capabilities")


def test_card_interface_url() -> None:
    card = _card(_TEST_URL)
    assert len(card.supported_interfaces) == 1
    assert card.supported_interfaces[0].url == _TEST_URL


def test_card_advertises_the_six_tools() -> None:
    card = _card(_TEST_URL)
    card_ids = {sk.id for sk in card.skills}
    assert card_ids == _governed_names()
    assert len(card_ids) == 6


def test_card_skill_id_equals_name() -> None:
    for sk in _card(_TEST_URL).skills:
        assert sk.id == sk.name


def test_the_card_has_one_skill_for_each_tool_with_its_sentence() -> None:
    card = build_agent_card(_TEST_URL)
    assert [(sk.id, sk.description) for sk in card.skills] == [(t.name, t.description) for t in tools.TOOLS]


def test_card_default_modes() -> None:
    card = _card(_TEST_URL)
    assert "application/json" in list(card.default_input_modes)
    assert "application/json" in list(card.default_output_modes)
