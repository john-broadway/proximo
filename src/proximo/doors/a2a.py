"""The A2A door: the six tools for an agent that calls other agents over Agent2Agent.

    PROXIMO_A2A_HOST=0.0.0.0 PROXIMO_A2A_TOKEN_FILE=/etc/proximo/door.token proximo-a2a

This file starts the door. `doors/a2a_agent.py` is the door itself, and it needs the [a2a] extra: this
file loads without the extra, to say that it is missing. `doors/start.py` says what the network doors
have in common.
"""
from __future__ import annotations

from typing import Any

from proximo.doors.start import main_of, recorder, require_token
from proximo.errors import ProximoError
from proximo.operator import instructions, runbooks, settings
from proximo.vendor import api_tree

DOOR = "a2a"
PROG = "proximo-a2a"
_HELP = f"the A2A door needs the [a2a] extra: pip install '{api_tree.PACKAGE}[a2a]'"
_DEFAULT_PORT = 41241
_TOKEN_FILE_ENV = "PROXIMO_A2A_TOKEN_FILE"  # noqa: S105 -- the name of a variable, not a secret


def build_app(url: str | None = None, *, token: str, allowed_hosts: list[str] | None = None) -> Any:
    """Build the ASGI application of the door, with the instructions and the runbooks of the operator."""
    token = require_token(token, door="A2A", token_env=_TOKEN_FILE_ENV)   # first: with no token, nothing is read
    try:
        from proximo.doors import a2a_agent  # noqa: PLC0415
    except ImportError as e:
        raise ProximoError(_HELP) from e
    settings.say_not_read()
    return a2a_agent.perimeter(url or f"http://127.0.0.1:{_DEFAULT_PORT}/", token=token, token_env=_TOKEN_FILE_ENV,
                               allowed_hosts=allowed_hosts, record=recorder(PROG),
                               instructions=instructions.read_at_start(), runbooks=runbooks.read_at_start())


def main(argv: list[str] | None = None) -> int:
    return main_of(PROG, DOOR, prefix="A2A", default_port=_DEFAULT_PORT, token_env=_TOKEN_FILE_ENV, help_=_HELP,
                   doc=__doc__ or "", extra_env="", argv=argv,
                   build=lambda url, token, allowed: build_app(url, token=token, allowed_hosts=allowed))


if __name__ == "__main__":
    raise SystemExit(main())
