"""A network door does not start without a token, on any host (`docs/NAMES.md`).

Three doors answer on a network: REST, MCP over HTTP, and A2A. Each one is refused at four places:

- the shared starter (`start.main_of`), before the door is built
- the door's `build_app`, before the operator's words are read
- the door's `perimeter` (the door an embedder builds)
- the shared middleware stack

A loopback host is no exception. A token that is empty or only spaces is
no token.
"""
from __future__ import annotations

import importlib
from typing import Any

import pytest
from starlette.testclient import TestClient

from conftest import DOOR_BEARER, DOOR_TOKEN, door_token_file
from proximo.doors import perimeter, start
from proximo.operator import runbooks

SENTENCE = "does not start without a token, on any host"
HOSTS = ["0.0.0.0", "192.0.2.10", "127.0.0.1", "::1", "localhost"]  # noqa: S104 -- each one is refused
NO_TOKEN = [None, "", "   ", "\n", "\t \n"]
DOORS = [("rest", "REST", "PROXIMO_REST_TOKEN_FILE"), ("mcp.http", "MCP-HTTP", "PROXIMO_MCP_HTTP_TOKEN_FILE"),
         ("a2a", "A2A", "PROXIMO_A2A_TOKEN_FILE")]
RULES = "Stop no guest of the customer before 18:00.\n"
BOOK = "# Drain a node\n\nproduct: pve\n\n1. proximo_read pve GET /nodes/{node}/status.\n"


def _door(modname: str) -> Any:
    if modname.startswith("a2a"):
        pytest.importorskip("a2a", reason="the [a2a] extra is not installed")
    return importlib.import_module(f"proximo.doors.{modname}")


def _url(host: str) -> str:
    return f"http://{start.url_authority(host)}:41999/"


def _perimeter(door: Any, modname: str, url: str | None, token: Any) -> Any:
    """The door an embedder builds: its own dispatch (or server) and row writer handed in."""
    record = start.recorder("test")
    if modname == "mcp.http":
        from proximo.doors.mcp.server import build_server
        return door.perimeter(url, token=token, instance=build_server())
    if modname == "a2a":
        from proximo.doors import a2a_agent
        return a2a_agent.perimeter(url or "http://127.0.0.1:41241/", token=token, record=record,
                                   token_env="PROXIMO_A2A_TOKEN_FILE")
    return door.perimeter(url, token=token, record=record)


@pytest.fixture
def env(monkeypatch, tmp_path):
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(tmp_path / "audit.log"))
    for name in ("PROXIMO_INSTRUCTIONS", "PROXIMO_RUNBOOKS_DIR"):
        monkeypatch.delenv(name, raising=False)
    return tmp_path


# --- the one rule ---------------------------------------------------------------------------------

@pytest.mark.parametrize("token", [*NO_TOKEN, 0, b"t0k", ["t0k"]])
def test_no_token_is_refused_and_the_sentence_names_the_door_and_the_variable(token):
    with pytest.raises(ValueError) as said:
        start.require_token(token, door="REST", token_env="PROXIMO_REST_TOKEN_FILE")
    assert str(said.value) == ("The Proximo REST door does not start without a token, on any host. "
                               "Set PROXIMO_REST_TOKEN_FILE to a file that holds a bearer token.")


def test_a_token_is_returned_as_it_was_given():
    assert start.require_token(" t0k ", door="REST", token_env="X") == " t0k "


def test_the_rule_does_not_read_the_host():
    """The rule takes no host. A function that asks which host is public is not in the module."""
    import inspect
    assert list(inspect.signature(start.require_token).parameters) == ["token", "door", "token_env"]
    for module in (perimeter, start):
        assert not hasattr(module, "is_public") and not hasattr(module, "require_auth_for_public")


# --- each door, at each place ---------------------------------------------------------------------

@pytest.mark.parametrize("modname,door_name,token_env", DOORS)
@pytest.mark.parametrize("host", [*HOSTS, None])
@pytest.mark.parametrize("token", NO_TOKEN)
def test_build_app_refuses_before_the_words_are_read(env, monkeypatch, modname, door_name, token_env, host, token):
    door = _door(modname)
    for half in (door.instructions, door.runbooks):
        monkeypatch.setattr(half, "read_at_start", lambda: pytest.fail("the words were read for a door with no token"))
    with pytest.raises(ValueError, match=SENTENCE) as said:
        door.build_app(None if host is None else _url(host), token=token)
    assert f"The Proximo {door_name} door" in str(said.value) and token_env in str(said.value)


@pytest.mark.parametrize("modname,door_name,token_env", DOORS)
@pytest.mark.parametrize("host", [*HOSTS, None])
@pytest.mark.parametrize("token", NO_TOKEN)
def test_the_perimeter_refuses(env, modname, door_name, token_env, host, token):
    door = _door(modname)
    with pytest.raises(ValueError, match=SENTENCE) as said:
        _perimeter(door, modname, None if host is None else _url(host), token)
    assert f"The Proximo {door_name} door" in str(said.value) and token_env in str(said.value)


@pytest.mark.parametrize("modname,door_name,token_env", DOORS)
def test_a_door_must_be_given_a_token_argument(env, modname, door_name, token_env):
    with pytest.raises(TypeError, match="token"):
        _door(modname).build_app()


@pytest.mark.parametrize("token", NO_TOKEN)
def test_the_shared_middleware_stack_refuses(token):
    with pytest.raises(ValueError, match=SENTENCE):
        perimeter.guard_middleware("http://127.0.0.1:1/", door="REST", token=token,
                               token_env="PROXIMO_REST_TOKEN_FILE",
                               protect=perimeter.everything_but("/healthz"), unauthorized_body={})


def test_the_shared_middleware_stack_has_the_bearer_check_on_loopback():
    stack = perimeter.guard_middleware("http://127.0.0.1:1/", door="REST", token=DOOR_TOKEN,
                                   token_env="PROXIMO_REST_TOKEN_FILE", unauthorized_body={},
                                   protect=perimeter.everything_but("/healthz"))
    assert [m.cls.__name__ for m in stack] == [
        "TrustedHostMiddleware", "CrossOriginGuardMiddleware", "BearerAuthMiddleware"]


@pytest.mark.parametrize("modname,door_name,token_env", DOORS)
@pytest.mark.parametrize("host", HOSTS)
@pytest.mark.parametrize("held", [None, "", " \n"])
def test_the_starter_refuses_before_the_door_is_built(env, monkeypatch, capsys, modname, door_name, token_env,
                                                      host, held):
    """Exit 3, the sentence on stderr, no door built, nothing served, no `door_start` row."""
    import uvicorn
    door = _door(modname)
    prefix = token_env.removeprefix("PROXIMO_").removesuffix("_TOKEN_FILE")
    built, ran = [], []
    monkeypatch.setattr(door, "build_app", lambda *a, **k: built.append(1))
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: ran.append(1))
    monkeypatch.setenv(f"PROXIMO_{prefix}_HOST", host)
    if held is None:
        monkeypatch.delenv(token_env, raising=False)
    else:
        path = env / "blank.token"
        path.write_text(held)
        path.chmod(0o600)
        monkeypatch.setenv(token_env, str(path))
    assert door.main([]) == 3
    said = capsys.readouterr().err
    assert built == [] and ran == []
    assert (SENTENCE in said or "is empty" in said) and token_env in said, said
    log = env / "audit.log"
    assert "door_start" not in (log.read_text() if log.exists() else "")


@pytest.mark.parametrize("modname,door_name,token_env", DOORS)
def test_the_starter_starts_the_door_with_a_token_on_loopback(env, monkeypatch, modname, door_name, token_env):
    """The control of the test before."""
    import uvicorn
    door = _door(modname)
    ran = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: ran.append(1))
    monkeypatch.setenv(token_env, door_token_file(env))
    assert door.main([]) == 0 and ran == [1]


@pytest.mark.parametrize("modname,door_name,token_env", DOORS)
@pytest.mark.parametrize("gone", ["PROXIMO_CALLER_KEYS_DIR", "PROXIMO_A2A_SIGNING_KEY_FILE",
                                  "PROXIMO_LEDGER_ANCHOR_URL"])
def test_a_door_does_not_start_while_a_check_that_is_gone_is_configured(env, monkeypatch, capsys, modname,
                                                                        door_name, token_env, gone):
    """The operator relied on the pins of the callers, or on the signature of the card. A door that served
    without it and said nothing would be less safe than the operator thinks."""
    import uvicorn
    ran = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: ran.append(1))
    monkeypatch.setenv(token_env, door_token_file(env))
    monkeypatch.setenv(gone, str(env))
    assert _door(modname).main([]) == 3
    assert ran == [] and f"{gone} is set" in capsys.readouterr().err


# --- what a caller with no bearer gets ------------------------------------------------------------

def test_the_words_are_served_to_a_caller_with_the_bearer_and_to_no_other(env):
    """REST and A2A, with the operator's words handed in: the bearer gets them, no other caller does."""
    handed = {"instructions": RULES, "runbooks": (runbooks.check("drain_node", BOOK),)}
    record = start.recorder("test")
    rest = _door("rest").perimeter(token=DOOR_TOKEN, record=record, **handed)
    client = TestClient(rest, base_url="http://localhost")
    for route in ("/instructions", "/runbooks", "/runbooks/drain_node"):
        held, nobody, wrong = (client.get(route, headers=h) for h in
                               (DOOR_BEARER, {}, {"Authorization": "Bearer no"}))
        assert held.status_code == 200, route
        for got in (nobody, wrong):
            assert got.status_code == 401 and RULES.strip() not in got.text and "Drain" not in got.text, route
    assert client.get("/instructions", headers=DOOR_BEARER).text == RULES

    a2a = _door("a2a_agent").perimeter("http://127.0.0.1:41241/", token=DOOR_TOKEN, token_env="T",
                                           record=record, **handed)
    client = TestClient(a2a, base_url="http://localhost")
    ask = {"jsonrpc": "2.0", "id": 1, "method": "GetExtendedAgentCard", "params": {}}
    head = {"A2A-Version": "1.0"}
    held = client.post("/", json=ask, headers={**head, **DOOR_BEARER})
    assert held.status_code == 200 and RULES.strip() in held.text and "Drain a node" in held.text
    for h in ({}, {"Authorization": "Bearer no"}):
        got = client.post("/", json=ask, headers={**head, **h})
        assert got.status_code == 401 and RULES.strip() not in got.text and "Drain" not in got.text
    card = client.get("/.well-known/agent-card.json")              # the open card: no bearer, no words
    assert card.status_code == 200 and RULES.strip() not in card.text and "Drain" not in card.text


@pytest.mark.parametrize("modname,door_name,token_env", DOORS)
def test_the_paths_that_answer_with_no_bearer_are_the_named_ones(env, modname, door_name, token_env):
    """With no bearer: the health path of REST and MCP, and the agent card of A2A. Each other path
    is 401, and the A2A door has no health path."""
    door = _door(modname)
    client = TestClient(door.build_app(token=DOOR_TOKEN), base_url="http://localhost")
    open_paths = {"rest": ["/healthz"], "mcp.http": ["/healthz"],
                  "a2a": ["/.well-known/agent-card.json"]}[modname]
    for path in open_paths:
        assert client.get(path).status_code == 200, path
    shut = ["/", "/mcp", "/healthz", "/openapi.json", "/instructions", "/runbooks", "/tools/proximo_find",
            "/.well-known/jwks.json", "/no-such-path"]
    for path in shut:
        if path in open_paths:
            continue
        for method in ("GET", "POST"):
            got = client.request(method, path, json={} if method == "POST" else None)
            assert got.status_code == 401, (modname, method, path, got.status_code)
