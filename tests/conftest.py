"""Shared pytest fixtures for the Proximo suite."""

from __future__ import annotations

import contextlib
import functools
import importlib
import json
import os
import subprocess
import threading
import time

import pytest


def forget_secrets(secret_file) -> None:
    """Empty the list of secrets that the process withholds. Proximo itself never does it."""
    secret_file._registered.clear()
    secret_file._spellings.clear()


@pytest.fixture(autouse=True)
def _no_real_proximo_env_file(tmp_path_factory):
    """Never let ``operator.settings.load`` source the OPERATOR'S real ``~/.config/proximo/proximo.env``
    during tests. Every door's ``main`` sources it (exercised by ``test_settings_file_reaches_every_door`` /
    ``test_every_command_answers_help_and_exits``); on a real deployment box that file
    exists and carries this box's ``PROXIMO_*`` settings (e.g. ``PROXIMO_ENABLE_EXEC``), which would
    leak into ``os.environ`` and pollute every later test's config warnings.

    Point ``PROXIMO_ENV_FILE`` at a guaranteed-absent path. This fixture sets ``os.environ`` directly,
    NOT with ``monkeypatch``. With it, this autouse fixture would pull ``monkeypatch`` into every test's
    fixture graph and reorder it relative to other autouse fixtures. Tests that need a fixture env file
    override this with their own ``monkeypatch.setenv``."""
    absent = str(tmp_path_factory.getbasetemp() / "no_such_proximo.env")
    prev = os.environ.get("PROXIMO_ENV_FILE")
    os.environ["PROXIMO_ENV_FILE"] = absent
    try:
        yield
    finally:
        if prev is None:
            os.environ.pop("PROXIMO_ENV_FILE", None)
        else:
            os.environ["PROXIMO_ENV_FILE"] = prev


@pytest.fixture(autouse=True)
def _ledger_in_tmp(tmp_path):
    """The PROVE ledger's default path is the REAL one (``~/.local/state/proximo/audit.log``), and
    every core door stamps its arrival there on start. Point every test's ledger at its own tmp
    file. Managed via ``os.environ`` directly (NOT ``monkeypatch``) for the same fixture-ordering
    reason as above; a test asserting path RESOLUTION overrides it with its own ``monkeypatch``."""
    prev = os.environ.get("PROXIMO_LEDGER_LOG")
    os.environ["PROXIMO_LEDGER_LOG"] = str(tmp_path / "proximo-test-audit.log")
    try:
        yield
    finally:
        if prev is None:
            os.environ.pop("PROXIMO_LEDGER_LOG", None)
        else:
            os.environ["PROXIMO_LEDGER_LOG"] = prev


@pytest.fixture(autouse=True)
def _clear_secret_registry():
    """The output scrubber's registry is process-wide. A fixture token read in one test would redact
    the same literal in a later test's error assertion. Nothing visible would link the two files.
    Start every test clean.

    Import lazily and tolerate absence. CI's requirements-drift job runs this tree's tests with
    `uv run --no-project`, so proximo is not installed there. A conftest that imports the package at
    collection time errors every test in that job before it starts."""
    try:
        from proximo import secret_file as _secret_file
    except ImportError:  # a no-project job (requirements-drift) has no registry to clear
        yield
        return
    forget_secrets(_secret_file)
    yield
    forget_secrets(_secret_file)


@pytest.fixture(autouse=True)
def _grants_are_written_by_another_user():
    """The suite's own uid owns every grant a test writes. That is exactly the owner the CONSENT gate
    refuses: a grant owned by the agent's own user is the agent granting itself. So the suite plays
    the operator: `gates._euid` answers a uid no test file carries. A test of the owner check itself
    patches it back to `os.geteuid`. Same lazy import as above."""
    try:
        from proximo.core import gates as _spine
    except ImportError:
        yield
        return
    real = _spine._euid
    _spine._euid = lambda: os.geteuid() + 1
    try:
        yield
    finally:
        _spine._euid = real


# --- the sites file of a test --------------------------------------------------------------------

#: The estate that each test starts with: one site, `lab`, with one remote of each product.
#: The name of each remote is the name of its product, so a call says `remote="pbs"`.
#: A test that needs a different estate asks for the `estate` fixture and writes one.
_URLS = {"pve": "https://pve.invalid:8006/api2/json", "pbs": "https://pbs.invalid:8007/api2/json",
         "pmg": "https://pmg.invalid:8006/api2/json", "pdm": "https://pdm.invalid:8443"}


def _toml_value(value):
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(v) for v in value) + "]"
    return json.dumps(str(value))      # a JSON string is a TOML basic string: a newline is `\\n`


def sites_toml(tables):
    """The text of a sites file for `{site: {remote: fields}}`. A field that is a dict is a
    table of its own (`nodes`)."""
    out = []
    for site, remotes in tables.items():
        for name, fields in remotes.items():
            out.append(f"[sites.{site}.{name}]")
            out += [f"{k} = {_toml_value(v)}" for k, v in fields.items() if not isinstance(v, dict)]
            for k, v in fields.items():
                if isinstance(v, dict):
                    out.append(f"[sites.{site}.{name}.{k}]")
                    out += [f"{kk} = {_toml_value(vv)}" for kk, vv in v.items()]
            out.append("")
    return "\n".join(out)


class Estate:
    """The sites file that a test runs with. `PROXIMO_SITES` names it."""

    def __init__(self, folder):
        self.folder = folder
        self.tables = {}
        self._writes = 0

    def secret(self, name, text="root@pam!test=00000000-0000-0000-0000-000000000000\n"):
        """A secret file that only this user can read, and its path."""
        self.folder.mkdir(parents=True, exist_ok=True)
        path = self.folder / name
        path.write_text(text)
        path.chmod(0o600)
        return str(path)

    def fields(self, product, **more):
        """The fields of one remote of `product` that can be built: a URL and a secret file."""
        secret = ({"credential_path": self.secret(f"{product}.credential", "root@pam\nsecret-password\n")}
                  if product == "pmg" else {"token_path": self.secret(f"{product}.token")})
        return {"product": product, "base_url": _URLS[product], **secret, **more}

    def write(self, tables):
        """Make `tables` (`{site: {remote: fields}}`) the sites file. Each write is a new file,
        so a file that changes two times in one clock tick is still read again."""
        self.folder.mkdir(parents=True, exist_ok=True)
        self.tables = tables
        self._writes += 1
        path = self.folder / f"sites-{self._writes}.toml"
        path.write_text(sites_toml(tables))
        path.chmod(0o600)
        os.environ["PROXIMO_SITES"] = str(path)
        return path

    def write_text(self, text):
        """Make `text` the sites file, as it is: for a test of a file that is wrong."""
        self.folder.mkdir(parents=True, exist_ok=True)
        self._writes += 1
        path = self.folder / f"sites-{self._writes}.toml"
        path.write_text(text)
        path.chmod(0o600)
        os.environ["PROXIMO_SITES"] = str(path)
        return path

    def default(self):
        """One site, `lab`, with one remote of each product."""
        return self.write({"lab": {p: self.fields(p) for p in ("pve", "pbs", "pmg", "pdm")}})

    def one(self, product="pve", **more):
        """One site, `lab`, with one remote, of `product`. A call then names no remote."""
        return self.write({"lab": {product: self.fields(product, **more)}})

    def change(self, remote="pve", site="lab", **fields):
        """Give one remote more fields, or different ones, and write the file again."""
        tables = {s: {n: dict(f) for n, f in i.items()} for s, i in self.tables.items()}
        tables[site][remote].update(fields)
        return self.write(tables)

    def none(self):
        """No sites file: `PROXIMO_SITES` is not set."""
        self.tables = {}
        os.environ.pop("PROXIMO_SITES", None)

    def remote(self, name="pve", site=None):
        """The Remote that a call with these names gets (`sites.remote`)."""
        from proximo.operator import sites
        return sites.remote(site, name)

    def names(self):
        """The estate as a door reads it when it starts (`sites.estate`)."""
        from proximo.operator import sites
        return sites.estate()


@pytest.fixture(autouse=True)
def estate(tmp_path_factory):
    """Each test starts with a sites file: one site, one remote of each product (`Estate.default`).
    `PROXIMO_SITES` is set in `os.environ` directly, as the two fixtures above do, and the value from
    before the test comes back after it."""
    prev = os.environ.get("PROXIMO_SITES")
    made = Estate(tmp_path_factory.mktemp("estate"))
    made.default()
    try:
        yield made
    finally:
        if prev is None:
            os.environ.pop("PROXIMO_SITES", None)
        else:
            os.environ["PROXIMO_SITES"] = prev


@pytest.fixture
def armed_remote(monkeypatch, tmp_path, estate):
    """The pve remote of the default estate (`lab/pve`), armed, with a token file. Every pillar is
    unset, and the receipts go to the tmp ledger that the autouse fixture points at. The test gives its
    own answers with `engine._client`. The value is the Remote, so a test passes it as `config`, and a call
    through a door with `remote="pve"` gets an equal one. Shared by the core's seam tests
    (task wait, plan live state), which cannot import
    `tests.core.test_the_gates_stand_between_the_verdict_and_the_wire` because CI's bare pytest
    has no `tests.` package. Imports lazily for the no-project job."""
    from proximo.vendor import arm
    tok = tmp_path / "token"
    tok.write_text("secret-token")
    tok.chmod(0o600)
    monkeypatch.setattr(arm, "arm_state",
                        lambda config: arm.ArmGateState(True, True, "armed"))
    for var in ("PROXIMO_CONTAIN_TRIP_PATH", "PROXIMO_SCOPE_PATH", "PROXIMO_ARM_TTL",
                "PROXIMO_FORBID", "PROXIMO_CONSENT_DIR", "PROXIMO_CONSENT_TTL_SECONDS",
                "PROXIMO_RATE_MAX", "PROXIMO_RATE_WINDOW", "PROXIMO_UNDO",
                "PROXIMO_TAINT_TRACK", "PROXIMO_TAINT_FORBID", "PROXIMO_TAINT_REQUIRE_CONSENT",
                "PROXIMO_TAINT_FENCE", "PROXIMO_ENABLE_AGENT", "PROXIMO_AGENT_ALLOWLIST",
                "PROXIMO_ENABLE_EXEC", "PROXIMO_CT_ALLOWLIST",
                "PROXIMO_ENABLE_NODE_SHELL", "PROXIMO_ENABLE_DOWNLOAD"):
        monkeypatch.delenv(var, raising=False)
    estate.change("pve", base_url="https://pve.invalid:8006/api2/json", token_path=str(tok))
    return estate.remote("pve", site="lab")


# --- the perimeter has ONE caller, the core door ---------------------------------------------------

#: door name (a test module's `DOOR`) -> the door that mounts that perimeter. Each door's
#: `build_app(url, *, token, allowed_hosts, ...)` supplies its own dispatch, instance and recorder.
_DOORS = {
    "http": "proximo.doors.rest",
    "mcp-http": "proximo.doors.mcp.http",
    "a2a": "proximo.doors.a2a",
}


@pytest.fixture
def build_app(request):
    """The `build_app` of the door that the module names in `DOOR`."""
    return importlib.import_module(_DOORS[request.module.DOOR]).build_app


#: Every cache built from the one JSON, cleared together so a planted record reaches every reader.
_DATA_CACHES = (
    ("proximo.vendor.api_tree", ("published", "raw_tree", "tree", "_rows")),
    ("proximo.core.governance", ("table",)),
    ("proximo.core.search",
     ("descriptions", "_index", "synonyms", "_stopwords")),
    ("proximo.core.diagnose", ("subjects",)),
)


def _clear_data_caches():
    for mod, names in _DATA_CACHES:
        m = importlib.import_module(mod)
        for n in names:
            getattr(m, n).cache_clear()


@pytest.fixture
def records(monkeypatch):
    """Plant record text and serve what it builds, through the real build.

    `records(**{"held.toml": text})` builds the one JSON from the committed vendor rows and the
    committed records with the named ones replaced (`None` = absent). It installs that JSON as what the
    package's `proximo.json.gz` holds, and returns the engine's table. A record the build refuses
    raises exactly as `scripts/build_proximo_json.py` would. The real file comes back after.
    """
    import sys
    from pathlib import Path
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
    import build_proximo_json as bj

    from proximo.core import governance
    from proximo.vendor import api_tree

    def install(**texts):
        vendor, real, _ = bj.read_inputs()
        doc = bj.build(vendor, {**real, **texts})
        _clear_data_caches()
        monkeypatch.setattr(api_tree, "published", functools.cache(lambda: doc))
        return governance.table()

    yield install
    monkeypatch.undo()
    _clear_data_caches()


#: The token of each network door in a test, and the header that carries it.
DOOR_TOKEN = "t0k"          # the token of the tests, in no real door
DOOR_BEARER = {"Authorization": f"Bearer {DOOR_TOKEN}"}
DOOR_TOKEN_VARS = ("PROXIMO_REST_TOKEN_FILE", "PROXIMO_MCP_HTTP_TOKEN_FILE", "PROXIMO_A2A_TOKEN_FILE")


def door_token_file(folder) -> str:
    """A file that holds `DOOR_TOKEN`, for the `_TOKEN_FILE` variable of a network door."""
    path = folder / "door.token"
    path.write_text(DOOR_TOKEN + "\n", encoding="utf-8")
    path.chmod(0o600)
    return str(path)


def give_door_tokens(monkeypatch, folder) -> None:
    """Each network door has its token file. A network door does not start without a token, so a test
    that starts one calls this. A test of the refusal removes the variable again."""
    path = door_token_file(folder)
    for var in DOOR_TOKEN_VARS:
        monkeypatch.setenv(var, path)


# --- a door that runs as a process ---------------------------------------------------------------------------

#: The longest wait of a test for a door in a process of its own: for its start, for an answer, for its end. A
#: loaded box makes each of them slow, so this is far above what a door needs. It stops a hang; it measures
#: nothing. A test that measures a time has its own number and the marker `timing`.
DOOR_WAIT_SECONDS = 300.0


def wait_for_door(proc, ready, said, limit: float = DOOR_WAIT_SECONDS) -> None:
    """Return when `ready()` is true. A door that ends first fails the test at once. A door that is not
    ready within `limit` seconds fails it then. Each failure shows `said()`, what the door wrote on stderr."""
    end = time.monotonic() + limit
    while not ready():
        if proc.poll() is not None:
            pytest.fail(f"the door ended with {proc.returncode} before it was ready: {said()[-2000:]}")
        if time.monotonic() > end:
            pytest.fail(f"the door was not ready in {limit} seconds: {said()[-2000:]}")
        time.sleep(0.05)


def answers_http(port: int):
    """The ready signal of a network door on this box: any HTTP answer, a refusal too."""
    import httpx

    def ready() -> bool:
        try:
            httpx.get(f"http://127.0.0.1:{port}/", timeout=5)
        except httpx.TransportError:
            return False
        return True
    return ready


def door_line(proc, said, limit: float = DOOR_WAIT_SECONDS) -> bytes:
    """The next line of the stdio door, whole. The answer to `initialize` is its ready signal. A door that ends
    first fails the test at once. A door that writes no line within `limit` seconds is killed, and fails it then."""
    late = threading.Event()

    def stop() -> None:
        late.set()
        proc.kill()
    timer = threading.Timer(limit, stop)
    timer.daemon = True
    timer.start()
    try:
        got = proc.stdout.readline()
    finally:
        timer.cancel()
    if got.endswith(b"\n"):
        return got
    if late.is_set():
        proc.wait()
        pytest.fail(f"the door wrote no line in {limit} seconds: {said()[-2000:]}")
    try:
        code = proc.wait(timeout=10)
    except subprocess.TimeoutExpired:
        code = "nothing: it closed its output and still runs"
    pytest.fail(f"the door ended with {code} before it answered, after {got[-200:]!r}: {said()[-2000:]}")


# --- the MCP door, as a client of it ---------------------------------------------------------------

class McpRefused(Exception):  # noqa: N818 -- the name says what the client got
    """An MCP client got a result that is marked as an error. The text is the text of the result."""


@contextlib.asynccontextmanager
async def mcp_client(server=None, **build):
    """An MCP client session on the server of the MCP door (`mcp.Client`), in this process. The
    session goes through the SDK's frames, so a test sees what a client sees. `build` are the
    arguments of `build_server` when the test hands in no server."""
    from mcp import Client

    from proximo.doors.mcp.server import build_server
    async with Client(build_server(**build) if server is None else server) as client:
        yield client


def on_wire(model):
    """A model of the SDK as the JSON object that the MCP wire carries (the names of the wire)."""
    return model.model_dump(mode="json", by_alias=True, exclude_none=True)


async def mcp_result(tool, arguments=None, *, server=None, **build):
    """One `tools/call` as a client gets it, as the JSON object of the wire: `content`, `isError`,
    and `structuredContent` for a call that ran."""
    async with mcp_client(server, **build) as client:
        return on_wire(await client.call_tool(tool, {} if arguments is None else arguments))


async def mcp_call(tool, arguments=None, *, server=None, **build):
    """One `tools/call` as a client gets it: the structured answer of a call that ran. A result that
    is marked as an error raises `McpRefused` with its text."""
    result = await mcp_result(tool, arguments, server=server, **build)
    if result["isError"]:
        raise McpRefused("\n".join(block["text"] for block in result["content"]))
    return result["structuredContent"]


async def mcp_tools(server=None, **build):
    """What `tools/list` answers: a list of JSON objects in the names of the MCP wire."""
    async with mcp_client(server, **build) as client:
        listed = await client.list_tools()
    return [on_wire(tool) for tool in listed.tools]


async def mcp_prompts(server=None, **build):
    """What `prompts/list` answers: a list of JSON objects in the names of the MCP wire."""
    async with mcp_client(server, **build) as client:
        listed = await client.list_prompts()
    return [on_wire(prompt) for prompt in listed.prompts]


async def mcp_prompt(name, arguments=None, *, server=None, **build):
    """The text of one prompt, as `prompts/get` answers it. A refusal (a JSON-RPC error) raises
    `McpRefused` with the message of the error; `code` is the code of the error."""
    from mcp.shared.exceptions import MCPError
    refused = None
    async with mcp_client(server, **build) as client:
        try:
            got = await client.get_prompt(name, arguments)
        except MCPError as e:
            refused = e
    if refused is not None:
        said = McpRefused(refused.error.message)
        said.code = refused.error.code
        raise said
    return on_wire(got)["messages"][0]["content"]["text"]


@pytest.fixture(autouse=True)
def _each_test_starts_as_the_stdio_door():
    """The door that a process serves is one value of the process (`principal.set_serving_door`), and a
    door sets it when it starts. A test that starts a door in this process leaves it set, so each test
    starts with the value of a new process."""
    try:
        from proximo.core import principal
    except ImportError:  # a job with no Proximo installed (requirements-drift) has no door
        return
    principal._door = None
