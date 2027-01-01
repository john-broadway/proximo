"""How a door starts and ends, and the rows that a door writes about itself.

Each of the five doors uses this module, and it needs no extra. It holds:

  - the row writer of a door (`recorder`): arrival, departure, a rejected call. Each row goes through the
    one ledger opener of the core.
  - what stops a door before it serves: a variable that Proximo does not read (`refuse_surfaces`). A network
    door also stops with no token (`require_token`), on any host. A door on 127.0.0.1 answers each process on
    the box and each web page that the operator opens.
  - what a door says before it serves: each remote that cannot be used (`say_unusable`).
  - how a network door starts (`main_of`). It reads the host, the port, the token file and the allowed hosts
    of the door (`read_door_settings`). It builds the application, records the reach grant (`reach.greet`),
    writes `door_start`, serves (`serve`), and writes `door_end`, also when the host stops the process. A token file
    that is set and cannot be read stops the door.

A network door module is its `DOOR`, its `build_app`, and a call to `main_of`. What checks a caller
is in `doors/perimeter.py`.
"""
from __future__ import annotations

import argparse
import logging
import os
import sys
import warnings
from collections.abc import Callable
from typing import Any

from proximo.core import ledger_open
from proximo.core.ledger import LedgerConfig, door_part
from proximo.core.principal import ledger_principal, set_serving_door
from proximo.doors import BANNER, version_line
from proximo.doors.sealed import SealedParser, say
from proximo.errors import ProximoError
from proximo.operator import settings
from proximo.secret_file import read_secret, refuse_exposed_secret

Recorder = Callable[..., None]


def recorder(prog: str) -> Recorder:
    """The door's row writer: `record(action, part=, outcome=, detail=)`, the shape
    that `record_rejection` and the start and the end of a door call. It is best effort: a box whose ledger
    cannot be written still refuses each mutation, because those rows are required. So a missing door row does
    not stop the door, but the writer says so on stderr."""
    def record(action: str, *, part: str, outcome: str = "ok", detail: dict | None = None,
               last: bool = False, session: str | None = None,
               site: str | None = None, remote: str | None = None) -> None:
        from proximo.core.ledger import BEST_EFFORT_WAIT_SECONDS, LedgerConfig
        from proximo.core.ledger_open import open_ledger
        try:
            # A row about one remote (arm, disarm) names it in the `site` and `remote` fields, as the
            # row of a call does.
            open_ledger(LedgerConfig.from_environment()).record(
                action, part=part, outcome=outcome, detail=detail or {},
                principal=ledger_principal(), last=last, session=session,
                site=site, remote=remote,
                wait=BEST_EFFORT_WAIT_SECONDS)
        except Exception as e:  # noqa: BLE001 -- reported, never raised: see the docstring
            print(f"{prog}: {action} not recorded ({type(e).__name__})", file=sys.stderr)
    return record


def record_rejection(record: Recorder, door: str, tool: str, reason: str) -> None:
    """Write the row of a call that a network door did not run.

    The caller already has its refusal, so a ledger that cannot be written only gives a warning."""
    try:
        record("call_rejected", part=door_part(door), outcome="rejected", detail={"reason": reason, "tool": tool})
    except Exception as e:  # noqa: BLE001 -- see the docstring
        warnings.warn(f"{door}: the rejected call is not recorded ({type(e).__name__})", stacklevel=2)


def refuse_surfaces(prog: str) -> bool:
    """Refuse to start a door when a switch that the core does not read is set. True means refused (rc 3).

    A box that expects a gate that does not exist must hear it, not get wider access.
    - `PROXIMO_SURFACES`: the core has six tools over all published paths, and no surfaces to pick.
    - `PROXIMO_SCOPE_PATH` and `PROXIMO_ARM_TTL`: the vendor sets scope and lifetime.
      `settings.retired_refusal` refuses them, and the engine also raises it for each call.
    - a ledger key file that the group or others can access (`ledger_open.refuse_exposed_key`)."""
    from proximo.vendor import api_tree  # noqa: PLC0415
    if (two := api_tree.two_packages()) is not None:
        print(f"{prog}: {two}", file=sys.stderr)
        return True
    if os.environ.get("PROXIMO_SURFACES", "").strip():
        print(f"{prog}: PROXIMO_SURFACES is set, and the core has no surfaces (six tools, every "
              "published path): unset it for this door", file=sys.stderr)
        return True
    retired = settings.retired_refusal()
    if retired is not None:
        print(f"{prog}: {retired.reason}", file=sys.stderr)
        return True
    try:
        ledger_open.refuse_exposed_key(LedgerConfig.from_environment())
    except RuntimeError as e:          # the key file is open to the group or to others: no call is served
        say(f"{prog}: {e}")
        return True
    return False


def say_unusable(prog: str) -> None:
    """Say each unusable remote of the sites file when a door that stays open starts.

    The door still starts, because each other remote works. The door itself says when it cannot read the
    sites file. The shell door does not call this: it runs one call, and the call says it."""
    from proximo.errors import ProximoError  # noqa: PLC0415
    from proximo.operator import sites  # noqa: PLC0415
    try:
        for said in sites.problems():
            print(f"{prog}: {said}", file=sys.stderr)
    except ProximoError:
        pass


def load_token_file(env_var: str) -> str | None:
    """Load an inbound bearer token from the file that *env_var* names. The token is read by its path only.

    Return None when the variable is unset. Raise `RuntimeError` when it is set but the file is missing,
    unreadable or empty. So a door never runs without the authentication that the operator asked for.
    """
    path = os.environ.get(env_var)
    if not path:
        return None
    refuse_exposed_secret(path, f"{env_var} bearer-token file")
    try:
        token = read_secret(path, f"{env_var} bearer-token file")
    except OSError as e:
        raise RuntimeError(f"{env_var}={path!r} could not be read: {e}") from e
    if not token:
        raise RuntimeError(f"{env_var}={path!r} is empty. The door does not serve with an empty token.")
    return token


def require_token(token: str | None, *, door: str, token_env: str) -> str:
    """Return the token of a network door, or raise `ValueError`: a network door does not start without one.

    The host does not change this: a door on 127.0.0.1 with no token answers each process on the box. Empty text
    or only spaces is not a token. Each door calls this before it binds (``main_of``) and again when it builds its
    application. The second call covers a caller that serves the application without ``main_of``.
    """
    if not isinstance(token, str) or not token.strip():
        raise ValueError(
            f"The Proximo {door} door does not start without a token, on any host. "
            f"Set {token_env} to a file that holds a bearer token."
        )
    return token


def read_door_settings(prefix: str, *, default_port: int,
                  default_host: str = "127.0.0.1") -> tuple[str, int, str | None, list[str] | None]:
    """Read the bind and authentication settings of a network door from its ``PROXIMO_<prefix>_*`` variables.

    Return ``(host, port, token, allowed_hosts)`` from ``_HOST``, ``_PORT``, ``_TOKEN_FILE`` (read by path,
    with :func:`load_token_file`) and ``_ALLOWED_HOSTS`` (comma-separated). An empty ``_ALLOWED_HOSTS`` gives
    None, and the door then uses :func:`default_allowed_hosts`. All doors use this one reader, so their parsing
    stays the same.
    """
    host = os.environ.get(f"PROXIMO_{prefix}_HOST", default_host)
    port = int(os.environ.get(f"PROXIMO_{prefix}_PORT", str(default_port)))
    token = load_token_file(f"PROXIMO_{prefix}_TOKEN_FILE")
    allowed = os.environ.get(f"PROXIMO_{prefix}_ALLOWED_HOSTS", "")
    allowed_hosts = [h.strip() for h in allowed.split(",") if h.strip()] or None
    return host, port, token, allowed_hosts


def url_authority(host: str) -> str:
    """*host* in the authority form of RFC 3986: a bare IPv6 address gets brackets.

    Without brackets, ``urlparse("http://::1:41241/").hostname`` returns None, and the default Host allowlist then
    has no name for the served host. A host that already has brackets stays as it is.
    """
    return f"[{host}]" if (":" in host and not host.startswith("[")) else host


def _stop(*_: object) -> None:
    raise SystemExit(0)


def _no_websocket_advice(rec: logging.LogRecord) -> bool:
    """Replace a warning of uvicorn that does not apply.

    With `ws="none"`, uvicorn answers an upgrade as plain HTTP and says to install a WebSocket library. No door
    serves a WebSocket, so the line says that."""
    if isinstance(rec.msg, str) and rec.msg.startswith("No supported WebSocket library detected"):
        rec.msg, rec.args = "This door serves no WebSocket; the request was answered as plain HTTP.", ()
    return True


def serve(app, host: str, port: int) -> None:
    """Run ``uvicorn.run``, so that a requested stop is an exit. Each network door serves through this.

    uvicorn catches SIGTERM, shuts down, and then raises the signal again under the handler that was installed
    before. Under the default handler, that kills the process before the ``finally`` of the caller, and a systemd
    stop (SIGTERM) then writes no ``door_end``. With this handler, the signal becomes ``SystemExit(0)``: the
    ``finally`` runs and the exit is clean.

    This function puts the previous handler back, so a caller in the same process (a test) is as it was. Call it
    from the main thread only, because ``signal.signal`` raises in another thread. Each door calls it from its
    console entry point.
    """
    import signal  # noqa: PLC0415

    import uvicorn  # noqa: PLC0415 -- only needed when actually serving

    from proximo.doors import logs  # noqa: PLC0415

    logs.start()        # before the first request: the access log would hold the path and query of a caller
    previous = signal.signal(signal.SIGTERM, _stop)
    errors = logging.getLogger("uvicorn.error")
    errors.addFilter(_no_websocket_advice)
    try:
        uvicorn.run(app, host=host, port=port, ws="none")     # no door serves a WebSocket, whose code logs the path
    finally:
        errors.removeFilter(_no_websocket_advice)
        signal.signal(signal.SIGTERM, previous)


def main_of(prog: str, door: str, *, prefix: str, default_port: int, token_env: str, help_: str,
            doc: str, extra_env: str, build: Callable[[str, str, list[str] | None], Any],
            argv: list[str] | None = None) -> int:
    """The `main` of a network door.

    1. Accept only `--help` and `--version`. Each other argument refuses (rc 3).
    2. Read the operator's env file (`operator.settings`).
    3. Set the door name before any row.
    4. Read `PROXIMO_{prefix}_HOST`, `_PORT`, `_TOKEN_FILE` and `_ALLOWED_HOSTS`.
    5. Refuse a door with no token before a socket exists.
    6. Build the application with `build(url, token, allowed_hosts)` and serve it.

    The `door_start` and `door_end` rows go to the ledger of the core. The second is in a `finally`, so a stop
    still writes a row. A missing extra gives the one-line hint `help_`, never a traceback."""
    ap = SealedParser(
        prog=prog, description=doc.split("\n")[0],
        epilog=f"configured by env: PROXIMO_{prefix}_HOST (127.0.0.1), _PORT ({default_port}), "
               f"_TOKEN_FILE (required), _ALLOWED_HOSTS{extra_env}\n\n" + BANNER,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version=version_line(prog))
    try:
        ap.parse(argv)
    except SystemExit as e:
        return 0 if e.code == 0 else 3
    settings.load(prog=prog)   # read the operator's file before the first env read. The process env wins.
    set_serving_door(door)
    record = recorder(prog)
    if refuse_surfaces(prog):
        return 3
    say_unusable(prog)
    try:
        import uvicorn  # noqa: F401 -- import here, so that a missing extra gives the hint and no traceback

        host, port, token, allowed = read_door_settings(prefix, default_port=default_port)
        token = require_token(token, door=door.upper(), token_env=token_env)
        app = build(f"http://{url_authority(host)}:{port}/", token, allowed)
    except ImportError:
        print(f"{prog}: {help_}", file=sys.stderr)
        return 3
    except (ProximoError, ValueError, RuntimeError) as e:
        say(f"{prog}: {e}")       # the error can quote a value of the environment
        return 3
    from proximo.estate import reach  # noqa: PLC0415
    if not reach.greet(prog, door):   # a changed grant goes on the ledger first; a lane is open and no row: no start
        return 3
    print(BANNER, file=sys.stderr)
    record("door_start", part=door_part(door), detail={"door": door})
    try:
        serve(app, host=host, port=port)   # a systemd stop is an exit, so the finally writes door_end
    finally:
        record("door_end", part=door_part(door), detail={"door": door})
    return 0
