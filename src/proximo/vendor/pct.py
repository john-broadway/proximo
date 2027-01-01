"""The wire of a command in a container: `pct exec` over ssh, with the same call shape as the HTTP client.

Proxmox publishes no REST path to run a command inside a container. `records/shell.toml` authors these calls as
rows of the one JSON file. `govern` and the pillars treat them as any other row, and only the wire differs.
`ShellClient.call(method, path, params)` answers the call that `engine.execute` makes of each client.

The module:

- runs ssh with no prompt (`BatchMode`, `ConnectTimeout`), so a password prompt cannot hang a call;
- checks first that the host it reached is the `{node}` of the path. Else a command can run in a production
  container while each API read shows a lab. A different host exits SPLIT_EXIT before `pct` runs, and the module
  refuses the call and names both hosts;
- has no default host: the SSH destination of a node comes from `nodes` of its remote, else it refuses;
- returns both output streams whole, beside the return code. The engine fences them when the fence is on.
"""
from __future__ import annotations

import errno
import json
import os
import re
import secrets
import shlex
import subprocess
from typing import Any

from proximo.errors import NOT_SENT, ProximoError

TIMEOUT = 60
# The operator sets the wait of one shell call: whole seconds from 1 to MAX_TIMEOUT, as the limit of a task wait.
TIMEOUT_ENV = "PROXIMO_SHELL_TIMEOUT"
MAX_TIMEOUT = 600
_SECONDS = re.compile(r"[0-9]{1,4}\Z", re.ASCII)
SPLIT_EXIT = 254                        # from Proximo: the host is not the node of the path, so nothing ran
SSH_EXIT = 255                          # the failure of ssh itself; after the ran marker, the command can give it too
SSH_OPTS = ("-o", "BatchMode=yes", "-o", "ConnectTimeout=10")
# An ssh destination is never an option: ssh would read a leading `-` as `-oProxyCommand=...`.
_DESTINATION = re.compile(r"[A-Za-z0-9][A-Za-z0-9._@-]*\Z")
_NODE_PATTERN = r"[A-Za-z0-9][A-Za-z0-9.-]*"
_NODE = re.compile(_NODE_PATTERN + r"\Z")
_PATH = re.compile(r"/nodes/(?P<node>" + _NODE_PATTERN
                   + r")(?:/lxc/(?P<vmid>[0-9]+))?/(?P<op>exec|psql|logs|probe)\Z")   # ASCII digits, as pct reads
_HOST_OPS = frozenset({"probe"})         # the host lane runs only its fixed battery
_UNIT = re.compile(r"[A-Za-z0-9@_:.][A-Za-z0-9@_:.-]*\Z")
MAX_LINES = 1000
# The battery of DIAGNOSE inside a container. The argv is fixed here and a caller names a key, never argv, so
# the probe row cannot express a mutation.
PROBES: dict[str, tuple[str, ...]] = {
    "failed_units": ("systemctl", "--failed", "--no-legend", "--no-pager"),
    "disk": ("df", "-h"),
    "recent_errors": ("journalctl", "-p", "err", "-n", "40", "--no-pager"),
    "memory": ("free", "-m"),
    "listening": ("ss", "-tlnp"),
}
# The battery of the host (the node shell lane). No row runs a free argv on the host, on purpose, so no door can
# change the host this way.
NODE_PROBES: dict[str, tuple[str, ...]] = {
    "failed_units": ("systemctl", "--failed", "--no-legend", "--no-pager"),
    "pve_services": ("systemctl", "list-units", "--no-legend", "--no-pager",
                     "pveproxy.service", "pvedaemon.service", "pve-cluster.service",
                     "pvestatd.service", "pvescheduler.service"),
    "recent_errors": ("journalctl", "-p", "err", "-n", "40", "--no-pager"),
    "disk": ("df", "-h"),
    "memory": ("free", "-m"),
    "versions": ("pveversion", "-v"),
    "cluster": ("pvecm", "status"),
}


def _run(argv: list[str], timeout: int) -> tuple[int, str, str]:
    """Start a process. This is the one place in the module that does, so a test can record each start here.

    argv is a list, so no local shell parses it."""
    done = subprocess.run(argv, capture_output=True, text=True, errors="replace", timeout=timeout, check=False)  # noqa: S603 a list argv, no shell; the script for the host is shlex-quoted
    return done.returncode, done.stdout, done.stderr


def valid_destination(value: str) -> bool:
    """True for a plain OpenSSH destination, which is not an option or a shell fragment."""
    return _DESTINATION.fullmatch(value) is not None


def valid_node(value: str) -> bool:
    """True for a node name that the grammar of a concrete shell path accepts."""
    return _NODE.fullmatch(value) is not None


def resolve_destination(config: Any, path: str | None = None) -> str:
    """The SSH destination of a shell path on the remote `config`. The function builds and connects nothing.

    `nodes` of the remote gives the destination for the node of the path. There is no default destination.
    The function refuses a node that `nodes` does not have."""
    where = f"remote {getattr(config, 'site', None)}/{getattr(config, 'name', None)}"
    match = _match(path or "")
    if match is None:
        raise ProximoError(f"{where}: a shell path must be concrete and must name a PVE node")
    node = match["node"]
    nodes = dict(getattr(config, "nodes", ()))
    if node not in nodes:
        raise ProximoError(f"{where} has no SSH destination for node {node!r}; add the node under `nodes` "
                           "of the remote in the sites file")
    destination = nodes[node]
    if not valid_destination(destination):
        # A caller can build a Remote with no check of `nodes`, so check again here.
        raise ProximoError(f"{where} has an unsafe SSH destination for node {node!r}")
    return destination


def timeout() -> int:
    """The wait that `PROXIMO_SHELL_TIMEOUT` gives, or TIMEOUT when it is unset or empty.

    For any other value than whole seconds from 1 to MAX_TIMEOUT, each shell call refuses. Proximo does not
    guess the wait that the operator meant, and does not repeat the value."""
    raw = os.environ.get(TIMEOUT_ENV, "").strip()
    if not raw:
        return TIMEOUT
    if not _SECONDS.match(raw) or not 1 <= int(raw) <= MAX_TIMEOUT:
        raise ProximoError(f"{TIMEOUT_ENV} must be whole seconds from 1 to {MAX_TIMEOUT}; "
                           "refused before anything dials")
    return int(raw)


def timeout_report() -> tuple[int | None, list[str]]:
    """For `doctor`: the wait and no flag, or None and one flag sentence, which never holds the value."""
    try:
        return timeout(), []
    except ProximoError:
        return None, [f"the shell timeout is garbled: {TIMEOUT_ENV} is not whole seconds from 1 to "
                      f"{MAX_TIMEOUT}, so every shell call refuses"]


def client(config: Any, *, path: str | None = None) -> ShellClient:
    """The SSH client for this concrete path on the remote `config`, with the wait of the operator."""
    return ShellClient(resolve_destination(config, path), timeout())


def _match(path: str) -> re.Match | None:
    m = _PATH.match(path or "")
    return m if m is not None and (m["vmid"] is not None or m["op"] in _HOST_OPS) else None


def dialable(path: str) -> bool:
    """True when this wire can dial a concrete path. The load of the table asks this for each row."""
    return _match(path) is not None


def lane_of(path: str) -> str:
    """The opt-in lane of a shell row, from its path: "shell" in a container, "node" on the host."""
    return "shell" if "/lxc/" in path else "node"


def argv_for(op: str, params: dict[str, Any], host: bool = False) -> list[str]:
    """The argv of the command inside the container, or on the node itself when `host` is true."""
    if op == "exec":
        cmd = params.get("command")
        if isinstance(cmd, str):              # the shell door gives k=v: a JSON array in a string is also an argv
            try:
                cmd = json.loads(cmd)
            except ValueError:
                cmd = None
        if not isinstance(cmd, list) or not cmd or not all(isinstance(a, str) for a in cmd):
            raise ProximoError("exec: `command` is an argv list of strings, not a shell string")
        return list(cmd)
    if op == "psql":
        sql, db = params.get("sql"), params.get("db", "postgres")
        if not isinstance(sql, str) or not sql.strip():
            raise ProximoError("psql: `sql` is required")
        if not isinstance(db, str) or not db:
            raise ProximoError("psql: `db` must be a database name")
        inner = f"psql -d {shlex.quote(db)} -v ON_ERROR_STOP=1 -c {shlex.quote(sql)}"
        return ["su", "postgres", "-c", inner]
    if op == "logs":
        unit, lines = params.get("unit"), params.get("lines", 50)
        if not isinstance(unit, str) or not _UNIT.match(unit):
            raise ProximoError("logs: `unit` must be a systemd unit name (letters, digits, @ _ : . -, "
                               "not starting with -)")
        if isinstance(lines, bool) or not isinstance(lines, int) or not 1 <= lines <= MAX_LINES:
            raise ProximoError(f"logs: `lines` must be a whole number from 1 to {MAX_LINES}")
        return ["journalctl", "-u", unit, "-n", str(lines), "--no-pager"]
    if op == "probe":
        fixed = NODE_PROBES if host else PROBES
        key = params.get("probe")
        if not isinstance(key, str) or key not in fixed:
            raise ProximoError(f"probe: `probe` is one of the fixed battery: {', '.join(fixed)}")
        return list(fixed[key])
    raise ProximoError(f"{op!r} is not a container shell operation")


def _nothing_ran(said: str) -> ProximoError:
    """An error of the lane that started nothing, with the mark `NOT_SENT` of a call that was never sent.

    Its row in the ledger thus says `never-sent`, and `doctor` does not list it as a call that can have run."""
    exc = ProximoError(said)
    vars(exc)[NOT_SENT] = True
    return exc


class ShellClient:
    """`call(method, path, params)` over ssh. `path` is the concrete path that `govern` judged."""

    def __init__(self, destination: str, timeout: int = TIMEOUT) -> None:
        self.destination, self.timeout = destination, timeout

    def host_script(self, node: str, vmid: str | None, argv: list[str], split: str, ran: str) -> str:
        """The script that the host runs. Two markers, new for each call, let no container process fake the outcome.

        `pct exec` passes through the exit code of the command in the container. Code 254 or 255 alone thus
        cannot show if the guard refused, ssh failed, or the command gave that code. A process in the container
        cannot see the command line of the host, so it cannot print a marker that it never saw. With no `vmid`,
        the host runs the argv itself after the same guard (the node shell lane)."""
        run = f"pct exec {vmid} -- {shlex.join(argv)}" if vmid is not None else shlex.join(argv)
        return (f'test "$(hostname)" = {shlex.quote(node)} || {{ echo "proximo-split-{split} $(hostname)" >&2; '
                f"exit {SPLIT_EXIT}; }}; echo proximo-ran-{ran} >&2; exec {run}")

    def call(self, method: str, path: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        try:        # an error before ssh starts is a refusal of any class: nothing was sent
            m = _match(path)
            if m is None:
                raise ProximoError(f"{method} {path} is not a shell path")
            node, vmid, op = m["node"], m["vmid"], m["op"]
            where = f"container {vmid}" if vmid is not None else f"node {node}"
            split, ran = secrets.token_hex(16), secrets.token_hex(16)
            host_script = self.host_script(node, vmid, argv_for(op, dict(params or {}), host=vmid is None), split, ran)
        except ProximoError as refusal:
            vars(refusal)[NOT_SENT] = True
            raise
        try:
            rc, out, err = _run(["ssh", *SSH_OPTS, self.destination, host_script], self.timeout)
        except subprocess.TimeoutExpired:
            raise ProximoError(f"no answer from {self.destination} within {self.timeout}s; the command on "
                               f"{where} may still be running") from None
        except (OSError, ValueError) as exc:
            # The start of the process raises these (no ssh, no permission, a NUL in argv, argv too long). Thus
            # ssh did not start and nothing ran. Any other OSError comes after ssh started (communicate).
            if isinstance(exc, (FileNotFoundError, PermissionError, ValueError)) or exc.errno == errno.E2BIG:
                raise _nothing_ran(f"ssh to {self.destination} could not be started ({type(exc).__name__}); "
                                   f"nothing ran on {where}") from None
            raise ProximoError(f"the ssh session to {self.destination} failed after it started ({type(exc).__name__}); "
                               f"the command on {where} may have run, outcome unknown") from None
        mark = f"proximo-ran-{ran}\n"
        if mark in err:     # the guard passed and pct started, so rc comes from the command
            # Before the marker: lines of ssh or the host (a known_hosts notice, an rc file).
            # After it: the stderr of the command. Only the marker of this call splits them.
            err = err.split(mark, 1)[1]
        elif rc == SPLIT_EXIT and f"proximo-split-{split} " in err:
            host = err.split(f"proximo-split-{split} ", 1)[1].split("\n", 1)[0].strip()[:64]
            raise _nothing_ran(f"the ssh target {self.destination} answers as {host!r}, not node {node}; "
                               f"nothing ran")
        else:
            # A missing marker proves nothing: a pty puts it into stdout, and a link that drops after the start of
            # the command loses it. The stderr of ssh names hosts, keys and paths, so the error drops it.
            raise ProximoError(f"ssh to {self.destination} ended (exit {rc}) with no sign that the command on {where} "
                               f"started; whether it ran is not known")
        result: dict[str, Any] = {"returncode": rc, "stdout": out, "stderr": err}
        if rc == SSH_EXIT:   # after the ran marker: the command gave 255, or ssh lost the link during the run
            result["exit_ambiguous"] = ("255 is also ssh's own exit: the command started, and either it "
                                        "exited 255 or the connection dropped before it finished")
        return result

