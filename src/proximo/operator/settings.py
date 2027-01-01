"""The settings file of the operator, read once when a door starts.

A daemon gets `proximo.env` from the `EnvironmentFile` of systemd. A stdio door sees only the inline
`env` block of the MCP client, and a shell door sees the shell. The documented place for the
`PROXIMO_*` settings of an operator is `~/.config/proximo/proximo.env` (`PROXIMO_ENV_FILE` names
another file). So each door reads the file. The file can set a gate (`PROXIMO_FORBID`, an arm
source, the path of the ledger). A door that skips the file never sees that gate, but the operator
believes that it holds. That is dangerous. The rules of the read:

- Take only `PROXIMO_*` keys, never PATH or a loader variable. The file configures Proximo, not the process.
- Take only the keys that the process environment does not hold. The real or inline environment wins,
  so a deployment with inline settings does not change.
- Name a key on stderr as `SHADOWED` when the environment holds a different value. Name the key,
  never the value. An edit of that line in the file has no effect.
- Compare an allowlist (`PROXIMO_CT_ALLOWLIST`, `PROXIMO_AGENT_ALLOWLIST`) as the grant that the core
  parses. A new order or new spacing of the same ids is not a difference. `source` tells a refusal of
  an allowlist which store gave the value.
- Ignore a missing file without a message. Print one line on stderr for a file that cannot be read.

The module also holds the old names of the variables and their refusal (`retired_refusal`). A set old
name stops each door at its start and refuses each call. The ledger refuses its own old names with the
same list (`RENAMED_ENV`).

Stdlib only.
"""
from __future__ import annotations

import os
import re
import sys

from proximo.errors import Refusal

DEFAULT_PATH = "~/.config/proximo/proximo.env"
#: The path of the ledger when PROXIMO_LEDGER_LOG is unset. The file name stays `audit.log`, so a host
#: that has a ledger with that name keeps it. The memory and the store are beside the ledger.
LEDGER_DEFAULT = os.path.expanduser("~/.local/state/proximo/audit.log")
MEMORY_FILE = "memory.db"


def memory_path(ledger_path: str) -> str:
    """`PROXIMO_MEMORY_PATH`, else `memory.db` beside the ledger."""
    return os.environ.get("PROXIMO_MEMORY_PATH", "").strip() or os.path.join(os.path.dirname(ledger_path) or ".",
                                                                              MEMORY_FILE)


def store_directory(ledger_path: str) -> str:
    """`PROXIMO_STORE_DIR`, else the folder `store` beside the ledger."""
    return os.environ.get("PROXIMO_STORE_DIR") or os.path.join(os.path.dirname(ledger_path) or ".", "store")
PATH_ENV = "PROXIMO_ENV_FILE"


def parse(lines: list[str]) -> dict[str, str]:
    """Read the `PROXIMO_` keys from `KEY=value` lines.
    Skip comments and blank lines. Strip `export` and a matching pair of quotes around a value."""
    out: dict[str, str] = {}
    for raw in lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export "):].lstrip()
        if "=" not in line:
            continue
        key, _, val = line.partition("=")
        key, val = key.strip(), val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ("'", '"'):
            val = val[1:-1]
        if key.startswith("PROXIMO_"):
            out[key] = val
    return out


# ---- The readers of the value of a variable ----

TRUTHY = frozenset({"1", "true", "yes", "on"})

def is_set(name: str) -> bool:
    value = os.environ.get(name)
    return bool(value and value.strip())

def is_true(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in TRUTHY

def parse_int(value: object) -> tuple[int | None, bool]:
    if value is None:
        return None, False
    if isinstance(value, bool):
        return None, True
    if isinstance(value, int):
        return value, False
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None, False
        try:
            return int(s), False
        except ValueError:
            return None, True
    return None, True

#: The window of the rate gate, in seconds, when PROXIMO_RATE_WINDOW is unset.
RATE_WINDOW_DEFAULT = 60

#: The two allowlist variables. The opt-in gates (core/gates.py) read them; `differs` compares them as grants.
AGENT_ALLOWLIST_ENV = "PROXIMO_AGENT_ALLOWLIST"
SHELL_ALLOWLIST_ENV = "PROXIMO_CT_ALLOWLIST"

def parse_allowlist(value: object) -> tuple[frozenset[str], bool, bool]:
    """Read an allowlist as `(vmids, allow_all, garbled)`.

    - None or an empty string gives the empty set, which denies all. This fails closed.
      In `forbid`, an empty value does nothing.
    - `*` gives `allow_all`.
    - A value that is not a string or a list of strings is `garbled`, which also denies all.

    The function strips each entry and drops a blank one."""
    if value is None:
        return frozenset(), False, False
    if isinstance(value, str):
        items = value.split(",")
    elif isinstance(value, list) and all(isinstance(i, str) for i in value):
        items = value
    else:
        return frozenset(), False, True
    cleaned = frozenset(s.strip() for s in items if s.strip())
    if "*" in cleaned:
        return frozenset(), True, False
    return cleaned, False, False


def _fresh_state() -> dict[str, set[str]]:
    return {"loaded": set(), "shadowed": set(), "same": set()}


# What the last `load` saw, for each key: loaded from the file, shadowed by a different value, or the
# same in both. It holds keys only, never a value or a path. A refusal reads it through `source` to say
# where an allowlist came from.
_STATE: dict[str, set[str]] = _fresh_state()


def _allowlist_keys() -> frozenset[str]:
    return frozenset({SHELL_ALLOWLIST_ENV, AGENT_ALLOWLIST_ENV})


def differs(key: str, env_value: str, file_value: str) -> bool:
    """Whether the environment and the file give `key` a different value.

    For an allowlist, compare the grants that `parse_allowlist` reads, as the core does. The same ids
    in another order, or with other spacing, are the same grant. To call that shadowed makes the
    operator look for a change that does not exist. Compare every other key as text."""
    if key in _allowlist_keys():
        return parse_allowlist(env_value) != parse_allowlist(file_value)
    return env_value != file_value


def source(key: str) -> str:
    """Say where the value of `key` came from, as of the last `load`.

    The operator can act on the words. They hold no path and no value. An edit needs a restart,
    because a door reads the value at start."""
    if key in _STATE["loaded"]:
        where = "the env file"
    elif key in _STATE["shadowed"]:
        where = ("the process environment; the copy in the env file is hidden (it holds a different "
                 "grant) and is never read")
    elif key in _STATE["same"]:
        where = "the process environment (the env file holds the same grant)"
    elif key in os.environ:
        where = "the process environment"
    else:
        where = "nowhere: it is unset, so the allowlist is empty (deny-all)"
    return where


def load(*, announce: bool = True, prog: str = "proximo") -> tuple[list[str], list[str]]:
    """Load the keys of the file into `os.environ`, but not the keys that it holds already.

    Return `(loaded, shadowed)`. `shadowed` names the keys that the environment holds with a different
    value. `announce=False` prints no list of keys, for a verb with a fixed stderr, such as `mint`."""
    path = os.environ.get(PATH_ENV) or os.path.expanduser(DEFAULT_PATH)
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()
    except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
        return [], []
    except OSError as e:
        print(f"{prog}: could not read env file {path!r}: {e}", file=sys.stderr)
        return [], []
    loaded: list[str] = []
    shadowed: list[str] = []
    _STATE.update(_fresh_state())
    for key, val in parse(lines).items():
        if key in os.environ:
            if differs(key, os.environ[key], val):
                shadowed.append(key)
                _STATE["shadowed"].add(key)
            else:
                _STATE["same"].add(key)
            continue
        os.environ[key] = val
        loaded.append(key)
        _STATE["loaded"].add(key)
    if announce and loaded:
        print(f"{prog}: loaded {len(loaded)} setting(s) from {path}: {', '.join(sorted(loaded))}", file=sys.stderr)
    if announce and shadowed:
        print(f"{prog}: {len(shadowed)} key(s) in {path} hidden by the process environment and not applied: "
              f"{', '.join(sorted(shadowed))}. The process environment wins; edit that, then restart.",
              file=sys.stderr)
    return loaded, shadowed


#: Three variables that name a cap on answers. Proximo does not read them: every answer is whole.
#: Each door says a set one when it starts, and doctor flags it.
CAPS = ("PROXIMO_RAW_MAX_BYTES", "PROXIMO_RAW_MAX_TOKENS", "PROXIMO_EXIT_MAX_BYTES")


#: Each other variable of an older release that Proximo does not read, with what is so now. None was a gate:
#: a gate that is gone is in `RETIRED_ENV`, and a set one is refused.
NOT_READ = {
    "PROXIMO_REACH_PRIVILEGE": "the doctor does not ask Proxmox for the rights of the token on a container",
    "PROXIMO_LEXICAL": "proximo_find reads each word as it is said",
}
#: The start of the doctor's flag for each of them. It is advice (`doctor._ADVISORY`), as what the variable set was.
NOT_READ_ADVISORY = tuple(f"{name} is set and is not read" for name in NOT_READ)


def not_read_said() -> list[str]:
    """One sentence for each variable that is set and that Proximo does not read."""
    said = {**dict.fromkeys(CAPS, "every answer is whole"), **NOT_READ}
    return [f"{name} is set and is not read: {why}" for name, why in said.items() if os.environ.get(name, "").strip()]


def say_not_read() -> None:
    """Say each variable that is set and not read, one time on stderr, when a door starts."""
    for line in not_read_said():
        print(f"proximo: {line}", file=sys.stderr)


#: Each old name of a ledger variable, with `AUDIT` in it, and its name with `LEDGER`. An old name that
#: is set is refused and never ignored. If Proximo ignores `PROXIMO_AUDIT_LOG`, it starts a second
#: ledger at the default path. If it ignores a pin or an anchor, the check of the chain tests less than
#: the operator set.
RENAMED_ENV = {f"PROXIMO_AUDIT_{name}": f"PROXIMO_LEDGER_{name}" for name in (
    "LOG", "KEY_PATH", "EXPECTED_HEAD", "ANCHOR_SINK", "ANCHOR_FILE_PATH", "ANCHOR_INTERVAL",
    "ANCHOR_REARM")}


def renamed_said(renamed: dict[str, str]) -> str | None:
    """The sentence for the first old name of `renamed` that is set, or None. The value is not said."""
    for old, new in renamed.items():
        if os.environ.get(old, "").strip():
            return (f"{old} is set, and Proximo does not read it: the name is {new}. "
                    f"Set {new} to the same value, and unset {old}.")
    return None


# ---- The old names of the variables ---------------------------------------------------------------

#: Old variables that the core does not read, each with what to do instead. Proxmox keeps the scope and
#: the lease on the server, where no client bug can widen them. The ACL of a token on a guest path or a
#: pool is the scope, and the `expire` of the token is the lease. Proximo refuses when one is set: a
#: gate that silently stops reading its setting widens what an agent can touch, and leaves no trace.
RETIRED_ENV = {
    "PROXIMO_SCOPE_PATH": "scope the token at Proxmox instead: an ACL on the guest's path or a pool",
    "PROXIMO_ARM_TTL": "set the write token's own `expire` at Proxmox instead",
    "PROXIMO_AUDIT_KEYED": "the PROVE ledger is keyed, always; an unkeyed log is sealed and archived "
                           "on the first write through the door",
    "PROXIMO_CALLER_KEYS_DIR": "Proximo reads no caller badge: give each program a door of its own, with its own token "
                               "and its own PROXIMO_PRINCIPAL",
    "PROXIMO_A2A_SIGNING_KEY_FILE": "the A2A card has no signature: a client trusts the card by the TLS certificate "
                                    "of the host that serves it",
    **{f"PROXIMO_{word}_ANCHOR_{field}": "the head of the ledger goes to a file, not to a URL: set "
                                         "PROXIMO_LEDGER_ANCHOR_SINK=file and PROXIMO_LEDGER_ANCHOR_FILE_PATH"
       for word in ("LEDGER", "AUDIT") for field in ("URL", "TOKEN_PATH", "CA_BUNDLE")},
}
_KEYED_OFF = frozenset({"off", "0", "false", "no"})

#: Each old variable for one field of a remote, and that field. No variable configures a
#: remote: each is one table of the sites file (`proximo.operator.sites`). A set one is refused
#: and never ignored. An operator who sets an arm source, a certificate pin or a base URL there expects
#: it to apply.
RETIRED_REMOTE_ENV = {
    "PROXIMO_API_BASE_URL": "base_url", "PROXIMO_TOKEN_PATH": "token_path", "PROXIMO_USERNAME": "username",
    "PROXIMO_VERIFY_TLS": "verify_tls", "PROXIMO_CA_BUNDLE": "ca_bundle", "PROXIMO_FINGERPRINT": "fingerprint",
    "PROXIMO_TLS_STRICT": "tls_strict", "PROXIMO_ARM_SOURCE": "arm_source",
    "PROXIMO_READONLY_SOURCE": "readonly_source", "PROXIMO_SSH_TARGET": "nodes", "PROXIMO_NODE": "default_node",
}
#: A variable with one of these prefixes names a field of the PBS, PMG or PDM remote.
RETIRED_REMOTE_PREFIXES = ("PROXIMO_PBS_", "PROXIMO_PMG_", "PROXIMO_PDM_")
SITES_ENV = "PROXIMO_SITES"
#: Each old name of a REST door variable, with `HTTP` in it, and its name with `REST`. Three doors use
#: HTTP, so the name says which door. An old name that is set is refused. An ignored token file or list
#: of hosts starts the door with less than the operator set.
RENAMED_REST_ENV = {f"PROXIMO_HTTP_{name}": f"PROXIMO_REST_{name}"
                    for name in ("HOST", "PORT", "TOKEN_FILE", "ALLOWED_HOSTS")}


def retired_remote_field(env: str) -> str | None:
    """The field of a remote that the old variable `env` names, or None for any other variable."""
    if env in RETIRED_REMOTE_ENV:
        return RETIRED_REMOTE_ENV[env]
    for prefix in RETIRED_REMOTE_PREFIXES:
        if env.startswith(prefix) and len(env) > len(prefix):
            return env.removeprefix(prefix).lower()
    return None


def retired_refusal() -> Refusal | None:
    """The refusal for the first variable that is set with an old name, or None. A door does not start
    with one, and the engine refuses each call with one."""
    for env, instead in RETIRED_ENV.items():
        value = os.environ.get(env, "").strip()
        # `PROXIMO_ARM_TTL=0` or below means "off": the operator expects no gate, so none is lost.
        if env == "PROXIMO_ARM_TTL" and re.fullmatch(r"-?[0-9]+", value) and int(value) <= 0:
            continue
        # `PROXIMO_AUDIT_KEYED=true` asks for what the core always does: nothing is lost.
        if env == "PROXIMO_AUDIT_KEYED" and value.lower() not in _KEYED_OFF:
            continue
        if value:
            return Refusal("config", f"{env} is set, and the core does not read it: {instead}. "
                                     f"Unset it to proceed.", {"env": env})
    renamed = renamed_said({**RENAMED_ENV, **RENAMED_REST_ENV})
    if renamed is not None:
        return Refusal("config", renamed, {"env": renamed.split(" ", 1)[0]})
    for env in sorted(os.environ):
        if not os.environ[env].strip():
            continue
        if env == "PROXIMO_TARGETS":
            return Refusal("config", f"{env} is set, and Proximo does not read it: {SITES_ENV} names the sites "
                                     "file, with one table for each remote. Unset it to proceed.", {"env": env})
        field = retired_remote_field(env)
        if field is not None:
            return Refusal("config", f"{env} is set, and Proximo does not read it: a remote is a table "
                                     f"of the sites file ({SITES_ENV}), and this is its field `{field}`. "
                                     "Unset it to proceed.", {"env": env})
    return None


# ---- The files that Proximo holds ---------------------------------------------------------------

class Unproven(Exception):
    """The list of the files that Proximo holds cannot be read. `name` says what could not be read."""

    def __init__(self, name: str) -> None:
        super().__init__(name)
        self.name = name


