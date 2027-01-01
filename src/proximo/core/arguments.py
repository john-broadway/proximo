"""The arguments of a call: bind them to the path, coerce them to the published types, check them,
and say each refusal.

- `bind` reads the values of the path.
- `fill` puts values into a template.
- `coerce_args` changes text into the type that Proxmox publishes.
- `check_args` refuses a name that the path does not publish.
- `published_name` gives the name that Proxmox publishes for an argument.

Proxmox checks the values: it answers the call for a value that it does not accept or a required argument that
is absent.
"""
from __future__ import annotations

import json
import re
from collections.abc import Mapping
from typing import Any
from urllib.parse import unquote

from proximo import echo
from proximo.core import (
    ledger_row,
    path_check,
)
from proximo.core.row import Row
from proximo.errors import ProximoError
from proximo.vendor import pct, wire

TRUE_WORDS = frozenset({"1", "true", "yes", "y", "on", "t"})     # the boolean spellings that coerce_args reads


FALSE_WORDS = frozenset({"0", "false", "no", "n", "off", "f", ""})


def bool_word(value: str) -> bool | None:
    """A boolean argument written as a string: True, False, or None for a spelling that is not a boolean."""
    lowered = value.strip().lower()
    return True if lowered in TRUE_WORDS else False if lowered in FALSE_WORDS else None


def _given(row: Row, name: str, args: Mapping[str, Any]) -> bool | None:
    """Whether the call gives `name` as the vendor reads it: True, False, or None if Proximo cannot tell before
    the request (a boolean of 2, a list, a string that is not a boolean). The plan asks this about the raw
    arguments and the receipt about the coerced ones. `coerce_args` reads a boolean string with `bool_word` and
    does not change other values here, so the two answers agree."""
    value = args.get(name)
    if value is None:
        return False
    published = published_name(row, name)
    if (row.params[published].get("type") if published else None) != "boolean":
        return not (isinstance(value, str) and not value.strip())    # a value is given unless blank
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return bool_word(value)
    if type(value) is int:                       # 1.0 is not certain: the boolean of the vendor refuses it
        return True if value == 1 else False if value == 0 else None
    return None


def placeholders(path: str) -> tuple[str, ...]:
    """The `{name}` segments of a published path, in order."""
    return tuple(seg[1:-1] for seg in path.split("/") if seg.startswith("{") and seg.endswith("}"))


def fill(template: str, values: Mapping[str, Any]) -> str:
    """`template` with each `{name}` filled (the `state`, `net` or `task_status` of a row). It refuses a
    placeholder with no value and never sends it as a literal."""
    out = re.sub(r"\{([^}]+)\}", lambda m: str(values[m.group(1)]) if m.group(1) in values else m.group(0), template)
    if placeholders(out):
        raise ProximoError(f"{template} needs values for {', '.join(placeholders(out))}")
    return out


#: The name of the source of a default node in an answer: the field `default_node` of the remote.
NODE_FROM = "default_node"


_NODE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*\Z")


def default_node(row: Row, path: str | None, args: Mapping[str, Any],
                 config: wire.Remote) -> tuple[str | None, str | None]:
    """(the path with `{node}` filled from the `default_node` of the remote, the node used or None).

    A caller who left the node out sends the published `{node}` segment. It fills only that segment, and only
    where it starts the path (`/nodes/{node}/...`). On `/cluster/config/nodes/{node}` the segment names the node
    to add or remove, so it stays. Only a pve remote has a default node: PBS, PMG and PDM name their nodes
    in other ways. It fills nothing if the caller gives `node` in `args` or the remote has no
    `default_node`. Plan and call run this first, so the consent id and the ledger row are for the path that
    runs."""
    node = getattr(config, "default_node", None) or ""
    if (not node.strip() or path is None or row.product != "pve"
            or not row.path.startswith("/nodes/{node}") or "node" in args):
        return path, None
    segs, want = path.split("/"), row.path.split("/")
    if len(segs) != len(want) or "{node}" not in segs:
        return path, None
    if not _NODE_NAME.match(node):
        raise ProximoError(f"`default_node` is not a node name ({len(node)} characters): letters, digits, "
                           "'.', '_' and '-', and the first is a letter or a digit")
    return "/".join(node if g == "{node}" and w == "{node}" else g for g, w in zip(segs, want, strict=True)), node


def _fenced(name: str, value: Any, token: Any) -> bool:
    """A keyword of `execute` that only the engine can set. None is off, and the sentinel of the engine is on.
    It refuses each other value, `True` too, because anyone can write a flag but not the sentinel."""
    if value is None:
        return False
    if value is token:
        return True
    raise ProximoError(f"{name} is not a flag a caller can pass; it is the engine's own")


def _default_node_receipted(row: Row, path: str | None, args: Mapping[str, Any], config: wire.Remote,
                            ledger_config: Any, ran_on: ledger_row.RanOn) -> tuple[str | None, str | None]:
    """`default_node`, with a ledger row for a refusal, as for each other refusal (`needs=config`)."""
    try:
        return default_node(row, path, args, config)
    except ProximoError as exc:
        ledger_row.write(ledger_config, "refuse", row, outcome="refused",
                detail={"reason": str(exc), "needs": "config"}, called=path_check.canonical(path) if path else None,
                ran_on=ran_on)
        raise


def _given_twice(row: Row, bound: dict[str, str], args: dict[str, Any]) -> str | None:
    """The refusal for a placeholder with a different value in the path and in the arguments. `execute` raises
    it, and the verdict of the plan says it. So a plan does not read a conflicting vmid as a change that does
    nothing."""
    conflict = sorted(k for k, v in bound.items() if k in args and str(args[k]) != v)
    if not conflict:
        return None
    return (f"{row.method_and_path}: {', '.join(conflict)} given twice with different values "
            f"(path says {', '.join(f'{k}={bound[k]}' for k in conflict)}); "
            f"drop the argument or fix the path")


def bind(row: Row, concrete: str) -> dict[str, str]:
    """Map the concrete path of the caller onto the published placeholders.

    `/nodes/pve1/qemu/101` against `/nodes/{node}/qemu/{vmid}` gives {node: pve1, vmid: 101}. The path gives
    these required parameters of the vendor, so `check_args` must not ask for them again.

    A value with a slash (`{cidr}` is "Network/IP specification in CIDR format") is one segment with `%2F`
    (RFC 3986). The vendor sees the decoded value, so `bind` decodes it. Only `bind` decodes: Proximo matches,
    governs, records and sends the encoded path, and a slash never becomes a segment.
    """
    want = [seg for seg in row.path.split("/") if seg]
    got = [seg for seg in path_check.canonical(concrete).split("/") if seg]
    if len(want) != len(got):
        # Refuse, never return {}. With an empty dict, execute() finds no conflict and removes nothing,
        # so `node=pve2` from the caller goes out beside a path that names pve1.
        raise ProximoError(
            f"{row.method_and_path}: the path {echo.said(concrete, 'path')} has {len(got)} segments, "
            f"but the published path has {len(want)}"
        )
    return {w[1:-1]: unquote(g) for w, g in zip(want, got, strict=True)
            if w.startswith("{") and w.endswith("}")}


_INDEXED = re.compile(r"^(?P<stem>.+)\[n\]$")


def published_name(row: Row, name: str) -> str | None:
    """The published spelling of `name` on this path, or None if the path does not publish it. Each lookup by
    argument name uses this function: the type and the refusal.

    The vendor writes a repeated parameter with a literal index placeholder (`net[n]`, `ide[n]`,
    `ipconfig[n]`), and Proxmox accepts only the numbered form such as `net0`.
    """
    if _INDEXED.match(name):
        # The published spelling `net[n]` is not a spelling that Proxmox accepts.
        return None
    if name in row.params:
        return name
    for published in row.params:
        m = _INDEXED.match(published)
        if m and re.fullmatch(re.escape(m.group("stem")) + r"[0-9]+", name):
            return published
    return None


def coerce_args(row: Row, args: dict[str, Any]) -> dict[str, Any]:
    """Change text into the type that Proxmox publishes for the argument: a boolean, a number or a list.

    The shell door has only text, and PDM takes a JSON body, where `true` and `"true"` differ. It sends text
    that does not read as the published type as it is, and Proxmox answers it. The ssh lane has no Proxmox
    behind it, so there it refuses a boolean that does not read as one."""
    out: dict[str, Any] = {}
    for name, value in args.items():
        published = published_name(row, name)
        kind = row.params[published].get("type") if published else None
        out[name] = _cast(row, kind, value) if isinstance(value, str) else value
        if row.wire == "ssh" and kind == "boolean" and not isinstance(out[name], bool):
            shown = ledger_row.ledgered(value, name, row.secret)
            raise ArgumentRefused(f"{row.method_and_path}: {echo.plain(name)}={echo.said(str(shown))} "
                                  "is not a boolean; use true/false")
    return out


def _cast(row: Row, kind: str | None, value: str) -> Any:
    if kind == "boolean":
        word = bool_word(value)
        return value if word is None else word
    if kind in ("integer", "number"):
        try:
            return int(value) if kind == "integer" else _finite(value)
        except (ValueError, OverflowError):
            return value
    if kind == "array":
        # A JSON array in text from the shell door is the array. PDM takes a JSON body, so one value is a
        # list of one value there. The other products take a form, where it stays the value.
        listed = _json_list(value)
        return listed if listed is not None else [value] if row.product == "pdm" else value
    return value


def _finite(value: str) -> float:
    """The number, or a ValueError for `nan` and `inf`, which no request and no ledger row holds."""
    got = float(value)
    if got - got != 0:
        raise ValueError(value)
    return got


def _json_list(value: str) -> list[str] | None:
    """A JSON array of strings written in a string (`["a","b"]`), as a list; anything else is None."""
    if not value.lstrip().startswith("["):
        return None
    try:
        got = json.loads(value)
    except ValueError:
        return None
    return got if isinstance(got, list) and all(isinstance(i, str) for i in got) else None


def takes_repeats(row: Row, name: str) -> bool:
    """Whether a caller can give this argument more than once: the vendor publishes it as an array, or does
    not publish the name (`check_args` refuses that with its own sentence)."""
    published = published_name(row, name)
    return published is None or row.params[published].get("type") == "array"


def _check_names(args: Mapping[str, Any]) -> None:
    """The caller writes each argument name, so it refuses a name over its input limit by its length."""
    for name in args:
        echo.check_input("name", name)


def _check_words(words: str | None) -> None:
    """The caller writes a `fields=` list, so it refuses a list over its input limit by its length."""
    if words is not None:
        echo.check_input("words", words)


ARGUMENT_NAME = "argument-name"


ARGUMENT_VALUE = "argument-value"


class ArgumentRefused(ProximoError):
    """A mistake in what the caller sent: a name that Proxmox does not publish, or a value that the ssh lane
    cannot run. The shell door says it as usage (exit 3)."""

    def __init__(self, said: str, kind: str = ARGUMENT_VALUE) -> None:
        super().__init__(said)
        self.kind = kind


def unpublished_refusal(row: Row, args: Mapping[str, Any]) -> str | None:
    """The sentence for an argument name that the vendor does not publish for this path, else None."""
    unknown = sorted(n for n in args if not published_name(row, n))
    if not unknown:
        return None
    known = ", ".join(sorted(row.params)) or "none"
    return (f"{row.method_and_path} does not publish {', '.join(echo.said_names(unknown))}. "
            f"Published parameters: {known}")


def lane_refusal(row: Row, args: Mapping[str, Any]) -> str | None:
    """The sentence of the ssh lane for a value that it cannot make into a command (`pct.argv_for`), else None.
    This lane has no Proxmox behind it, so it checks its own values."""
    if row.wire != "ssh":
        return None
    in_path = placeholders(row.path)
    try:
        pct.argv_for(row.path.rsplit("/", 1)[1], coerce_args(row, {k: v for k, v in args.items() if k not in in_path}),
                     host="{vmid}" not in row.path)
    except ProximoError as exc:
        return str(exc)
    return None


def check_args(row: Row, args: Mapping[str, Any]) -> None:
    """Refuse the arguments that Proximo judges itself:
    - a name that Proxmox does not publish (the consent id and FORBID read the names)
    - a value that the ssh lane cannot run

    Proxmox judges each other value."""
    if unpublished := unpublished_refusal(row, args):
        raise ArgumentRefused(unpublished, ARGUMENT_NAME)
    if wrong := lane_refusal(row, args):
        raise ArgumentRefused(wrong)
