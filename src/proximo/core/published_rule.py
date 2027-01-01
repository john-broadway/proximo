"""The permission rule that Proxmox publishes for a call, as one text.

Proxmox can refuse a call with `permission check failed` and name no grant. The refusal then also says this
rule, as the API document of Proxmox has it (`permissions` in `proximo.json.gz`). Proximo does not judge it: it
does not say that the rule is met or that it is the cause.
"""
from __future__ import annotations

import contextlib
import json
import re
from collections.abc import Mapping
from typing import Any

from proximo.core import arguments
from proximo.core.row import RULE_NOT_CARRIED, Row
from proximo.vendor import api_tree, wire

_SLOT = re.compile(r"\{([^{}]+)\}")
_PLAIN = re.compile(r"[A-Za-z0-9._/-]{1,1024}", re.ASCII)


def said(rule: Any, product: str, fill: Mapping[str, Any], path_slots: frozenset[str]) -> str | None:
    """The rule in words, or None if it names no grant. A slot of a path takes its value from `fill`; PBS and PDM
    fill a slot only from the path of the request (`path_slots`). No rule is `Root only.`, and a form with no
    privilege on a path is the JSON of Proxmox, as the API viewer shows both."""
    if api_tree.rule_problem(rule, product):
        return None
    if rule is None:
        return "Root only."
    if rule.get("user") == "world":
        return None
    if product in ("pbs", "pdm"):
        fill = {name: value for name, value in fill.items() if name in path_slots}
    words = [rule["description"]] if "description" in rule else []
    if "user" not in rule:
        whole = {key: value for key, value in rule.items() if key != "description"}
        words.insert(0, _part(rule["check"] if "check" in rule else whole, product, fill))
    return ". ".join(words) or None


def _part(c: Any, product: str, fill: Mapping[str, Any], inside: bool = False) -> str:
    """One part of a rule. `inside` means it is part of a different part, so an `and` or `or` gets brackets."""
    if product == "pmg":
        return f"the role {' or '.join(str(role) for role in c)}"
    if product == "pve":
        head, parts = c[0], c[1:]
        if head == "perm" and (len(parts) == 2 or parts[2:] == ["any", 1]):
            return _grant(parts[1], len(parts) > 2, parts[0], fill)
        if head == "perm" and len(parts) == 4 and parts[2] == "require_param":
            return f"{_grant(parts[1], False, parts[0], fill)} (require_param {parts[3]})"
    elif "privs" in c:
        return _grant(c["privs"], c["partial"], "/" + "/".join(c["path"]), fill)
    elif "check" in c:
        return _part(c["check"], product, fill)
    elif "userParam" in c:
        return f"user matches parameter '{c['userParam']}'"
    else:
        head, parts = next(iter(c.items()))
    if head not in ("and", "or"):
        return json.dumps(c)
    words = f" {head} ".join(_part(part, product, fill, True) for part in parts)
    return f"({words})" if inside and len(parts) > 1 else words


def _grant(privs: list[Any], any_one: bool, path: str, fill: Mapping[str, Any]) -> str:
    """The privileges that a rule asks for on a path. Proxmox can name one privilege two times. A path stays as
    published if a slot has no value or a value that is not a plain part of a path."""
    values = {name: fill.get(name) for name in _SLOT.findall(path)}
    if all(type(v) in (str, int) and v and _PLAIN.fullmatch(str(v)) for v in values.values()):
        path = _SLOT.sub(lambda m: str(values[m.group(1)]), path)
    names = ", ".join(str(p) for p in dict.fromkeys(privs))
    return f"{'one of ' if any_one else ''}{names} on {path}"


def _add_the_published_rule(row: Row, called: str, args: Mapping[str, Any], exc: Exception) -> None:
    """Put the rule that Proxmox publishes for the call (`permissions`) into the facts of a refusal that names no grant.
    A refusal that says more stays as Proxmox sent it. It reads nothing and does not say that the rule is the
    cause."""
    if row.permissions is RULE_NOT_CARRIED or not wire.names_no_grant(exc):
        return
    with contextlib.suppress(Exception):        # the caller gets the refusal with or without the rule
        fill = {**args, **arguments.bind(row, called)}
        rule = said(row.permissions, row.product, fill, frozenset(arguments.placeholders(row.path)))
        if rule is not None:
            vars(exc)[wire.VENDOR_SAID]["permissions"] = rule
