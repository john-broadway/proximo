"""What the estate memory knows of PMG.

This is the lists of the mail proxy, the rule database, users, nodes and the PBS remotes.

PMG gives a config list whole or refuses it. Only the list of the users is shorter for some roles: a
quarantine manager sees only its own row. That list can thus say that a user is gone only when two things are
true. The last `learn` found that the role of this user sees all. The row of this user in the answer still
shows such a role. PMG has no API tokens: the credential is a user.
"""
from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Any

from proximo.estate.memory import Pass, Read, Shape, Spent, Thing, in_path, text

_USERS, _NODES, _CLUSTER, _DOMAINS = "/access/users", "/nodes", "/config/cluster/status", "/config/domains"
#: Each list: its kind, the field with the id, and the read of one thing. That read is None when PMG has none,
#: or when a path cannot hold the id.
_LISTS: dict[str, tuple[str, str, str | None]] = {
    _DOMAINS: ("domain", "domain", "/config/domains/{}"),
    "/config/transport": ("transport", "domain", "/config/transport/{}"),
    "/config/mynetworks": ("mynetwork", "cidr", None),
    "/config/tlspolicy": ("tlspolicy", "destination", "/config/tlspolicy/{}"),
    "/config/dkim/domains": ("dkim-domain", "domain", "/config/dkim/domains/{}"),
    "/config/ruledb/rules": ("rule", "id", "/config/ruledb/rules/{}/config"),
    "/config/ruledb/action/objects": ("action", "id", None),
    "/config/ruledb/who": ("who", "id", "/config/ruledb/who/{}/objects"),
    "/config/ruledb/what": ("what", "id", "/config/ruledb/what/{}/objects"),
    "/config/ruledb/when": ("when", "id", "/config/ruledb/when/{}/objects"),
    _USERS: ("user", "userid", None),
    _NODES: ("node", "node", "/nodes/{}/status"),
    "/config/pbs": ("pbs", "remote", None),
}
_READS = {kind: (own, template) for template, (kind, _, own) in _LISTS.items()}
_SEES_EVERY_USER = frozenset({"root", "admin", "audit", "helpdesk"})
#: The kinds of the rule database. Each has a number as its id and also has a name.
_NAMED = frozenset({"rule", "action", "who", "what", "when"})
_SHOWN_OF_A_RULE = ("priority", "active", "direction")


def _row_id(template: str, r: Any) -> str | None:
    return text(r.get("name" if template == _CLUSTER else _LISTS[template][1])) if isinstance(r, dict) else None


def _whole(read: Read) -> bool:
    """For the list of the users: True when it holds its own user exactly one time, with a role that sees each user."""
    return read.template != _USERS or [r.get("role") in _SEES_EVERY_USER if isinstance(r.get("role"), str) else False
                                       for r in read.rows() if r.get("userid") == read.who] == [True]


def _things(read: Read) -> Iterator[Thing]:
    kind = "node" if read.template == _CLUSTER else _LISTS[read.template][0]
    for r in read.rows():
        vid = _row_id(read.template, r)
        if vid is None:
            continue
        name = r.get("username") if kind == "user" else r.get("name") if kind in _NAMED else vid
        yield Thing(kind, vid, ident=vid, name=text(name),
                    detail={k: r[k] for k in _SHOWN_OF_A_RULE if r.get(k) is not None} if kind == "rule" else None)


def _paths(r: Mapping[str, Any]) -> list[str]:
    own, whole = _READS[r["kind"]]
    return [own.format(r["key"]) if own is not None and in_path(r["key"]) else whole]


def _show(r: Mapping[str, Any]) -> dict[str, Any]:
    return {"id": r["ident"], **({k: r["detail"].get(k) for k in _SHOWN_OF_A_RULE} if r["kind"] == "rule" else {})}


def _own_role(p: Pass) -> str | None:
    """Why the list of the users is not whole for this credential, or None when its role sees each user."""
    me = p.who()
    if p.sighted(me) is None or me is None or not in_path(*me.split("@")):
        return "the served credential names no user@realm a path may carry: the users list owns nothing"
    mine = p.read("/access/users/{userid}", {"userid": me})
    role = mine.get("role") if isinstance(mine, dict) and mine.get("userid") == me else None
    if p.who() != me:
        return ("the served credential names no user this pass could hold steady (it changed while its own record "
                "was read): the users list owns nothing")
    if not isinstance(role, str) or role not in _SEES_EVERY_USER:
        return (f"this credential's role ({role if role == 'qmanager' else 'unread or unknown'}) is not one PMG shows "
                "every user to: memory holds the users it may see, which may not be all")
    p.put(p.sighted(me), "users_sight")
    return None


def _learn(p: Pass) -> tuple[str, int, bool]:
    sees = False
    for t in _LISTS:
        p.want(t)
    try:
        why = _own_role(p)
        sees = why is None
        p.gaps += [why] if why else []
        for t in sorted(_LISTS, key=lambda t: t == _USERS):         # read the list of the users last
            p.read(t)
    except Spent:
        pass
    not_whole = p.say_not_whole(lambda template: template != _USERS or sees)
    return "domains", len(p.listed("domain")), sees and _USERS not in not_whole


SHAPE = Shape(
    product="pmg",
    feeds=frozenset({*_LISTS, _CLUSTER}),
    kinds=tuple(kind for kind, _, _ in _LISTS.values()),
    next_live=_DOMAINS, never_empty=frozenset({_NODES}), sights={_USERS: ("users_sight",)},
    list_name=lambda template, bound, args: template if template in _LISTS and not args else None,
    row_id=_row_id, things=_things, paths=_paths, learn=_learn, show=_show, whole=_whole)
