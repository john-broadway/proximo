"""What the estate memory knows of PBS.

This is datastores, namespaces, backup groups, remotes, and the sync, verify and prune jobs.

PBS leaves out of each list what the token cannot see, with no error. A list can thus say that a thing is gone
only for a token that sees all of the list. The last `learn` checks this from the rights (`_SIGHTS`, `_NEEDS`).

`/config/sync` names only the pull jobs unless it is asked for all directions: only that read is whole.
The root namespace has the name "" and is not a thing in the memory.
"""
from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Any

from proximo.estate.memory import Pass, Read, Shape, Spent, Thing, in_path, string

_STORES = "/admin/datastore"
_STORE_CONFIG = "/config/datastore"
_NAMESPACES = "/admin/datastore/{store}/namespace"
_GROUPS = "/admin/datastore/{store}/groups"
_REMOTES = "/config/remote"
_SYNC = "/config/sync"
_JOBS = {_SYNC: "sync-job", "/config/verify": "verify-job", "/config/prune": "prune-job"}
_CONFIG_LISTS = (_STORE_CONFIG, _REMOTES, *_JOBS)
_SYNC_ALL = {"sync-direction": "all"}
#: What the token must see: the key in the memory, the privilege, the path, and the gap text when it is missing.
_SIGHTS = (
    ("datastore_sight", "Datastore.Audit", "/datastore",
     "this token's permission map does not show Datastore.Audit reaching every datastore (or could not be read): "
     "memory holds the token's backups, which may not be all of them"),
    ("remote_sight", "Remote.Audit", "/remote",
     "this token's permission map does not show Remote.Audit on /remote: remotes and sync jobs may be hidden"),
    ("push_sight", "RemoteDatastore.Audit", "/remote",
     "this token's permission map does not show RemoteDatastore.Audit on /remote: push sync jobs may be hidden"))
_NEEDS = {**dict.fromkeys((_STORES, _STORE_CONFIG, _NAMESPACES, _GROUPS, "/config/verify", "/config/prune"),
                          ("datastore_sight",)),
          _REMOTES: ("remote_sight",), _SYNC: ("remote_sight", "datastore_sight", "push_sight")}


def _ns(args: Mapping[str, Any]) -> str:
    """The namespace of a read of groups. No argument means the root, as "" does."""
    return "" if args.get("ns") is None else str(args["ns"])


def _list_name(template: str, bound: Mapping[str, str], args: Mapping[str, Any]) -> str | None:
    if template == _GROUPS:
        return f"groups/{bound['store']}/{_ns(args)}" if set(args) <= {"ns"} else None
    if template == _SYNC:
        return template if dict(args) == _SYNC_ALL else None
    if args or template == "/access/permissions":
        return None
    return {_STORES: "datastores", _NAMESPACES: f"namespaces/{bound.get('store')}"}.get(template, template)


def _row_id(template: str, r: Any) -> str | None:
    if not isinstance(r, dict):
        return None
    if template == _NAMESPACES:
        return r["ns"] if isinstance(r.get("ns"), str) else None
    if template == _GROUPS:
        kind, bid = string(r.get("backup-type")), string(r.get("backup-id"))
        return f"{kind}/{bid}" if kind and bid else None
    return string(r.get("store" if template == _STORES else "id" if template in _JOBS else "name"))


def _things(read: Read) -> Iterator[Thing]:
    store, ns = read.bound.get("store"), _ns(read.args)
    for r in read.rows():
        vid = _row_id(read.template, r)
        if not vid:                     # skip a row with no id, and the root namespace
            continue
        if read.template == _NAMESPACES:
            yield Thing("namespace", f"{store}/{vid}", ident=vid, name=vid, detail={"store": store})
        elif read.template == _GROUPS:
            kind, bid = r["backup-type"], r["backup-id"]
            yield Thing("group", f"{store}/{ns}/{vid}", ident=vid, name=bid,
                        detail={"store": store, "ns": ns, "type": kind, "id": bid})
        else:
            kind = "remote" if read.template == _REMOTES else _JOBS.get(read.template, "datastore")
            yield Thing(kind, vid, ident=vid, name=vid)


def _group_args(d: Mapping[str, Any]) -> dict[str, str] | None:
    """The arguments that read the snapshots of one group, or None when a path cannot hold one of its ids."""
    ns = d["ns"]
    if d["type"] not in ("vm", "ct", "host") or not in_path(d["store"], d["id"], *(ns.split("/") if ns else ())):
        return None
    return {"backup-type": d["type"], "backup-id": d["id"], **({"ns": ns} if ns else {})}


def _paths(r: Mapping[str, Any]) -> list[str]:
    kind, key, d = r["kind"], r["key"], r["detail"]
    if kind == "namespace":
        return [f"/admin/datastore/{d['store']}/namespace"] if in_path(d["store"]) else []
    if kind == "group":
        return [f"/admin/datastore/{d['store']}/snapshots"] if _group_args(d) else []
    if not in_path(key):
        return []
    return [f"/admin/datastore/{key}/status" if kind == "datastore" else f"/config/{kind.removesuffix('-job')}/{key}"]


def _show(r: Mapping[str, Any]) -> dict[str, Any]:
    d = r["detail"]
    if r["kind"] == "group":
        args = _group_args(d)
        return {"id": r["ident"], "store": d["store"], "ns": d["ns"], **({"args": args} if args else {})}
    return {"id": r["ident"], **({"store": d["store"]} if r["kind"] == "namespace" else {})}


def _learn(p: Pass) -> tuple[str, int, bool]:
    """Read the rights of the token, the lists, the namespaces of each datastore and the groups of each namespace."""
    sees = False
    for t in (_STORES, *_CONFIG_LISTS):
        p.want(t, args=_SYNC_ALL if t == _SYNC else None)
    try:
        sees = p.read_rights(_SIGHTS)
        p.read(_STORES)
        named = [r["key"] for r in p.listed("datastore")]
        for t in _CONFIG_LISTS:
            p.read(t, args=_SYNC_ALL if t == _SYNC else None)
        stores = [s for s in named if in_path(s)]
        p.gaps += ["a datastore name is not one a path may carry; its namespaces were not read"
                   for s in named if s not in stores]
        for s in stores:
            p.want(_NAMESPACES, {"store": s})
            p.want(_GROUPS, {"store": s})
        for s in stores:
            p.read(_NAMESPACES, {"store": s})
        for s in stores:
            p.read(_GROUPS, {"store": s})
            for r in p.listed("namespace"):
                if r["detail"]["store"] == s:
                    p.read(_GROUPS, {"store": s}, {"ns": r["ident"]})
    except Spent:
        pass
    p.say_not_whole(p.sees)             # a list that the token does not see whole already has its gap
    return "groups", len(p.listed("group")), sees


SHAPE = Shape(
    product="pbs",
    feeds=frozenset({_STORES, _NAMESPACES, _GROUPS, *_CONFIG_LISTS}),
    kinds=("group", "datastore", "namespace", "remote", "sync-job", "verify-job", "prune-job"),
    next_live=_STORES, sights=_NEEDS,
    list_name=_list_name, row_id=_row_id, things=_things, paths=_paths, learn=_learn, show=_show,
    id_names=frozenset({"group"}))              # `105` finds `vm/105` and `ct/105`
