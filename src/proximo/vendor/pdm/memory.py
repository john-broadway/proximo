"""What the estate memory knows of PDM.

This is:

- its remotes;
- the guests, nodes and storages of a PVE remote;
- the datastores and the node of a PBS remote;
- the views.

The id. PDM gives a guest, a node, a storage and a datastore one id that holds the remote
(`remote/<remote>/guest/105`). The memory keeps that id as its key. A VMID can be on more than one
remote, so each answer names the remote.

What says that a thing is gone. PDM leaves out of the list of the remotes and the list of the views what the
token cannot see. These two lists thus say that a thing is gone only in a learn (`_learning`), after the memory
reads the rights. The own list of a remote is whole or refused, so it says it at any time, for a token with these
rights. When a remote is gone, its things are gone. `/resources/list` can be old, so it only adds, and only what
no other list has: the node of a PBS remote. A remote that did not answer has an `error` there and no rows.
"""
from __future__ import annotations

import contextvars
import json
import re
from collections.abc import Iterator, Mapping
from typing import Any

from proximo.estate.memory import VMID, Pass, Read, Shape, Spent, Thing, in_path, string, text

_REMOTES, _VIEWS, _COMBINED = "/remotes/remote", "/config/views", "/resources/list"
_PVE = "/pve/remotes/{remote}/resources"
_PBS = "/pbs/remotes/{remote}/datastore"
_SIGHTS = (
    ("resource_sight", "Resource.Audit", "/resource",
     "this token's permission map does not show Resource.Audit reaching every remote (or could not be read): "
     "memory holds the remotes and resources it may see, which may not be all"),
    ("view_sight", "Resource.Audit", "/view",
     "this token's permission map does not show Resource.Audit reaching every view (or could not be read): "
     "views may be hidden"))
#: The box that the current learn reads, in this thread or task.
_learning: contextvars.ContextVar[str | None] = contextvars.ContextVar("pdm_learning", default=None)
#: The field with the id in its remote, for each type of the resources of a PVE remote.
_FIELD = {"qemu": "vmid", "lxc": "vmid", "node": "node", "storage": "storage"}
_WORD = re.compile(r"[a-z][a-z0-9-]{0,31}")


def _list_name(template: str, bound: Mapping[str, str], args: Mapping[str, Any]) -> str | None:
    if args:
        return None
    return {_REMOTES: "remotes", _VIEWS: "views", _COMBINED: "combined", _PVE: f"pve-resources/{bound.get('remote')}",
            _PBS: f"pbs-datastores/{bound.get('remote')}"}.get(template)


def _row_id(template: str, r: Any) -> str | None:
    if not isinstance(r, dict):
        return None
    vid = string(r.get("name" if template == _PBS else "id"))
    if template == _PVE and not (isinstance(r.get("type"), str) and text(r.get(_FIELD.get(r["type"], "id")))):
        return None
    return vid


def _whole(read: Read) -> bool:
    return read.template in (_PVE, _PBS) or (read.template != _COMBINED and _learning.get() == read.url)


def _groups(rows: Any, held: set[str]) -> Iterator[tuple[str, list[Any] | None]]:
    """The remotes of `/resources/list` with their rows.

    The rows are None when the remote did not answer, the memory does not hold it, or a path cannot hold its id."""
    for g in rows if isinstance(rows, list) else ():
        remote = string(g.get("remote")) if isinstance(g, dict) else None
        if remote is not None:
            good = "error" not in g and isinstance(g.get("resources"), list) and remote in held and in_path(remote)
            yield remote, g["resources"] if good else None


def _things(read: Read) -> Iterator[Thing]:
    remote = read.bound.get("remote")
    if read.template == _COMBINED:
        held = {k for (k,) in read.db.execute("SELECT key FROM entity WHERE product=? AND url=? AND kind='remote' AND "
                                              "gone_at IS NULL", (read.product, read.url))}
        for name, rows in _groups(read.data, held):
            for r in rows or ():
                if isinstance(r, dict) and r.get("type") == "pbs-node" and string(r.get("id")) and text(r.get("name")):
                    node = text(r["name"])
                    yield Thing("node", r["id"], ident=node, name=node, node=node, status=text(r.get("status")),
                                detail={"remote": name, "on": "pbs"})
        return
    for r in read.rows():
        vid = _row_id(read.template, r)
        if vid is None:
            continue
        if read.template == _REMOTES:
            yield Thing("remote", vid, ident=vid, name=vid, detail={"type": string(r.get("type"))})
        elif read.template == _VIEWS:
            yield Thing("view", vid, ident=vid, name=vid)
        elif read.template == _PBS:             # build the id that `/resources/list` gives the datastore
            yield Thing("datastore", f"remote/{remote}/datastore/{vid}", ident=vid, name=vid, detail={"remote": remote})
        elif (kind := r["type"]) in _FIELD:
            ident = text(r[_FIELD[kind]])
            yield Thing(kind, vid, ident=ident, name=text(r.get("name")) if _FIELD[kind] == "vmid" else ident,
                        node=text(r.get("node")), status=text(r.get("status")),
                        detail={"remote": remote, **({"on": "pve"} if kind == "node" else {})})


def _mark_removed(read: Read, t: float) -> None:
    """Mark the things of a gone remote as gone."""
    if read.owner != "remotes":
        return
    at = (read.product, read.url)
    gone = {k for (k,) in read.db.execute("SELECT key FROM entity WHERE product=? AND url=? AND kind='remote' AND "
                                          "gone_at IS NOT NULL", at)}
    left = [(t, i) for i, detail in read.db.execute("SELECT id, detail FROM entity WHERE product=? AND url=? AND "
                                                    "kind != 'remote' AND gone_at IS NULL", at)
            if json.loads(detail).get("remote") in gone]
    read.db.executemany("UPDATE entity SET gone_at=? WHERE id=?", left)


def _paths(r: Mapping[str, Any]) -> list[str]:
    kind, ident, node, remote = r["kind"], r["ident"], r["node"], r["detail"].get("remote")
    if kind in ("remote", "view"):
        path = f"/remotes/remote/{ident}/config" if kind == "remote" else f"/config/views/{ident}"
        return [path] if in_path(ident) else []
    if not in_path(remote):
        return []
    if kind == "datastore":
        return [f"/pbs/remotes/{remote}/datastore"]
    if r["detail"].get("on") == "pbs":
        return [f"/pbs/remotes/{remote}/status"]
    if kind in ("qemu", "lxc"):                 # use status, because the read of the config needs an argument
        return [f"/pve/remotes/{remote}/{kind}/{ident}/status"] if VMID.fullmatch(ident) else []
    if not in_path(node, ident):
        return []
    return [f"/pve/remotes/{remote}/nodes/{node}/" + ("status" if kind == "node" else f"storage/{ident}/status")]


def _show(r: Mapping[str, Any]) -> dict[str, Any]:
    return {"id": r["ident"], **({} if r["kind"] in ("remote", "view") else {"remote": r["detail"].get("remote")})}


def _by_type(p: Pass) -> dict[str, list[str]]:
    """The remotes to read, by their type. A remote that the memory cannot read is a gap."""
    kept: dict[tuple[str, str], int] = {}       # (remote, type): the number of things that the memory holds of it
    for r in p.present():
        pbs = r["kind"] == "datastore" or r["detail"].get("on") == "pbs"
        of = (r["detail"].get("remote", ""), "pbs" if pbs else "pve")
        kept[of] = kept.get(of, 0) + 1
    out: dict[str, list[str]] = {"pve": [], "pbs": []}
    for r in p.listed("remote"):
        key, kind = r["key"], r["detail"]["type"]
        if kind not in out:
            who = f"remote {key}" if in_path(key) else "a remote"
            what = ("names no type this shape reads (pve or pbs)" if kind is None else
                    f"is of type {kind}, which this shape does not read" if _WORD.fullmatch(kind) else
                    "is of a type this shape does not read")
            p.gaps.append(f"{who} {what}: its resources were not read")
        elif not in_path(key):
            p.gaps.append("a remote id is not one a path may carry; its resources were not read")
        else:
            out[kind].append(key)
            other = "pbs" if kind == "pve" else "pve"
            if n := kept.get((key, other)):
                p.gaps.append(f"remote {key} is listed as {kind} now, and memory still shows {n} thing(s) it kept "
                              f"of it as {other}: this pass did not read them")
    return out


def _odd_types(rows: Any) -> list[str]:
    """The types of these rows that the memory does not keep. It does not show a type that is not a plain word."""
    types = [r.get("type") for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
    odd = [t for t in types if isinstance(t, str) and t not in _FIELD]
    return sorted({f"type {t}" if _WORD.fullmatch(t) else "a type this shape does not keep" for t in odd})


def _say_combined(p: Pass, rows: Any, pbs: list[str]) -> None:
    """Add the gaps: a PBS remote that `/resources/list` did not give, and a remote that only this list names."""
    listed = {r["key"] for r in p.listed("remote")}
    groups = list(_groups(rows, {r["key"] for r in p.present() if r["kind"] == "remote"}))
    answered = {remote for remote, things in groups if things is not None}
    p.gaps += [f"remote {r} did not answer GET {_COMBINED} (or was left out of it): its node was not refreshed"
               for r in pbs if r not in answered]
    for r in sorted({r if in_path(r) else "" for r, _ in groups} - listed):
        if r in answered:
            kept = "memory still holds that remote, so its group was kept from a list that may be stale"
        else:
            kept = "nothing of it was kept"
        what = f"remote {r}, which this pass's remotes list does not" if r else "a remote whose id no path may carry"
        p.gaps.append(f"GET {_COMBINED} carried {what}: {kept}")


def _learn(p: Pass) -> tuple[str, int, bool]:
    """Read the rights of the token, the remotes, the own list of each remote, `/resources/list` and the views."""
    sees = False
    for t in (_REMOTES, _COMBINED, _VIEWS):
        p.want(t)
    now = _learning.set(p.url)
    try:
        sees = p.read_rights(_SIGHTS)
        p.read(_REMOTES)
        remotes = _by_type(p)
        lists = [(_PVE, r) for r in remotes["pve"]] + [(_PBS, r) for r in remotes["pbs"]]
        for t, r in lists:
            p.want(t, {"remote": r})
        for t, r in lists:
            rows = p.read(t, {"remote": r})
            if t == _PVE and p.this_pass(f"read:pve-resources/{r}"):
                p.gaps += [f"GET /pve/remotes/{r}/resources listed {what}: those rows were not kept"
                           for what in _odd_types(rows)]
        combined = p.read(_COMBINED)
        if p.this_pass("read:combined"):
            _say_combined(p, combined, remotes["pbs"])
        p.read(_VIEWS)
    except Spent:
        pass
    finally:
        _learning.reset(now)
    p.say_not_whole(lambda template: template != _COMBINED)
    if old := sum(1 for r in p.present() if r["last_seen"] < p.start):
        p.gaps.append(f"{old} thing(s) memory shows present were not listed on this pass")
    return "guests", len(p.listed("qemu", "lxc")), sees


SHAPE = Shape(
    product="pdm",
    feeds=frozenset({_REMOTES, _COMBINED, _PVE, _PBS, _VIEWS}),
    kinds=("remote", "node", "qemu", "lxc", "storage", "datastore", "view"),
    next_live=_REMOTES, never_empty=frozenset({_REMOTES, _PVE, _PBS}),
    sights={**dict.fromkeys((_REMOTES, _PVE, _PBS), ("resource_sight",)), _VIEWS: ("view_sight",)},
    list_name=_list_name, row_id=_row_id, things=_things, paths=_paths, learn=_learn, show=_show, whole=_whole,
    removed=_mark_removed, global_ids=frozenset({"node", "qemu", "lxc", "storage", "datastore"}))
