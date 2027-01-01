"""What the estate memory knows of PVE: the reads that feed it, the things in them, and what `learn` reads."""
from __future__ import annotations

from collections.abc import Iterator, Mapping
from typing import Any

from proximo.estate import model
from proximo.estate.memory import VMID, Pass, Read, Shape, Spent, Thing, in_path, text

_RESOURCES = "/cluster/resources"
_NETWORK = "/nodes/{node}/network"
_CONTENT = "/nodes/{node}/storage/{storage}/content"
#: The lists of the guests of one node. They never say that a guest is gone, because it can be on a different node.
_NODE_LISTS = frozenset({"/nodes/{node}/qemu", "/nodes/{node}/lxc"})
_KINDS = ("qemu", "lxc")
_CONFIG = "/nodes/{{node}}/{}/{{vmid}}/pending"        # the current config of a guest and that of its next start
_ACL = "/access/acl"
#: The lists that a learn reads one time, each with its kind and the field with the id. A grant has no id.
_LISTS = {"/storage": ("storage", "storage"), "/cluster/backup": ("job", "id"), "/pools": ("pool", "poolid"),
          _ACL: ("acl", "")}
_ID_FIELD = {_NETWORK: "iface", _CONTENT: "volid", **{t: f for t, (_, f) in _LISTS.items()}}


def _list_name(template: str, bound: Mapping[str, str], args: Mapping[str, Any]) -> str | None:
    if template == _CONTENT and set(args) <= {"content"} and args.get("content") in (None, "backup"):
        return f"content/{bound['node']}/{bound['storage']}"
    if args:
        return None
    if template == _NETWORK:
        return f"network/{bound['node']}"
    return "resources" if template == _RESOURCES else template if template in _LISTS else None


def _row_id(template: str, r: Any) -> str | None:
    """The id of a row, or "" for a row of `/cluster/resources` of a type that the memory does not keep."""
    if not isinstance(r, dict):
        return None
    if template == _RESOURCES:
        kind = r.get("type")
        if kind in _KINDS:
            return next((g.vmid for g in model.guests_from_resources([r])), None)
        return text(r.get(kind)) if kind in ("node", "storage") else "" if isinstance(kind, str) else None
    if template == _ACL:
        path, kind, subject, role = (text(r.get(k)) for k in ("path", "type", "ugid", "roleid"))
        return f"{path} {kind}/{subject} {role}" if path and kind and subject and role else None
    return text(r.get(_ID_FIELD[template]))


def _flag(v: Any, yes: str, no: str) -> str | None:
    """One of two words for a flag of Proxmox (1, 0, "1", "0"), or None when it gave none."""
    return {"1": yes, "True": yes, "true": yes, "0": no, "False": no, "false": no}.get(str(v))


def _things(read: Read) -> Iterator[Thing]:
    template, node = read.template, read.bound.get("node")
    if template == _RESOURCES:
        yield from _resources(read.rows())
    elif template in _NODE_LISTS:
        kind = template.rpartition("/")[2]
        yield from _resources([{**r, "type": kind, "node": node} for r in read.rows()])
    elif template.endswith(("/config", "/pending")):
        yield from _config(read)
    elif template == "/storage" and read.owner is None:     # `/cluster/resources` can leave out a disabled storage,
        return                                              # and a read that is not whole would bring it back
    else:
        for r in read.rows():
            if (vid := _row_id(template, r)) is not None:
                yield from _listed(read, r, vid)


def _listed(read: Read, r: Mapping[str, Any], vid: str) -> Iterator[Thing]:
    """The thing of one row of a list."""
    node = read.bound.get("node")
    if read.template == _NETWORK:
        if "bridge" in str(r.get("type")).lower():
            yield Thing("bridge", f"{node}/{vid}", ident=vid, name=vid, node=node,
                        status=_flag(r.get("active"), "active", "inactive"))
    elif read.template == _CONTENT:
        if r.get("content") == "backup":
            yield Thing("backup", vid, ident=vid, name=vid.rpartition("/")[2], node=node,
                        detail={"storage": read.bound["storage"]})
    else:
        kind = _LISTS[read.template][0]
        ident = text(r["ugid"]) if kind == "acl" else vid
        yield Thing(kind, vid, ident=ident, name=ident,
                    status=_flag(r.get("enabled"), "enabled", "disabled") if kind == "job" else None)


def _resources(rows: list[dict[str, Any]]) -> Iterator[Thing]:
    guests: dict[str, model.Guest] = {}
    for g in model.guests_from_resources(rows):
        guests.setdefault(g.key, g)                 # for two rows of one guest, keep the first
    for g in guests.values():
        yield Thing(g.kind, g.vmid, ident=g.vmid, name=g.name, node=g.node, status=g.status)
    storages: dict[str, list[dict[str, Any]]] = {}
    for r in rows:
        vid = text(r.get(r["type"])) if r.get("type") in ("node", "storage") else None
        if vid and r["type"] == "node":
            yield Thing("node", vid, ident=vid, name=vid, node=vid, status=text(r.get("status")))
        elif vid:
            storages.setdefault(vid, []).append(r)
    for sid, per_node in storages.items():          # there is one row for each node, but one storage
        nodes = sorted({n for r in per_node if (n := text(r.get("node")))})
        statuses = {t for r in per_node if (t := text(r.get("status")))}
        yield Thing("storage", sid, ident=sid, name=sid,
                    node=",".join(nodes[:3]) + (f",+{len(nodes) - 3}" if len(nodes) > 3 else "") or None,
                    status=statuses.pop() if len(statuses) == 1 else "mixed" if statuses else None,
                    detail={"nodes": [n for n in nodes if in_path(n)][:3]})


def _config(read: Read) -> Iterator[Thing]:
    est = model.build([model.Answer(read.template, read.bound, read.data)])
    g = est.guests[0]
    if g.key in est.unread:             # an empty config is a read that failed, and not "no disks"
        return
    uses: dict[str, list[str]] = {}
    for at, slot in [*((f"storage/{d.storage}", d.slot) for d in est.disks if d.storage and not d.cdrom),
                     *((f"bridge/{n.bridge}", n.slot) for n in est.nics if n.bridge)]:
        uses.setdefault(at, []).append(slot)
    yield Thing(g.kind, g.vmid, ident=g.vmid, name=g.name, node=g.node, uses=uses)


def _paths(r: Mapping[str, Any]) -> list[str]:
    kind, key, node = r["kind"], r["key"], r["node"]
    if kind in _KINDS:
        at = f"/nodes/{node}/{kind}/{key}"
        return [f"{at}/status/current", f"{at}/config"] if in_path(node) and VMID.fullmatch(key) else []
    if kind == "bridge":
        return [f"/nodes/{node}/network/{r['ident']}"] if in_path(node, r["ident"]) else []
    if kind == "backup":
        storage = r["detail"].get("storage")
        return [f"/nodes/{node}/storage/{storage}/content"] if in_path(node, storage) else []
    if kind == "acl":
        return [_ACL]
    if not in_path(key):
        return []
    if kind == "storage":
        return [f"/nodes/{n}/storage/{key}/status" for n in r["detail"].get("nodes", ())]
    return [{"node": f"/nodes/{key}/status", "pool": f"/pools/{key}", "job": f"/cluster/backup/{key}"}[kind]]


def _learn(p: Pass) -> tuple[str, int, bool]:
    """Read the lists, then the network of each node and the config of each guest that the lists name."""
    guests: list[dict[str, Any]] = []
    sees = False
    for t in (_RESOURCES, *_LISTS):
        p.want(t)
    try:
        p.read(_RESOURCES)
        perms = model.permission_map(p.read("/access/permissions", fields="all"))
        sees = model.Estate(permissions=perms).sees_every("VM.Audit", "/vms") is True
        if not sees:
            p.gaps.append("this token's permission map does not show VM.Audit reaching every guest (or could not be "
                          "read): memory holds the token's estate, which may not be the whole one")
        for t in _LISTS:
            p.read(t)
        nodes = [r["key"] for r in p.listed("node")]
        guests = sorted(p.listed(*_KINDS), key=lambda r: (int(r["key"]) if r["key"].isdigit() else 0, r["kind"]))
        for n in nodes:
            p.want(_NETWORK, {"node": n})
        for n in nodes:
            p.read(_NETWORK, {"node": n})
        for g in guests:
            if g["node"] is None:
                p.gaps.append(f"{g['nid']} names no node to read its config at")
            else:
                p.read(_CONFIG.format(g["kind"]), {"node": g["node"], "vmid": g["key"]})
    except Spent:
        pass
    p.say_not_whole()
    read = {r["nid"] for r in p.present() if (r["config_as_of"] or 0) >= p.start}
    if unread := sorted(g["nid"] for g in guests if g["nid"] not in read):
        p.gaps.append(f"{len(unread)} guest config(s) not kept on this pass: {', '.join(unread)}")
    return "guests", len(guests), sees


SHAPE = Shape(
    product="pve",
    feeds=frozenset({_RESOURCES, _NETWORK, _CONTENT, *_LISTS, *_NODE_LISTS,
                     *(f"/nodes/{{node}}/{k}/{{vmid}}/{view}" for k in _KINDS for view in ("config", "pending"))}),
    kinds=("lxc", "qemu", "node", "storage", "pool", "job", "bridge", "backup"),
    own_words=frozenset({"job"}),
    next_live=_RESOURCES, never_empty=frozenset({_RESOURCES}),
    list_name=_list_name, row_id=_row_id, things=_things, paths=_paths, learn=_learn,
    show=lambda r: {"id": r["key"]},            # `node/iface` for a bridge
    uses_list="resources",
    no_ident_kinds=frozenset({"acl"}),          # the id of a grant is its subject, which can be the name of a guest
    no_name_kinds=frozenset({"acl", "backup"}))
