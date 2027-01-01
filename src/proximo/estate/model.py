"""The guests of PVE with their disks and NICs, and the rights of the token, from answers of Proxmox. This
module reads no file and no wire: `build` makes an `Estate` from the answers that its caller read.

    /cluster/resources                          the guests
    /nodes/{node}/qemu|lxc/{vmid}/config        the disks and the NICs of one guest
    /nodes/{node}/qemu|lxc/{vmid}/pending       the same, now and at the next start
    /access/permissions                         the rights of the token

A field that Proxmox leaves out is unknown, not zero: a guest with no `status` is not stopped. A guest
with no config, or an empty config, is in `Estate.unread`. That is a failed read, never "a guest with no
disks". An answer of the wrong shape is in `Estate.malformed` with the reason, never "no guests".

`/pending` gives rows of `{key, value, pending, delete}`. `value` is what the guest runs with now, and
`pending` is what it gets at its next start. `delete` marks a key that goes. The estate keeps each disk that
`value` or `pending` names: a disk with `delete` is still in use now.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any, NamedTuple

#: The keys of a guest config that name a volume with data. `vmstate` is the saved memory of a sleeping guest.
_DISK_KEY_RE = re.compile(r"^(?:rootfs|vmstate|(?:efidisk|tpmstate|scsi|sata|ide|virtio|mp|unused)\d+)$")
_NET_KEY_RE = re.compile(r"^net\d+$")
GUEST_KINDS = ("qemu", "lxc")

_RESOURCES, _PERMISSIONS = "/cluster/resources", "/access/permissions"
_PENDING = frozenset({"/nodes/{node}/qemu/{vmid}/pending", "/nodes/{node}/lxc/{vmid}/pending"})
#: The reads that an estate is built from.
SOURCES = (_RESOURCES, "/nodes/{node}/qemu/{vmid}/config", "/nodes/{node}/lxc/{vmid}/config", *sorted(_PENDING),
           _PERMISSIONS)


# ---- the values as Proxmox writes them, read without a guess -----------------------------------------

def _text(v: Any) -> str | None:
    """A name or an id as a string; None when absent, empty or not a scalar."""
    if v is None or isinstance(v, (dict, list, tuple)):
        return None
    s = str(v).strip()
    return s or None


def is_disk_key(key: str) -> bool:
    return bool(_DISK_KEY_RE.match(key))


def storage_of_volid(value: str) -> str | None:
    """The storage that a disk value names: `nas:101/vm-101-disk-0.qcow2,size=32G` names `nas`. None for
    `none`, a raw path (`/dev/...`) or a value without the `storage:volume` shape."""
    head = value.split(",", 1)[0].strip()
    if ":" not in head:
        return None
    storage, _, rest = head.partition(":")
    storage, rest = storage.strip(), rest.strip()
    if not storage or not rest or "/" in storage:
        return None
    return storage


def boot_slot(config: Mapping[str, Any], kind: str) -> str | None:
    """The slot of the boot disk, or None when the config does not say. A container boots from `rootfs`. A VM
    boots from `bootdisk`, else from the first disk in `boot: order=...`."""
    if kind == "lxc":
        return "rootfs" if "rootfs" in config else None
    bootdisk = config.get("bootdisk")
    if isinstance(bootdisk, str) and bootdisk.strip():
        return bootdisk.strip()
    boot = config.get("boot")
    if isinstance(boot, str) and "order=" in boot:
        for tok in re.split(r"[;,]", boot.split("order=", 1)[1]):
            if is_disk_key(tok.strip()):
                return tok.strip()
    return None


# ---- the records -------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Guest:
    kind: str                     # "qemu" | "lxc"
    vmid: str
    node: str | None = None
    name: str | None = None       # text that a guest writes: a read of it already taints the session
    status: str | None = None
    boot: str | None = None       # the boot slot, from the config when a read gives it

    @property
    def key(self) -> str:
        return f"{self.kind}/{self.vmid}"

    @property
    def running(self) -> bool | None:
        return None if self.status is None else self.status == "running"


@dataclass(frozen=True)
class Disk:
    guest: str                    # Guest.key
    slot: str
    value: str                    # the config value as Proxmox writes it
    volid: str | None             # `storage:volume`; None for a raw path or `none`
    storage: str | None
    cdrom: bool                   # removable media, not data of the guest


@dataclass(frozen=True)
class Nic:
    guest: str
    slot: str
    bridge: str | None


# ---- constructors: one answer of Proxmox each --------------------------------------------------------

def _rows(answer: Any) -> list[dict]:
    return [r for r in answer if isinstance(r, dict)] if isinstance(answer, list) else []


def _guest_vmid(r: Mapping[str, Any], kind: str) -> str | None:
    vmid = _text(r.get("vmid"))
    if vmid is None and isinstance(r.get("id"), str) and r["id"].startswith(f"{kind}/"):
        vmid = _text(r["id"].partition("/")[2])
    return vmid


def shape_problems(template: str, answer: Any) -> tuple[str, ...]:
    """Why an answer from `template` cannot be read whole. The constructors skip the bad rows, and this
    function names them, so that the caller reads them as a gap. The problems are:
    - a list source that is not a list
    - a bad `/pending` row
    - a `/cluster/resources` row that is not a record
    - a guest row with no vmid to key it"""
    if template == _PERMISSIONS:
        return () if permission_map(answer) is not None else (f"GET {template} answered no permission map",)
    if template != _RESOURCES and template not in _PENDING:
        return ()
    if not isinstance(answer, list):
        return (f"GET {template} answered {type(answer).__name__}, not a list of rows",)
    if template in _PENDING:
        out, seen = [], set()
        for i, r in enumerate(answer):
            key = _pending_key(r)
            if key is None:
                out.append(f"GET {template} row {i} is not a {{key, value, pending}} record")
            elif key in seen:                   # two rows for one key: no one knows which one the guest has
                out.append(f"GET {template} row {i} repeats the key {key}")
            elif any(f in r and r[f] is None for f in ("value", "pending")):
                # Proxmox gives a value or leaves the field out: a row with a null is not a row of Proxmox
                out.append(f"GET {template} row {i} ({key}) carries a null value")
            seen.add(key or "")
        return tuple(out)
    out = []
    for i, r in enumerate(answer):
        if not isinstance(r, dict):
            out.append(f"GET {template} row {i} is {type(r).__name__}, not a record")
        elif r.get("type") in GUEST_KINDS and _guest_vmid(r, r["type"]) is None:
            out.append(f"GET {template} row {i} is a {r['type']} guest with no vmid")
    return tuple(out)


def guests_from_resources(rows: Any) -> tuple[Guest, ...]:
    out = []
    for r in _rows(rows):
        kind = r.get("type")
        if kind not in GUEST_KINDS:
            continue
        vmid = _guest_vmid(r, kind)
        if vmid is None:
            continue
        out.append(Guest(kind=kind, vmid=vmid, node=_text(r.get("node")), name=_text(r.get("name")),
                         status=_text(r.get("status"))))
    return tuple(out)


def permission_map(perms: Any) -> dict[str, dict[str, bool]] | None:
    """`{path: {privilege: propagate}}` from the whole `GET /access/permissions` of the token. None when the
    answer is not a permission map:
    - it is empty, or not a map of maps
    - a value is not a 0 or 1 flag (Proxmox writes 1 or 0, so a null is not one)

    The result keeps a path that holds no privilege (`{"/vms/105": {}}`). A defined key decides its path
    alone, and an empty one is a guest that the token cannot see."""
    if not isinstance(perms, dict) or not perms or not all(isinstance(v, dict) for v in perms.values()):
        return None
    out: dict[str, dict[str, bool]] = {}
    for path, held in perms.items():
        out[str(path)] = {}
        for priv, propagate in held.items():
            if not (isinstance(propagate, bool) or (isinstance(propagate, int) and propagate in (0, 1))):
                return None
            out[str(path)][str(priv)] = bool(propagate)
    return out


def _pending_key(r: Any) -> str | None:
    """The option name of a pending row: a string that is not empty, or None. A number is not an option
    name."""
    key = r.get("key") if isinstance(r, dict) else None
    return (key.strip() or None) if isinstance(key, str) else None


def views_from_pending(rows: Any) -> tuple[dict[str, Any], dict[str, Any]] | None:
    """`GET .../pending` as two configs: (current, next start). None when it is not a list. A key with `delete`
    stays in the current config, because it is still in use, and is not in the next one. A key with
    `pending` takes that value in the next config."""
    if not isinstance(rows, list):
        return None
    current: dict[str, Any] = {}
    after: dict[str, Any] = {}
    for r in rows:
        key = _pending_key(r)
        if key is None:
            continue
        if "value" in r:
            current[key] = r["value"]
        if r.get("delete") not in (None, 0, "0", False):
            continue
        if "pending" in r:
            after[key] = r["pending"]
        elif "value" in r:
            after[key] = r["value"]
    return current, after


def disks_from_config(kind: str, vmid: str, config: Any) -> tuple[Disk, ...]:
    if not isinstance(config, Mapping):
        return ()
    out = []
    for key, val in config.items():
        if not isinstance(key, str) or not isinstance(val, str) or not is_disk_key(key):
            continue
        storage = storage_of_volid(val)
        out.append(Disk(guest=f"{kind}/{vmid}", slot=key, value=val,
                        volid=val.split(",", 1)[0].strip() if storage else None, storage=storage,
                        cdrom="media=cdrom" in val))
    return tuple(sorted(out, key=lambda d: d.slot))


def nics_from_config(kind: str, vmid: str, config: Any) -> tuple[Nic, ...]:
    """The `netN` slots and the bridge that each one names. It compares whole tokens: `bridge=vmbr1` is not
    `bridge=vmbr10`."""
    if not isinstance(config, Mapping):
        return ()
    out = []
    for key, val in config.items():
        if not isinstance(key, str) or not isinstance(val, str) or not _NET_KEY_RE.match(key):
            continue
        bridge = next((t.strip()[len("bridge="):] for t in val.split(",") if t.strip().startswith("bridge=")), "")
        out.append(Nic(guest=f"{kind}/{vmid}", slot=key, bridge=bridge.strip() or None))
    return tuple(sorted(out, key=lambda n: n.slot))


# ---- the estate --------------------------------------------------------------------------------------

class Answer(NamedTuple):
    """The answer of one read: the published GET template, the values of its placeholders, and the data of
    Proxmox (unfenced, with the same fields withheld as at the door)."""

    template: str
    bound: Mapping[str, str]
    data: Any


@dataclass(frozen=True)
class Estate:
    guests: tuple[Guest, ...] = ()
    disks: tuple[Disk, ...] = ()
    nics: tuple[Nic, ...] = ()
    unread: frozenset[str] = frozenset()      # guests whose config is unknown: never "no disks"
    read: frozenset[str] = frozenset()        # the SOURCES templates that built this estate
    malformed: tuple[str, ...] = ()           # answers of the wrong shape: a failed read, never "none"
    permissions: Mapping[str, Mapping[str, bool]] | None = None   # the map of the token, from permission_map

    def sees_every(self, priv: str, base: str) -> bool | None:
        """Whether the token holds `priv` on every entry under `base`, from its whole permission map. For
        example, `VM.Audit` under `/vms` means every guest. None when the map was not read.

        In PVE, a more specific ACL path replaces what a path inherits. So:
        - The most specific defined key on the way to `base` decides: `base`, else its nearest ancestor, up
          to `/`. That key must hold `priv` with propagation.
        - Every key below `base` must hold `priv`, with or without propagation. A key without it is an entry
          that the token cannot see.
        - For `/vms`, each `/pool` key must hold `priv` too. PVE also scopes a guest by the ACL of its pool,
          and the map does not say which guests are in a pool. A key without `priv` can hide a member, so
          the answer is False, the safe side."""
        perms = self.permissions
        if perms is None:
            return None
        on_the_way = [base] + [base[:i] or "/" for i in range(len(base) - 1, -1, -1) if base[i] == "/"]
        decider = next((p for p in on_the_way if p in perms), None)
        if decider is None or perms[decider].get(priv) is not True:
            return False
        below = [base.rstrip("/") + "/"]
        if base == "/vms":
            below.append("/pool/")
        return all(priv in held for p, held in perms.items()
                   if any(p.startswith(b) for b in below) or (base == "/vms" and p == "/pool"))


def build(answers: Iterable[Answer]) -> Estate:
    """An `Estate` from the answers that the caller read: any subset of SOURCES, in any order. It refuses an
    answer from another template, because then a judge declares a read that nothing uses."""
    guests: dict[str, Guest] = {}
    configs: dict[str, list[Any]] = {}      # a config from `/pending` (a Mapping), or the data of a config read
    read: set[str] = set()
    malformed: list[str] = []
    permissions = None
    for a in answers:
        if a.template not in SOURCES:
            raise ValueError(f"the estate is not built from {a.template}; it reads {', '.join(SOURCES)}")
        read.add(a.template)
        malformed += shape_problems(a.template, a.data)
        if a.template == _RESOURCES:
            for g in guests_from_resources(a.data):
                guests.setdefault(g.key, g)
        elif a.template == _PERMISSIONS:
            permissions = permission_map(a.data)
        else:
            kind = a.template.split("/")[3]
            vmid, node = str(a.bound.get("vmid", "")), _text(a.bound.get("node"))
            guests.setdefault(f"{kind}/{vmid}", Guest(kind=kind, vmid=vmid, node=node))
            # a pending answer that is not a list gives no config; `malformed` names it above
            views = (views_from_pending(a.data) or ()) if a.template in _PENDING else (a.data,)
            configs.setdefault(f"{kind}/{vmid}", []).extend(views)
    disks, nics, unread, ordered = [], [], set(), []
    for key, g in guests.items():
        # An empty config is a failed read: a real guest config is never empty.
        landed = [config for config in configs.get(key, ()) if isinstance(config, Mapping) and config]
        if not landed:
            unread.add(key)
            ordered.append(g)
            continue
        seen_disks: dict[tuple[str, str], Disk] = {}
        seen_nics: dict[tuple[str, str | None], Nic] = {}
        malformed += sorted({f"{key} {k} is a disk key whose value is {type(v).__name__}, not a volume"
                             for config in landed for k, v in config.items()
                             if isinstance(k, str) and is_disk_key(k) and v is not None and not isinstance(v, str)})
        for config in landed:           # the union of the configs: a disk that one config names is the guest's
            seen_disks.update(((d.slot, d.value), d) for d in disks_from_config(g.kind, g.vmid, config))
            seen_nics.update(((n.slot, n.bridge), n) for n in nics_from_config(g.kind, g.vmid, config))
        disks += sorted(seen_disks.values(), key=lambda d: (d.slot, d.value))
        nics += sorted(seen_nics.values(), key=lambda n: (n.slot, n.bridge or ""))
        boot = next((b for config in landed if (b := boot_slot(config, g.kind))), None)
        # With no name from `/cluster/resources`, use the name from the guest config. A guest writes both names.
        name = g.name or next((n for config in landed if (n := _text(config.get("name" if g.kind == "qemu"
                                                                         else "hostname")))), None)
        ordered.append(Guest(**{**g.__dict__, "boot": boot, "name": name}))
    return Estate(guests=tuple(ordered), disks=tuple(disks), nics=tuple(nics), unread=frozenset(unread),
                  read=frozenset(read), malformed=tuple(malformed), permissions=permissions)
