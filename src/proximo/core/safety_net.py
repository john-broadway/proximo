"""The safety snapshot before a rollback: what the storage of a guest allows, and the act.

A rollback discards all changes after the snapshot. Proxmox publishes no read of a guest to capture first,
so the safety net is another snapshot (`records/undo.toml` [net]). Two things can stop it, each judged on a
different set of volumes.

1. The net would block the rollback. pve-guest-common `AbstractConfig::snapshot_rollback` runs
   `__snapshot_rollback_vol_possible` through `foreach_volume` on the config of the snapshot to roll back to.
   It does not use `include_unused`. `__snapshot_rollback_vm_start` handles the `vmstate` of a VM. Qemu skips
   CD-ROM drives. The volume keys of a VM are its drive names, and those of a container are `rootfs` and
   `mp0..mp255`. So only the disks of that snapshot can refuse the rollback. A volume that it does not hold
   (an `unused0` from move-disk, a later disk, a vmstate) never can.
   The storage plugin refuses when a newer snapshot exists:
   - zfspool, zfs: `volume_rollback_is_possible` dies "not most recent snapshot". ZFSPlugin (type `zfs`)
     inherits ZFSPoolPlugin and overrides nothing of it. These types block.
   - dir, nfs, cifs, glusterfs, cephfs, lvm: the same check, but only with the `snapshot-as-volume-chain`
     flag of the storage, because Plugin.pm returns 1 without it. These types block with the flag.
   - lvmthin, btrfs: they never block. btrfs returns 1, and thin LVM rolls back past newer snapshots.
   - rbd: it never blocks. RBDPlugin overrides nothing, and its `options` do not list
     `snapshot-as-volume-chain`, so the flag cannot be set and the check returns 1.
   - another type: not settled.
2. The net cannot be taken. The safety snapshot covers the volumes of the current config (the same keys, no
   unused). `Plugin.pm volume_snapshot` dies "can't snapshot this image format" for a file-based volume that
   is not `.qcow2` (or `.qed` without the chain flag). Thick LVM makes a snapshot only as a `.qcow2` chain.
   A `.subvol` on a directory cannot. Then no safety snapshot is possible, and the plan and the receipt say so.

If a storage cannot be read or is not settled, Proximo takes the net. The rollback then refuses and does not
revert without a way back, so it fails closed. The node storage list of the datacenter manager is a status
list and never holds the chain flag. A storage whose flag cannot be read is not settled for the types that
need it. The output names types, not storage names, because a receipt holds it.

The first part of this file is pure: it judges the storage. The second part acts:
- the view of the net that a plan shows
- the gates of the snapshot
- `_take_snapshot_first`, which takes the snapshot and waits for it before the rollback

The engine gives `execute` to each function here that reads or acts.
"""
from __future__ import annotations

import contextlib
import os
import re
import time
from collections.abc import Callable, Mapping
from typing import Any, cast

from proximo.core import (
    arguments,
    gates,
    governance,
    ledger_row,
    path_check,
)
from proximo.core.row import Row, Verdict
from proximo.errors import ProximoError
from proximo.secret_file import RECEIPT_TEXT, safe_exception_text
from proximo.vendor import wire
from proximo.vendor.wire_error import wire_error


class _Token:
    """A private sentinel. `execute` takes two guarded keywords, `judging` and `rate_prepaid`. For each one, it
    accepts only the object that this module defines. It refuses a boolean, a string, a number or a copy. Thus
    only code that names the object can pass it, and `tests/core/test_net_reads_taint_nothing.py` checks the
    call sites in the engine. A boolean flag is not safe here, because a caller could send one."""

    __slots__ = ("name",)

    def __init__(self, name: str) -> None:
        self.name = name

    def __repr__(self) -> str:
        return f"<{self.name}>"

    def __bool__(self) -> bool:
        raise TypeError(f"{self.name} is a sentinel, not a flag")


JUDGING = _Token("judging")          # a read of the engine for a verdict: it marks and keeps nothing
PREPAID = _Token("rate_prepaid")     # for the safety snapshot: its rate slots were taken with those of its act

BLOCKS_ALWAYS = frozenset({"zfspool", "zfs"})
FILE_BASED = frozenset({"dir", "nfs", "cifs", "glusterfs", "cephfs"})
BLOCKS_WITH_CHAIN = FILE_BASED | {"lvm"}
ALWAYS_SNAPSHOTTABLE = frozenset({"zfspool", "zfs", "lvmthin", "btrfs", "rbd"})
NEVER_BLOCKS = frozenset({"lvmthin", "btrfs", "rbd"})
CHAIN_FLAG = "snapshot-as-volume-chain"

#: The config keys that name a volume, as PVE iterates them for a snapshot: the drives of a VM (disks, EFI
#: and TPM state; the code below skips a CD-ROM) and the root and mount points of a container. Not the unused
#: volumes that a detach left, and not the `vmstate` of a snapshot.
_VOLUME_KEY = re.compile(r"^(?:(?:ide|sata|scsi|virtio|efidisk|tpmstate|mp)\d+|rootfs)$")
_VOLUME = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*):([^,\s]+)")

BLOCKED_SENTENCE = ("on this storage a safety snapshot would block the rollback, so none is taken; "
                    "take a backup first if you need a way back")
IMPOSSIBLE_SENTENCE = ("no safety snapshot is possible on this guest, so none is taken; "
                       "take a backup first if you need a way back")


def truthy(value: Any) -> bool:
    return value is True or (isinstance(value, int) and not isinstance(value, bool) and value == 1) or \
        (isinstance(value, str) and value.strip().lower() in ("1", "true", "yes", "on"))


def volumes_of(config: Any) -> tuple[list[tuple[str, str]], int]:
    """([(storage id, volume name)], count of volume values that could not be read). It reads the config of a guest
    or of a snapshot, on the keys that PVE iterates. A CD-ROM and `none` are no volume. A bind mount or a
    passthrough device has no storage, so it counts as unread."""
    out: list[tuple[str, str]] = []
    unread = 0
    if not isinstance(config, Mapping):
        return out, unread
    for key, value in config.items():
        if not _VOLUME_KEY.match(str(key)) or not isinstance(value, str):
            continue
        if "media=cdrom" in value or value.strip() == "none":
            continue
        if m := _VOLUME.match(value):
            out.append((m.group(1), m.group(2)))
        else:
            unread += 1
    return out, unread


def device_mounts(config: Any) -> int:
    """The count of volume values in a config that are a path, not a storage volume: an LXC bind or device
    mount, a qemu passthrough disk. PVE cannot snapshot a guest that has one, because `has_feature` checks each
    mount point or drive, and `volume_has_feature` answers undef for a path."""
    if not isinstance(config, Mapping):
        return 0
    return sum(1 for key, value in config.items()
               if _VOLUME_KEY.match(str(key)) and isinstance(value, str) and value.lstrip().startswith("/")
               and "media=cdrom" not in value)


def blocks(stype: Any, chain: Any, visible: bool) -> bool | None:
    """True if a safety snapshot would block a rollback on this storage, False if not, None if that is not
    settled. `visible` says if this product can show the chain flag."""
    if stype in BLOCKS_ALWAYS:
        return True
    if stype in NEVER_BLOCKS:
        return False
    if stype in BLOCKS_WITH_CHAIN:
        return truthy(chain) if visible else None
    return None


def can_snapshot(stype: Any, volname: str) -> bool | None:
    """True if the safety snapshot can include this volume of the current config, False if not, None if the
    storage type is not settled. File-based and thick LVM storage can snapshot only a `.qcow2`:
    `Plugin.pm volume_has_feature` lists `snapshot` only for qcow2, and the API asks it before
    `volume_snapshot`, so a `.qed` is refused."""
    if stype in ALWAYS_SNAPSHOTTABLE:
        return True
    if stype in FILE_BASED or stype == "lvm":
        return volname.endswith(".qcow2")
    return None


def _type_of(definition: Any) -> str | None:
    """The storage type of a definition, only if it is text. The vendor can send a list or a mapping there, and
    an unhashable value would crash a set test. Such a value is no type, so it reads as not settled."""
    stype = definition.get("type") if isinstance(definition, Mapping) else None
    return stype if isinstance(stype, str) and stype else None


JUDGEMENT_FAILED = "the storage judgement failed"


def judge_blocking(volumes: list[tuple[str, str]], definitions: Mapping[str, Mapping[str, Any]] | None,
                   visible: bool) -> dict[str, list[str]]:
    """{blocked: [types], unsettled: [reasons]} for the volumes that a rollback restores (those of the snapshot
    to roll back to)."""
    blocked: set[str] = set()
    unsettled: set[str] = set()
    for sid in sorted({s for s, _ in volumes}):
        d = (definitions or {}).get(sid)
        stype = _type_of(d)
        verdict = blocks(stype, d.get(CHAIN_FLAG) if isinstance(d, Mapping) else None, visible) if stype else None
        if verdict is True:
            blocked.add(str(stype))
        elif verdict is None:
            unsettled.add(_why_unsettled(stype, visible))
    return {"blocked": sorted(blocked), "unsettled": sorted(unsettled)}


DEVICE_REASON = "a bind mount or passthrough device that is not a storage volume"


def judge_snapshottable(volumes: list[tuple[str, str]], definitions: Mapping[str, Mapping[str, Any]] | None,
                        devices: int = 0) -> dict[str, list[str]]:
    """{cannot: [reasons], unsettled: [reasons]} for the volumes of the current config, which the safety
    snapshot would include. `devices` is the count of path mounts among them."""
    cannot: set[str] = {DEVICE_REASON} if devices else set()
    unsettled: set[str] = set()
    for sid, vol in volumes:
        d = (definitions or {}).get(sid)
        stype = _type_of(d)
        verdict = can_snapshot(stype, vol) if stype else None
        if verdict is False:
            cannot.add(f"{stype}: a volume in a format that cannot be snapshotted")   # False only for FILE_BASED/lvm
        elif verdict is None:
            unsettled.add(_why_unsettled(stype, True))
    return {"cannot": sorted(cannot), "unsettled": sorted(unsettled)}


#: The storage types that this module names. It prints each other type as "other storage type". The type
#: string comes from a vendor answer and reaches the caller, so Proximo chooses it from this closed set and
#: never copies it. For this reason, the reads of the net taint nothing.
KNOWN_TYPES = (BLOCKS_ALWAYS | BLOCKS_WITH_CHAIN | NEVER_BLOCKS | ALWAYS_SNAPSHOTTABLE
               | frozenset({"iscsi", "iscsidirect", "pbs", "zfs", "lvm", "lvmthin", "dir", "nfs"}))


def _why_unsettled(stype: Any, visible: bool) -> str:
    if stype in BLOCKS_WITH_CHAIN and not visible:
        return f"{stype} (its snapshot-as-volume-chain setting is not readable here)"
    if not stype:
        return "unknown"
    return str(stype) if stype in KNOWN_TYPES else "other storage type"


# ---- The safety snapshot before a change ---------------------------------------------------------

def _read_data(product: str, template: str, values: Mapping[str, Any], config: Any, ledger_config: Any,
               execute: Callable[..., dict[str, Any]], extra: Mapping[str, Any] | None = None) -> Any:
    """The data of a governed GET that the safety net needs. `execute` records it, hides secrets and gives the
    whole data. It is a `judging` read, so it taints nothing. It raises if the product serves no such read, or
    if the envelope is not whole (`whole_data`)."""
    r = governance.table().get((product, "GET", template))
    if r is None or r.gate or r.excluded:
        raise ProximoError(f"{product} publishes no GET {template} this door serves")
    env = execute(r, dict(extra or {}), config=config, path=arguments.fill(template, values),
                  ledger_config=ledger_config,
                  fields="all",
                  judging=JUDGING, evaluating=True)    # a read for a verdict, never for a model
    return gates.whole_data(env)


def _storage_definitions(row: Row, where: Mapping[str, Any], node: Any, config: Any,
                         ledger_config: Any, execute: Callable[..., dict[str, Any]]) -> tuple[dict[str, Any] | None,
                                                                                              bool]:
    """(the storage definitions by id, True if this product can show the chain flag). PVE publishes them at
    `GET /storage`, with the flag. PDM publishes only the storage status list of a node. That list needs the
    node and never holds `snapshot-as-volume-chain`, so the types that need the flag are not settled."""
    if row.product == "pve":
        listing, visible = _read_data("pve", "/storage", {}, config, ledger_config, execute), True
    elif node:
        listing, visible = _read_data(row.product, "/pve/remotes/{remote}/nodes/{node}/storage",
                                      {**where, "node": node}, config, ledger_config, execute), False
    else:
        return None, False
    if not isinstance(listing, list):
        return None, visible
    return {e["storage"]: e for e in listing if isinstance(e, dict) and isinstance(e.get("storage"), str)}, visible


def _net_view(row: Row, args: Mapping[str, Any], called: str, config: Any, ledger_config: Any,
              execute: Callable[..., dict[str, Any]]) -> dict[str, Any]:
    """What the safety net of a rollback will do, from governed reads (records/undo.toml [net]). The module
    docstring says what stops a net. The keys are these:
    - `take`: take a snapshot first.
    - `why`: the sentence for the plan and the receipt if none is taken or the storage is not settled.
    - `exists`: the snapshot to roll back to is on the guest (True, False, or None if not read).
    - `blocked`, `cannot`, `unsettled`: storage types and reasons, never names.
    - `running`: the state of the guest now.
    - `node`.

    It checks the snapshot to roll back to before it takes any snapshot. Otherwise a rollback to an absent
    snapshot would first create a real one. A failed read or a storage that is not settled takes the net, and
    says so."""
    view: dict[str, Any] = {"take": True, "why": None, "exists": None, "blocked": [], "cannot": [],
                            "unsettled": [], "running": None, "node": None}
    if not gates.undo_enabled():
        view.update(take=False, why=f"{gates.UNDO_ENV}=off: the operator turned every safety net off; "
                                    "nothing is captured before this rollback")
        return view
    try:
        where = arguments.bind(row, called)
        snap = governance._at(row.product, cast(Mapping[str, str], row.net)["snapshot"])
    except ProximoError:
        view["why"] = "storage not read: the path is a template"
        return view
    if "{" in called or snap.path.rpartition("/")[2] != "snapshot":
        view["why"] = "storage not read: the path is a template"
        return view
    base = snap.path.removesuffix("/snapshot")
    node = args.get("node") if isinstance(args.get("node"), str) else None
    view["node"] = node
    extra = {"node": node} if node and "node" in snap.params and "node" not in where else {}

    def read(template: str, **more: Any) -> Any:
        """A governed GET of this guest. It sends `node` if the caller named it, and each value in `more` that the
        read publishes. The config read of PDM requires `state`."""
        params = governance.table()[(row.product, "GET", template)].params
        return _read_data(row.product, template, where, config, ledger_config, execute,
                          {k: v for k, v in {**extra, **more}.items() if k in params})

    try:
        listed = read(snap.path)
        names = {e.get("name") for e in listed if isinstance(e, dict)} if isinstance(listed, list) else None
        view["exists"] = None if names is None else where.get("snapname") in names
    except Exception:
        view["exists"] = None
    if view["exists"] is not True:
        view["why"] = None if view["exists"] is False else _snapshot_unconfirmed()
        return view
    _judge_storage(view, row, read, base, where, node, config, ledger_config, execute)
    for status_t in (base + "/status/current", base + "/status"):
        if (row.product, "GET", status_t) in governance.table():
            with contextlib.suppress(Exception):
                state = read(status_t)
                st = state.get("status") if isinstance(state, dict) else None
                view["running"] = True if st == "running" else False if st == "stopped" else None
            break
    if view["cannot"]:
        view.update(take=False, why=f"{IMPOSSIBLE_SENTENCE} ({'; '.join(view['cannot'])})")
    elif view["blocked"]:
        view.update(take=False, why=f"{BLOCKED_SENTENCE} ({', '.join(view['blocked'])})")
    elif view["unsettled"]:
        view["why"] = (f"storage not settled ({', '.join(view['unsettled'])}): the safety snapshot is taken, and "
                       "if the storage refuses the rollback because of it the rollback fails and the "
                       "snapshot stays")
    return view


def _snapshot_unconfirmed() -> str:
    return ("could not confirm the snapshot to roll back to is on this guest: the rollback is refused "
            "unless it can be confirmed when it runs")


def _judge_storage(view: dict[str, Any], row: Row, read: Any, base: str, where: Mapping[str, Any], node: Any,
                   config: Any, ledger_config: Any, execute: Callable[..., dict[str, Any]]) -> None:
    """Fill `blocked`, `cannot` and `unsettled`. Only the volumes of the snapshot to roll back to can block
    the rollback. The safety snapshot needs each volume of the current config to support a snapshot. A failed
    read is never ignored: it is not settled."""
    unsettled: set[str] = set()
    snap_vols: list[tuple[str, str]] = []
    cur_vols: list[tuple[str, str]] = []
    devices = 0
    try:
        # The config of a snapshot has no pending section. PDM requires `state` on this read and turns
        # `active` into the `current` of PVE, which PVE refuses beside `snapshot` (400; seen on PDM 1.2 with the
        # sweep of 0.60.0, each rollback through PDM read "not settled"). `pending` reads the snapshot. PVE
        # publishes no `state`, and `read` sends only what the path publishes.
        snap_vols, unread = volumes_of(read(base + "/config", state="pending", snapshot=where["snapname"]))
        if unread:
            unsettled.add("a volume of the snapshot that names no storage")
    except Exception:
        unsettled.add("the snapshot's own config could not be read")
    try:
        # The PVE snapshot uses the main section of the config, not the pending one. So on PVE the read asks
        # `current=1`: without it, the answer merges `pending` and drops pending deletes. PDM publishes
        # `state`, and `read` sends only what the path publishes.
        current = read(base + "/config", state="active", current=True)
        cur_vols, unread = volumes_of(current)
        devices = device_mounts(current)
        if unread > devices:
            unsettled.add("a volume of the guest that names no storage")
    except Exception:
        unsettled.add("the guest's config could not be read")
    try:
        defs, visible = _storage_definitions(row, where, node, config, ledger_config, execute)
    except Exception:
        defs, visible = None, row.product == "pve"
    try:
        blocking = judge_blocking(snap_vols, defs, visible)
        snapshottable = judge_snapshottable(cur_vols, defs, devices)
    except Exception:   # noqa: BLE001 -- if the judgement cannot finish, it is not settled (take the net), not a crash
        blocking, snapshottable = {"blocked": [], "unsettled": []}, {"cannot": [], "unsettled": []}
        unsettled.add(JUDGEMENT_FAILED)
    view["blocked"], view["cannot"] = blocking["blocked"], snapshottable["cannot"]
    view["unsettled"] = sorted({*unsettled, *blocking["unsettled"], *snapshottable["unsettled"]})


def _net_signature(view: Mapping[str, Any]) -> str:
    """What the plan says about the net, in one word that the consent id includes: taken, skipped or off."""
    if not gates.undo_enabled():
        return "off"
    return "taken" if view["take"] else "skipped"


_NET_SIGNATURES = ("taken", "skipped", "off")


#: The plan and the call say this sentence for a rollback to a snapshot that the guest does not have.
ABSENT_SENTENCE = ("undo unavailable: the snapshot to roll back to is not on this guest; nothing was taken "
                   "and the rollback was not run")


def _net_verdict(row: Row, path: str | None, args: Mapping[str, Any], config: Any, ledger_config: Any, v0: Verdict,
                 view: Mapping[str, Any]) -> Verdict:
    """The verdict of a rollback with a net, after the reads of the net. `govern` ran without its two consent
    checks, because their id depends on the net. This function checks consent against the id that includes what
    the plan said about the net. A grant for "a safety snapshot is taken" does not cover a rollback that runs
    with none. An example is a rollback after the storage of the guest changed."""
    if not v0.allowed:
        return v0
    if gates.undo_enabled() and view["exists"] is False:       # what `_gate_net` refuses, the plan refuses
        return Verdict(False, ABSENT_SENTENCE, "arguments")
    ledger_dir = governance._ledger_directory(ledger_config)
    called = path_check.canonical(path) if path else row.path
    # `govern` already applied TAINT-FORBID, and the reads of the net taint nothing. The check for
    # TAINT-REQUIRE-CONSENT runs here with the consent check.
    if (refusal := gates.taint_consent_refusal(ledger_dir)) is not None:
        detail = dict(refusal.detail)
        if gates.taint_mandatory(ledger_dir):
            detail["taint_required"] = True
        return Verdict(False, refusal.reason, refusal.needs, v0.consent_id, detail)
    view_take = bool(view["take"]) and gates.undo_enabled()
    called_path = path if path and "{" not in path else None
    if view_take and called_path is not None and "snap" not in view and view.get("exists") is not False:
        snap = _net_snapshot(row, called, dict(args))
        wall = _snapshot_wall(row, snap, config, ledger_config, v0)
        if wall is not None:
            return wall
        if isinstance(view, dict):
            view["snap"] = snap
    url = config.base_url or ""

    def consent_id_for(sig: str) -> str:
        return gates.consent_id(row.product, row.method, row.path, called, dict(args), url=url, net=sig)

    sig = _net_signature(view)
    cid = consent_id_for(sig)
    refusal = gates.consent_refusal(cid, ledger_dir or ".")
    if refusal is None:
        return Verdict(True, "mutate", consent_id=cid)
    reason = refusal.reason
    if any(gates.consent_state(consent_id_for(alt), ledger_dir or ".") in ("granted", "advisory")
           for alt in _NET_SIGNATURES if alt != sig):
        reason = ("the safety net changed since the plan (a grant was approved for a rollback with a different "
                  f"net, and it now reads {sig}); plan again")
    return Verdict(False, reason, "consent", cid, {**refusal.detail, "consent_id": cid})


def _slots(view: Mapping[str, Any] | None) -> int:
    """The budget slots that a call costs: two if it takes a safety snapshot first (the act and the snapshot are
    two changes), else one."""
    return 2 if view is not None and view.get("take") and view.get("snap") else 1


def _has_api_net(row: Row) -> bool:
    """True for a rollback on the API: Proximo takes its net without a request (records/undo.toml [net])."""
    return bool(row.net and row.wire != "ssh")


def _net_snapshot(row: Row, called: str, args: Mapping[str, Any]) -> dict[str, Any]:
    """The safety snapshot that a call will take. Proximo builds it before it spends anything, so that the gates
    of the snapshot can refuse first. It holds these things:
    - the snapshot row of the vendor and its concrete path
    - a new name
    - a description that names the act
    - the node that the caller named, if any

    PDM takes the node as an optional hint. A snapshot on another node than the rollback would be no net."""
    where = arguments.bind(row, path_check.canonical(called))
    snap = governance._at(row.product, cast(Mapping[str, str], row.net)["snapshot"])
    name = "proximo_" + time.strftime("%Y%m%dT%H%M%S", time.gmtime()) + "_" + os.urandom(2).hex()
    act = "command" if row.wire == "ssh" else "rollback"
    asked = {"node": args["node"]} if args.get("node") and "node" in snap.params and "node" not in where else {}
    return {"row": snap, "path": arguments.fill(snap.path, where), "name": name, "act": act,
            "args": {"snapname": name,
                     "description": f"before a governed {act} ({ledger_row.intent_id(called)[:12]})", **asked}}


def _snapshot_wall(row: Row, snap: Mapping[str, Any], config: Any, ledger_config: Any, v0: Verdict) -> Verdict | None:
    """Run the governance of the safety snapshot (arm, FORBID on its arguments, contain, taint) before
    the act spends anything. A gate that only the snapshot meets (`FORBID=description=`) must refuse the act
    with its grant unspent, and the plan must show it. None if the snapshot can be taken."""
    try:
        v = governance.govern(snap["row"], config=config, path=snap["path"], args=dict(snap["args"]),
                              ledger_config=ledger_config,
                   consent_covered=True)
    except ProximoError as exc:
        v = Verdict(False, str(exc), "path")
    if v.allowed:
        return None
    return Verdict(False, f"undo unavailable: the safety snapshot before this {snap['act']} would be refused "
                          f"({v.reason}); the {snap['act']} was not run. Nothing was sent to the vendor",
                   v.needs or "undo", v0.consent_id, dict(v.detail))


def _shell_net_verdict(row: Row, args: Mapping[str, Any], path: str | None, config: Any, ledger_config: Any,
                       verdict: Verdict) -> Verdict:
    """For the plan of a shell command with `snapshot=true`, show the gates of the snapshot."""
    if not (verdict.allowed and row.net and _snapshot_on(row, dict(args)) and path and "{" not in path):
        return verdict
    return _snapshot_wall(row, _net_snapshot(row, path, args), config, ledger_config, verdict) or verdict


def _net_of_id(row: Row, verdict: Verdict, called: str, config: Any, args: Mapping[str, Any],
               view: Mapping[str, Any]) -> str:
    """The net word in the consent id of the verdict, or "" if it has none. A refusal made before the net was
    judged has the plain id."""
    sig = _net_signature(view)
    with_net = gates.consent_id(row.product, row.method, row.path, called, dict(args),
                                url=ledger_row._remote_url(row, config),
                                net=sig)
    return sig if with_net == verdict.consent_id else ""


def _gate_net(row: Row, called: str, submitted: Mapping[str, Any], args: Mapping[str, Any], config: Any,
              ledger_config: Any, ran_on: ledger_row.RanOn, v0: Verdict,
              execute: Callable[..., dict[str, Any]]) -> tuple[Verdict, dict[str, Any] | None]:
    """The part of `execute` that runs before it spends the grant or takes a rate slot. It does these things:
    - It reads the net.
    - It refuses a snapshot to roll back to that is absent, and takes nothing.
    - It runs the gates of the safety snapshot.
    - It checks consent against the net as it reads now.

    A refusal goes into the ledger and sends nothing. A call with no net passes, for example a shell command
    without `snapshot=true`. For a shell command with a snapshot, this step runs only the gates of the snapshot."""
    if not row.net or (row.wire == "ssh" and args.get("snapshot") is not True):
        return v0, None
    if row.wire == "ssh":
        snap = _net_snapshot(row, called, args)
        view: dict[str, Any] = {"take": True, "snap": snap, "node": None, "running": True, "why": None}
        verdict = _snapshot_wall(row, snap, config, ledger_config, v0) or v0
    else:
        view = _net_view(row, args, called, config, ledger_config, execute)
        if gates.undo_enabled() and view["exists"] is not True:
            absent = view["exists"] is False
            reason = (ABSENT_SENTENCE if absent else
                      "undo unavailable: could not confirm the snapshot to roll back to is there; nothing was "
                      "taken and the rollback was not run")
            ledger_row.write(ledger_config, "refuse", row, outcome="refused",
                    detail={"reason": reason, "needs": "arguments" if absent else "undo"}, called=called,
                    ran_on=ran_on)
            raise ProximoError(reason)
        verdict = _net_verdict(row, called, submitted, config, ledger_config, v0, view)
    if not verdict.allowed:
        # A consent refusal keeps what it proposed, with the net word, for `consent show`.
        net = _net_of_id(row, verdict, called, config, submitted, view) if verdict.needs == "consent" else ""
        proposed = ledger_row._proposed(row, verdict, called, config, submitted,
                                        net) if verdict.needs == "consent" else {}
        ledger_row.write(ledger_config, "refuse", row, outcome="refused",
                detail={"reason": verdict.reason, "needs": verdict.needs, **verdict.detail, **proposed},
                called=called, ran_on=ran_on)
        raise ProximoError(verdict.reason)
    return verdict, view


def _plan_net_view(row: Row, args: Mapping[str, Any], path: str | None, config: Any, ledger_config: Any,
                   verdict: Verdict, execute: Callable[..., dict[str, Any]]) -> dict[str, Any]:
    """The view of the net of a rollback for the plan. It reads if the path is concrete and the refusal is not for
    the arguments or a held line. Else it says what it can without a read."""
    on = gates.undo_enabled()
    if verdict.needs in ("arguments", "held") or not path or "{" in path:
        return {"take": on, "exists": None, "blocked": [], "cannot": [], "unsettled": [], "why": (
            "storage not read: the path is a template" if on else
            f"{gates.UNDO_ENV}=off: the operator turned every safety net off; nothing is captured before "
            "this rollback")}
    return _net_view(row, args, path, config, ledger_config, execute)


def _safety_net_plan(row: Row, view: Mapping[str, Any]) -> dict[str, Any]:
    """The `safety_net` (and `also`) of the plan of a rollback. Nobody asks for this net and nobody can skip it,
    so the plan says what it will do, or why not, before the operator approves."""
    net: dict[str, Any] = {"taken": bool(view["take"] and view["exists"] is not False),
                           **({"why": view["why"]} if view["why"] else {}),
                           **({"snapshot_exists": view["exists"]} if view["exists"] is not None else {}),
                           **({"unsettled": view["unsettled"]} if view["unsettled"] else {})}
    if view["exists"] is False:
        net["why"] = "the snapshot to roll back to is not on this guest: the rollback would fail, and nothing is taken"
    out: dict[str, Any] = {"safety_net": net}
    if net["taken"]:
        snap = governance._at(row.product, cast(Mapping[str, str], row.net)["snapshot"])
        out["also"] = {"method": snap.method, "published_path": snap.path,
                       "consent": "covered by this plan's grant",
                       "why": "a rollback takes a safety snapshot of the guest first and waits for it; if it "
                              "does not land, the rollback is not run"}
    return out


def _snapshot_on(row: Row, args: dict[str, Any]) -> bool:
    """True if a shell command takes its net first. The caller asks with `snapshot`, read as `execute` reads it
    (the "true" of the CLI too). If `execute` refuses the value, the plan names no snapshot. The net on the API
    needs no request (`_net_view`)."""
    if not row.net or row.wire != "ssh" or "snapshot" not in args:
        return False
    try:
        return arguments.coerce_args(row, {"snapshot": args["snapshot"]})["snapshot"] is True
    except ProximoError:
        return False


def _allow_net_of_own_container(row: Row, path: str | None, cmd: Row, called: str) -> None:
    """Allow the one consent exemption. The consent id of the snapshot hashes a new snapname, so no one can
    place a grant for it first. With consent on, snapshot=true could then never pass. So the snapshot uses the
    consent of the command. It can do so only if it is the one that the `net` of the command names, on the same
    node and vmid."""
    try:
        # The path of the snapshot row on the node and vmid of the command.
        own = arguments.fill(row.path, arguments.bind(cmd, called))
    except ProximoError:
        own = None
    # Compare the literal path, not only the bound values. Else a call to any path of the same shape on the same
    # container would skip consent.
    if (not cmd.net or cmd.net["snapshot"] != f"{row.method} {row.path}"
            or path is None or path_check.canonical(path) != own):
        raise ProximoError("a consent exemption covers only the snapshot guarding its own container command")


SNAPSHOT_WAIT = 120     # seconds to wait for the snapshot task


def _take_snapshot_first(row: Row, called: str, config: Any, ledger_config: Any, intent: str,
                    ran_on: ledger_row.RanOn, consent_id: str | None, view: Mapping[str, Any],
                    execute: Callable[..., dict[str, Any]]) -> dict[str, Any]:
    """UNDO for a container command with `snapshot=True` and for a rollback (undo.toml [net]). The snapshot is
    a governed change of its own: the snapshot create of the vendor through `execute` (armed,
    recorded, waited). `_net_snapshot` builds it and `_snapshot_wall` runs its gates before anything is spent.
    If the task does not finish OK (or with `WARNINGS: n`, which means it completed), Proximo refuses the act.
    The capture names the snapshot and the rollback of the vendor, so `undo <id>` puts the guest back."""
    where = arguments.bind(row, path_check.canonical(called))
    net = cast(Mapping[str, str], row.net)
    snap = view["snap"]
    name, act = snap["name"], snap["act"]

    def refused(why: str, exc: BaseException | None = None, upid: Any = None, kept: str | None = None) -> ProximoError:
        # The message depends on whether Proximo sent the snapshot request. If it did, the snapshot may exist, so
        # the message names it. If not (a gate, a grant, the rate cap, a connection that did not open), nothing
        # was sent. In both cases, with consent on, the approval is spent. Proximo never sent the act.
        sent = True if exc is None else bool(getattr(exc, "wire_sent", False))
        tail = (f"The snapshot request was SENT, named {name}: if the vendor created it anyway it is still on the "
                f"guest, and deleting it is yours. The {act} was not run; where consent is enforced, the approval "
                "for this call is spent" if sent else
                "Nothing was sent to the vendor; where consent is enforced, the approval for this call is spent")
        def said(w: str) -> str:
            return (f"undo unavailable: the snapshot before this {act} did not land ({w}); the {act} was not run. "
                    f"{tail}")
        reason = said(why)
        ledger_row.write(ledger_config, "refuse", row, outcome="refused",   # `kept`: the bounded copy for the ledger
                detail={"reason": said(kept if kept is not None else why), "needs": "undo",
                        **({"snapshot": name} if sent else {}),
                        **({"upid": ledger_row._theirs(str(upid))} if upid else {}),
                        **(wire_error(exc) if exc else {})},
                called=called, ran_on=ran_on)
        failure = ProximoError(reason)
        failure.snapshot_sent = sent                       # type: ignore[attr-defined]
        return failure

    try:
        out = execute(snap["row"], dict(snap["args"]), config=config, path=snap["path"], ledger_config=ledger_config,
                      wait=SNAPSHOT_WAIT, net_of=(row, called, consent_id), rate_prepaid=PREPAID)
    except Exception as exc:
        said = wire.vendor_words(exc)               # the reason from the vendor, if it answered an error status
        raise refused(said or safe_exception_text(exc, paths=True), exc,
                      kept=ledger_row._theirs(said) if said else
                      safe_exception_text(exc, paths=True, limit=RECEIPT_TEXT)) from exc
    task = out.get("task") or {}
    if not task.get("succeeded"):
        # Use a fixed word, never the exit status of the task. The text of the vendor can hold output of a guest
        # agent (a freeze hook), and only fixed words reach the caller and the ledger. The row holds the task id
        # (from the vendor, not the guest), so a person can read the real status.
        word = ("the vendor's task ended in an error" if task.get("finished")
                else "the vendor's task did not finish in time" if task.get("timed_out")
                else "the vendor's task was not seen to finish")
        raise refused(word, upid=task.get("upid"))
    method, _, template = net["rollback"].partition(" ")
    rollback = f"{method} {arguments.fill(template, {**where, 'snapname': name})}"
    # The state of the guest when Proximo took the net. An undo puts the guest back to that state. A container
    # command runs in a running container. An unread state is None.
    running, node = view.get("running"), view.get("node")
    try:
        point = ledger_row.write(ledger_config, "undo_point", row, outcome="undo_point",
                        detail={"snapshot": name, "rollback": rollback, "intent": intent,
                                "product": row.product, "upid": task.get("upid"), "running": running,
                                **({"node": node} if node else {})},
                        called=called, required=True, ran_on=ran_on)
    except Exception as exc:
        raise ProximoError(f"the safety snapshot {name} landed but its receipt could not be written "
                           f"({safe_exception_text(exc, paths=True)}); the {act} was not run and the snapshot is "
                           "still on the guest") from exc
    return {"captured": True, "snapshot": name, "rollback": rollback, "running": running,
            **({"note": view["why"]} if view.get("why") else {}),
            "id": str((point or {}).get("entry_hash", ""))[:12]}
