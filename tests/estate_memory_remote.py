"""The estate and the vendor behind the tests of the memory."""
from __future__ import annotations

import os
import shutil
import sqlite3
import tempfile
from contextlib import closing
from dataclasses import dataclass

from proximo.core import engine
from proximo.estate import memory, memory_file
from proximo.operator import settings
from proximo.vendor import wire

URL = "https://unreachable.invalid:8006/api2/json"

OTHER_URL = "https://elsewhere.invalid:8006/api2/json"

RESOURCES = [
    {"id": "node/pve1", "type": "node", "node": "pve1", "status": "online", "maxmem": 1},
    {"id": "storage/pve1/local", "type": "storage", "storage": "local", "node": "pve1", "status": "available",
     "plugintype": "dir", "shared": 0, "content": "iso,backup,rootdir"},
    {"id": "storage/pve1/nas", "type": "storage", "storage": "nas", "node": "pve1", "status": "available",
     "plugintype": "nfs", "shared": 1},
    {"id": "lxc/105", "type": "lxc", "vmid": 105, "node": "pve1", "name": "web", "status": "running",
     "tags": "prod;web", "mem": 1234},
    {"id": "qemu/100", "type": "qemu", "vmid": 100, "node": "pve1", "name": "db", "status": "stopped",
     "pool": "core"},
]

PENDING = {
    "/nodes/pve1/lxc/105/pending": [
        {"key": "hostname", "value": "web"},
        {"key": "rootfs", "value": "local:105/vm-105-disk-0.raw,size=8G"},
        {"key": "net0", "value": "name=eth0,bridge=vmbr0,ip=dhcp"},
    ],
    "/nodes/pve1/qemu/100/pending": [
        {"key": "name", "value": "db"},
        {"key": "scsi0", "value": "nas:100/vm-100-disk-0.qcow2,size=32G"},
        {"key": "ide2", "value": "local:iso/x.iso,media=cdrom"},
        {"key": "net0", "value": "virtio=AA:BB:CC:DD:EE:FF,bridge=vmbr1"},
        {"key": "boot", "value": "order=scsi0"},
    ],
}

LISTS = {
    "/cluster/resources": RESOURCES,
    "/storage": [{"storage": "local", "type": "dir", "content": "iso,backup"},
                 {"storage": "nas", "type": "nfs", "shared": 1}],
    "/cluster/backup": [{"id": "backup-nightly", "enabled": 1, "vmid": "105", "storage": "nas",
                         "schedule": "02:00"}],
    "/pools": [{"poolid": "core", "members": [{"id": "qemu/100", "type": "qemu", "vmid": 100}]}],
    "/access/acl": [{"path": "/vms/105", "type": "user", "ugid": "ops@pve", "roleid": "PVEVMUser",
                     "propagate": 1}],
    "/nodes/pve1/network": [{"iface": "vmbr0", "type": "bridge", "active": 1},
                            {"iface": "vmbr1", "type": "bridge", "active": 1},
                            {"iface": "eno1", "type": "eth", "active": 1}],
    "/access/permissions": {"/": {"VM.Audit": 1, "Sys.Audit": 1}},
    **PENDING,
}


class _Wire:
    """The vendor, by path. A path it does not hold answers a 500-shaped failure."""

    def __init__(self, bodies, fail=()):
        self.bodies, self.fail, self.calls = dict(bodies), set(fail), []

    def call(self, method, path, params=None):
        self.calls.append(path)
        if path in self.fail or path not in self.bodies:
            raise RuntimeError(f"vendor down for {path}")
        return self.bodies[path]


@dataclass(frozen=True)
class _Config(wire.Remote):
    ledger_log_path: str = ""
    ledger_key_path: str | None = None


def _read(config, path, **kw):
    row = engine.resolve("pve", "GET", path)
    return engine.execute(row, {}, config=config, ledger_config=config, path=path, **kw)


def _feed_all(config):
    for p in ("/cluster/resources", "/nodes/pve1/lxc/105/pending", "/nodes/pve1/qemu/100/pending",
              "/storage", "/cluster/backup", "/pools", "/access/acl", "/nodes/pve1/network"):
        _read(config, p)


def _db(config):
    return settings.memory_path(config.ledger_log_path)


def _where(config, words, **kw):
    return memory.where(config.ledger_log_path, "pve", URL, words, **kw)


def _feed(config, template, rows, bound=None, args=None, untrusted=False, fields=None, source="s"):
    memory.feed(config.ledger_log_path, "pve", URL, template, bound or {}, args or {}, rows, source=source,
                untrusted=untrusted, fields=fields)


def _sight(ledger, product, url, keys, who):
    """What a learn leaves when it finds that the token `who` sees all: each key names that token."""
    _put_meta(ledger, product, url, **dict.fromkeys(keys, f"whole:{who}"))


def _put_meta(ledger, product, url, **values):
    with memory_file.opened(ledger, create=True) as db:
        for k, v in values.items():
            memory_file.put_meta(db, product, url, k, v)


def _gone_things(ledger, product, url, shape=None):
    """Each thing that the memory holds as gone, oldest first: a look at the file, for a test. `where` says the
    same of each one that a caller names."""
    s = shape or memory.shape(product)
    with memory_file.opened(ledger, create=False) as db:
        if db is None:
            return []
        rows = memory._rows(db, product, url, "gone_at IS NOT NULL ORDER BY gone_at, nid")
    return [{"kind": r["kind"], **{k: v for k, v in s.show(r).items() if k != "args"}, "name": r["name"],
             "node": r["node"], "gone_at": memory._iso(r["gone_at"]), "last_seen": memory._iso(r["last_seen"])}
            for r in rows]


def _learn_sight(ledger, product, url):
    """What the last learn found of the sight of the token: `whole`, `partial` or None."""
    with memory_file.opened(ledger, create=False) as db:
        return None if db is None else memory_file.meta(db, product, url, "learn_sight")


def _whole_read(ledger, product, url, name):
    """The time of the last whole read of the list with this name, or None."""
    with memory_file.opened(ledger, create=False) as db:
        return None if db is None else memory_file.meta(db, product, url, f"whole:{name}")


def _owner(ledger, product, template, data, *, url, bound=None, args=None, **how):
    """The list that this read answers whole, or None. The read goes into a copy of the memory."""
    with tempfile.TemporaryDirectory(dir=os.path.dirname(ledger)) as d:
        copy = os.path.join(d, "audit.log")
        if os.path.exists(settings.memory_path(ledger)):
            shutil.copy2(settings.memory_path(ledger), settings.memory_path(copy))
        memory.feed(copy, product, url, template, bound or {}, args or {}, data, source="s", untrusted=False, now=9e9,
                    **how)
        with closing(sqlite3.connect(settings.memory_path(copy))) as db:
            whole = [k for (k,) in db.execute("SELECT k FROM meta WHERE k LIKE 'whole:%' AND CAST(v AS REAL) = 9e9")]
    assert len(whole) <= 1
    return whole[0].removeprefix("whole:") if whole else None


def _shape(product="zz", **what):
    """A shape for a test: a list of rows with an id, and what the test needs of it."""
    return memory.Shape(**{
        "product": product, "feeds": frozenset({"/a"}), "kinds": ("thing",), "next_live": "/a",
        "list_name": lambda template, bound, args: None if args else template.strip("/").upper(),
        "row_id": lambda template, r: r.get("id"),
        "things": lambda read: [memory.Thing("thing", r["id"], ident=r["id"], name=r["id"], status=r.get("status"))
                                for r in read.rows()],
        "paths": lambda r: [], "learn": lambda p: ("things", 0, True), **what})
