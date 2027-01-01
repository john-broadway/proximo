-- A memory that Proximo 0.59.0 made (the dump of its file).
PRAGMA user_version = 3;
BEGIN TRANSACTION;
CREATE TABLE edge (
    plane TEXT NOT NULL, box TEXT NOT NULL, src TEXT NOT NULL, rel TEXT NOT NULL, dst TEXT NOT NULL,
    as_of REAL NOT NULL, via TEXT, PRIMARY KEY (plane, box, src, rel, dst)) WITHOUT ROWID;
INSERT INTO "edge" VALUES('pve','https://unreachable.invalid:8006/api2/json','lxc/105','disk_on','storage/local',1000000.0,'rootfs');
INSERT INTO "edge" VALUES('pve','https://unreachable.invalid:8006/api2/json','lxc/105','runs_on','node/pve1',1000060.0,NULL);
INSERT INTO "edge" VALUES('pve','https://unreachable.invalid:8006/api2/json','lxc/106','runs_on','node/pve1',1000000.0,NULL);
CREATE TABLE entity (
    id INTEGER PRIMARY KEY,
    plane TEXT NOT NULL, box TEXT NOT NULL, kind TEXT NOT NULL, key TEXT NOT NULL, nid TEXT NOT NULL,
    ident TEXT, name TEXT, node TEXT, status TEXT, tags TEXT, detail TEXT,
    prev_status TEXT, status_changed_at REAL, first_seen REAL NOT NULL, last_seen REAL NOT NULL,
    added_at REAL, gone_at REAL, config_as_of REAL, untrusted INTEGER NOT NULL DEFAULT 0, source TEXT,
    UNIQUE (plane, box, nid));
INSERT INTO "entity" VALUES(1,'pve','https://unreachable.invalid:8006/api2/json','lxc','105','lxc/105','105','old-guest','pve1','running',NULL,NULL,NULL,NULL,1000000.0,1000060.0,NULL,NULL,1000000.0,1,'pve:GET /cluster/resources');
INSERT INTO "entity" VALUES(2,'pve','https://unreachable.invalid:8006/api2/json','lxc','106','lxc/106','106','gone-guest','pve1','running',NULL,NULL,NULL,NULL,1000000.0,1000000.0,NULL,NULL,NULL,1,'pve:GET /cluster/resources');
INSERT INTO "entity" VALUES(3,'pve','https://unreachable.invalid:8006/api2/json','node','pve1','node/pve1','pve1','pve1','pve1','online',NULL,NULL,NULL,NULL,1000000.0,1000060.0,NULL,NULL,NULL,1,'pve:GET /cluster/resources');
CREATE TABLE meta (
    plane TEXT NOT NULL, box TEXT NOT NULL, k TEXT NOT NULL, v TEXT, PRIMARY KEY (plane, box, k)) WITHOUT ROWID;
INSERT INTO "meta" VALUES('pve','https://unreachable.invalid:8006/api2/json','first_fed','1000000.0');
INSERT INTO "meta" VALUES('pve','https://unreachable.invalid:8006/api2/json','last_fed','1000060.0');
INSERT INTO "meta" VALUES('pve','https://unreachable.invalid:8006/api2/json','read:/cluster/resources','1000060.0');
INSERT INTO "meta" VALUES('pve','https://unreachable.invalid:8006/api2/json','read:/cluster/resources|{}','1000060.0');
INSERT INTO "meta" VALUES('pve','https://unreachable.invalid:8006/api2/json','read:/nodes/{node}/lxc/{vmid}/pending','1000000.0');
INSERT INTO "meta" VALUES('pve','https://unreachable.invalid:8006/api2/json','read:/nodes/{node}/lxc/{vmid}/pending|{"node": "pve1", "vmid": "105"}','1000000.0');
CREATE TABLE sighting (
    plane TEXT NOT NULL, box TEXT NOT NULL, nid TEXT NOT NULL, owner TEXT NOT NULL, seen REAL NOT NULL,
    dropped REAL, PRIMARY KEY (plane, box, nid, owner)) WITHOUT ROWID;
CREATE TABLE tomb (
    plane TEXT NOT NULL, box TEXT NOT NULL, nid TEXT NOT NULL, ts REAL NOT NULL,
    PRIMARY KEY (plane, box, nid)) WITHOUT ROWID;
CREATE INDEX entity_ident ON entity (plane, box, ident COLLATE NOCASE);
CREATE INDEX entity_name ON entity (plane, box, name COLLATE NOCASE);
CREATE INDEX entity_seen ON entity (plane, box, last_seen);
CREATE INDEX edge_dst ON edge (plane, box, rel, dst);
CREATE INDEX sighting_owner ON sighting (plane, box, owner, dropped);
COMMIT;
