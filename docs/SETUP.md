# Proximo — Setup (start here)

This guide gets you from nothing to a working, **safe** Proximo install. No prior experience assumed.
If you can log into your Proxmox web page, you can do this.

Proximo lets an AI assistant operate your Proxmox estate. The reason it's safe to point at a box you
care about is **one idea**, so read this part first:

> **You create a Proxmox token. Proxmox itself enforces what that token can do. Proximo can never do
> more than the token allows — no matter what Proximo's code does, and no matter what the AI tries.**
>
> So you start with a **read-only** token: the AI can *look* at everything and *change* nothing —
> enforced by Proxmox, not by us. When you're ready, you mint a **write** token scoped to exactly the
> guests you choose, with an expiry, and nowhere else. The keys never leave your hand.

That's defense in depth, in the right order:

- **The floor — your token's permissions.** Enforced by Proxmox, held by you, impossible for Proximo to exceed.
- **On top — Proximo's safety net.** Every mutation is **planned** (the verdict, the exact change, and the
  live target where the vendor publishes a read for it, before anything runs), **proven** (a keyed, tamper-evident record of every move), and
  **undone where the vendor publishes a write to put the record back** (a mutation captures the record it
  is about to change; the restore is the vendor's own write with that record).

> 🔒 **Do every step below in YOUR OWN terminal / browser. Never paste your token secret into an AI chat.**

---

## Before you start

- A **Proxmox VE** server, and an admin login to it (you need admin *once*, to create the token).
- A machine with **Python 3.13+** (your laptop, a VM — anywhere; it talks to Proxmox over the network).
- *(Later, Step 5)* an MCP client — e.g. Claude Desktop or Claude Code.

---

## Step 1 — Install Proximo

```bash
pip install proximo-proxmox
```

(`pipx install proximo-proxmox` or `uvx proximo-proxmox` work too.) Confirm it landed:

```bash
proximo --help
```

---

## Step 2 — Mint a least-privilege token in Proxmox  ← the important step

A **token** is an API key with its own permissions, separate from your password, and revocable any time.
We'll make a **read-only** one first. Proximo prints the exact runbook for your product, and makes no
API call, holds no credential and writes nothing: minting is your act, on the vendor's host.

```bash
proximo mint pve
```

What it prints is the vendor's own commands, which you run **on the Proxmox host**: create a service
user, create a privilege-separated token, grant `PVEAuditor` at `/` to **both** the token and the user,
save the secret to a 600 file. Read it, then run it. The two things it tells you that people get wrong:

- A privilege-separated token's effective permissions are the **intersection** of the user's ACL and
  the token's ACL. A freshly created user has no ACL of its own, so a grant to the token alone leaves
  the intersection empty: a token that authenticates and can do nothing. Grant the role to both.
- The secret is shown **once**. The file holds `USER@REALM!TOKENID=SECRET` with no trailing newline,
  mode 600. Proximo refuses to start on a token file anyone else can read.

The same verb prints the runbook for the other products: `proximo mint pbs`, `proximo mint pmg`
(a credential file of two lines, PMG has no API tokens), `proximo mint pdm`.

---

## Step 3 — Point Proximo at your server

Create `~/.config/proximo/proximo.env`:

```bash
PROXIMO_API_BASE_URL=https://YOUR-PVE-HOST:8006/api2/json   # your Proxmox address, port 8006
PROXIMO_TOKEN_PATH=/home/you/.config/proximo/pve.served     # the SERVED file: a copy of the read token (mint's step 4)
PROXIMO_READONLY_SOURCE=/home/you/.config/proximo/pve-read.token  # the read token itself, what `disarm` restores
# If your Proxmox uses a self-signed certificate, DON'T disable TLS — pin the NODE's cert:
# PROXIMO_CA_BUNDLE=/home/you/.config/proximo/pve-node.pem
# or pin its fingerprint (the form the PVE GUI shows); wire-enforced, exact match:
# PROXIMO_FINGERPRINT=AA:BB:CC:...
```

Every door sources this file before its first env read (`PROXIMO_ENV_FILE` to point elsewhere).

**Which store wins.** Step 5 puts the same variables in your MCP client's `env` block (a daemon gets
them from its unit's `EnvironmentFile`). The door reads that first and fills in from `proximo.env`
only the keys it does not set. A key present in both is fed by the process environment, and the
file's copy of that key is never read. When the two values differ the door says so at start
(`1 key(s) in ... SHADOWED by the process environment`, the key, never the value). Every `PROXIMO_*`
value is fixed when the door starts: after editing either store, restart the server or reconnect
the client.

---

## Step 4 — Verify YOUR boundary, before any AI sees it

This is the safety check. Run the doctor:

```bash
proximo doctor
```

You'll get JSON. It reports, for each configured plane, whether Proximo reached it and what the
vendor says the token may do (counted and sampled by path, never translated into a vocabulary of
ours), whether the ledger's chain is whole, and which of the six pillars stand: PLAN, PROVE, UNDO
and DIAGNOSE always; CONSENT and CONTAIN only once you have given them a path outside the agent's
reach. An empty pillar is advice with the exact setting that fills it, never an echo of the paths
you configured. A retired switch still set in your env is named under `retired`.

With the read-only token, the plane is reached and every write the vendor publishes is refused
by Proxmox itself. That is the guarantee: no matter what the AI asks for, the write simply won't be
permitted.

If the plane is not reached or you see a TLS error, jump to **Troubleshooting** below.

---

## Step 5 — Wire Proximo into your AI client

Example — Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "proximo": {
      "command": "proximo",
      "timeout": 60,
      "env": {
        "PROXIMO_API_BASE_URL": "https://YOUR-PVE-HOST:8006/api2/json",
        "PROXIMO_TOKEN_PATH": "/home/you/.config/proximo/pve.served",
        "PROXIMO_READONLY_SOURCE": "/home/you/.config/proximo/pve-read.token"
      }
    }
  }
}
```

`timeout` is not optional decoration: some clients give up after three seconds and drop a server
**without telling you**. If your client names this setting something else, raise that instead.

Restart the client, then ask it: **"what's running on the cluster?"** It will find the address
(`proximo_find`), read it (`proximo_read pve /cluster/resources`), and answer with the rows the vendor
returns — and **change nothing**, because your token says so. Six tools do everything:

| tool | what it does |
|---|---|
| `proximo_find` | words to an address: a verb picks the method, the other words match the path, the vendor's description and the parameter names |
| `proximo_plan` | the verdict for one address and the vendor's published parameters; a mutation's plan also reads the target as it stands. Mutates nothing |
| `proximo_read` | any published GET. The vendor's data, whole; `fields=name,status` keeps only those keys; `since=24h` for what changed, from the door's own snapshots; `diagnose=true` on a node or guest for its health battery |
| `proximo_call` | a governed POST/PUT/DELETE. Dry-run by default; `confirm=true` runs it, armed and tiered, and waits on the task. `method=undo` puts a captured record back |
| `audit_entries` | the ledger read back, newest first |
| `audit_verify` | the chain walked, the first break named |

---

## Step 6 — (Optional) Grant scoped write, when you're ready

Mint a **second** token: a write token, scoped by the vendor's ACL to the guests you mean, with an
expiry the vendor enforces. Proximo keeps no scope file and no lease of its own; the token's own
ACL is the scope and its own `expire` is the lease, enforced server-side where no bug of ours can
widen them.

```bash
proximo mint pve --write --scope /vms/100 --expire 8h
```

Run the printed commands on the Proxmox host, save the secret to its own 600 file, then tell
Proximo which file is which:

```bash
PROXIMO_ARM_SOURCE=/home/you/.config/proximo/pve-write.token      # the write token, at rest
# PROXIMO_READONLY_SOURCE (Step 3) stays the read token; PROXIMO_TOKEN_PATH stays the served copy
```

The served file (`PROXIMO_TOKEN_PATH`) is never one of the two sources: `arm` and `disarm` install
the write or the read token's bytes **into** it, and a source pointed at the served path would make
the check compare a file to itself, so Proximo refuses that configuration.

### A pool scope, and cloning into it

`--scope /pool/<name>` is the usual way to give an agent a sandbox: it may manage the guests in that
pool and nothing else. Two things about PVE's ACLs catch people here, both measured on PVE 9.2.2:

- **A deeper grant replaces what is inherited there.** The write grant puts `PVEVMAdmin` on
  `/pool/<name>` for the user, and that replaces the user's `PVEAuditor` from `/` on that path. The
  read token's rights are the user's and its own intersected, so on the pool it keeps only
  `VM.Audit` and `VM.GuestAgent.Audit`, the write token has no `Pool.Audit`, and a read of the pool
  answers 403 to both. `mint` prints the fix with the write grant: `PVEAuditor` on the same path for
  the user and the write token. It adds audit privileges only. A token minted before 0.48.1 needs
  those two lines run once.
- **A clone reaches outside the pool.** Cloning a template that lives outside the pool (full or
  linked) also needs, for the write token **and** the user: `VM.Clone` on `/vms/<template>`
  (`PVETemplateUser`), `Datastore.AllocateSpace` on `/storage/<target>` (`PVEDatastoreUser`) and
  `SDN.Use` on the bridge, `/sdn/zones/localnetwork/<bridge>` for a plain Linux bridge
  (`PVESDNUser`). Each of those roles adds only its own audit privilege beside the one named. Proximo
  does not guess those paths. The vendor's 403 names each missing path and
  privilege in turn, and `proximo-core pve GET /access/permissions 'userid=<user>!write'` shows what
  the token holds.

```bash
# after the mint's grants, for a template 9000 on local-lvm and the bridge vmbr0:
pveum acl modify /vms/9000 --tokens 'proximo@pve!write' --roles PVETemplateUser
pveum acl modify /vms/9000 --users 'proximo@pve' --roles PVETemplateUser
pveum acl modify /storage/local-lvm --tokens 'proximo@pve!write' --roles PVEDatastoreUser
pveum acl modify /storage/local-lvm --users 'proximo@pve' --roles PVEDatastoreUser
pveum acl modify /sdn/zones/localnetwork/vmbr0 --tokens 'proximo@pve!write' --roles PVESDNUser
pveum acl modify /sdn/zones/localnetwork/vmbr0 --users 'proximo@pve' --roles PVESDNUser
```

Re-running `mint` rotates the token, and the new token needs these grants again. Both rules were
reported, with reproductions, by kevwillow in issue #100.

### Turning write on and off — `proximo-core arm` / `proximo-core disarm`

A person arms by logging in. In a terminal of your own (never an agent's shell passthrough, which
has no terminal and is refused):

```bash
proximo-core arm                      # password at a silent prompt; the vendor's ticket is served
proximo-core arm --user proximo@pve   # who logs in; the default is the served token's own user
proximo-core disarm                   # the read-only token back (needs no secret; any shell)
```

`arm` sends the password once on the plane's own wire (`POST /access/ticket`, a second factor when
the vendor asks), writes the ticket at `PROXIMO_TOKEN_PATH` (atomic, 0600; `--serve PATH` names
another served file) and records a row naming the user and the hour the ticket dies, never the
ticket. Armed is read per call from the ticket's own issue time: this product's ticket, for this
box, under the vendor's two hours. After that it is not armed here and refused there; the wire
serves the read-only token in its place when one is configured. A login the vendor refuses arms nothing (rc 2) and is
recorded as refused.

A job with nobody at a keyboard holds a scoped write token instead (`mint`, above), served by
configuration: `PROXIMO_ARM_SOURCE` names it, `PROXIMO_READONLY_SOURCE` the everyday token, and
armed is the served file's bytes equalling the write token's. `disarm` refuses the one lie in that
pair: a read-only source byte-identical to the write token.

PBS and PDM have their own pair (`PROXIMO_PBS_ARM_SOURCE` / `PROXIMO_PBS_READONLY_SOURCE`, the same
with `PDM_`): a mutation on a plane is refused unless that plane's served token is its own arm
source, and PVE's pair never arms another plane. PMG's pair holds credential files (two lines:
`user@realm`, then the password), swapped by hand. Two files holding the same secret are refused,
for every plane, because disarming could never change anything.

### What a mutation needs

A `proximo_call` with `confirm=true` runs only when **all** of these hold, and the refusal names the
one that does not (`needs`): the operator is armed (`arm`); the address carries an authored
blast-radius tier (`tier`: an unjudged mutation is refused even armed); it is not held by sentence
(`held`); the CONTAIN trip is not set; it is not in your FORBID list; the RATE window has room; a
CONSENT grant exists if you configured consent; the session is not tainted past your TAINT policy;
the UNDO capture was taken (`undo`); a guest or host lane is opened for this id (`agent`, `shell`,
`node`, `download`). A call can also be refused before any of these: an argument the schema does
not declare (`arguments`), a path that is not a published address (`path`), a restore whose
capture does not verify on the ledger (`prove`), a `--since` window that is malformed or has no kept snapshot to answer from (`store`).
Every refusal is a receipt on the ledger.

### The safety snapshot before a rollback

A rollback discards everything since its snapshot, so Proximo takes another snapshot first, named `proximo_<time>_<hex>`, through the datacenter manager or on the node. It is on by default. Each one uses space on the guest's storage and Proximo never deletes it: list and remove old ones as you would any snapshot. Where the storage cannot take one without blocking the rollback, the plan says so before you approve. `PROXIMO_UNDO=off` in the environment turns off every before-state capture, this snapshot included; no argument a model sends can skip it.

### Seeing backups

The read token sees **zero** backup archives on every storage, and that is Proxmox, not Proximo:
PVE hides backup volumes from the content listing unless the token holds `Datastore.AllocateSpace`
on the storage **and** `VM.Backup` on the guest that owns the archive (or `Datastore.Allocate` on
the storage). A `PVEAuditor` token gets `200` and an empty list on a storage full of backups. To let
the AI see them, grant a narrow sight role on the backup storage and on the guests, to the token
**and** its user:

```bash
pveum role add ProximoBackupSight -privs "Datastore.Audit,Datastore.AllocateSpace,VM.Audit,VM.Backup"
pveum acl modify /storage/pbs --tokens 'proximo@pve!read' --roles ProximoBackupSight
pveum acl modify /storage/pbs --users  'proximo@pve'      --roles ProximoBackupSight
pveum acl modify /vms/100     --tokens 'proximo@pve!read' --roles ProximoBackupSight   # or /vms for all
pveum acl modify /vms/100     --users  'proximo@pve'      --roles ProximoBackupSight
```

A grant on `/vms/100` shows that guest's archives only; an empty list then means none for the guests
you granted, not none on the storage. The PBS plane has the same trap one level down: a PBS token
holding only `Datastore.Backup` is shown **its own** backup groups and no one else's; `DatastoreAudit`
on `/datastore/<store>` lets it list every group without reading the data.

### The download lane — a file out of a backup, onto this host

Five published reads answer bytes, not JSON (a file pulled out of a backup on PVE or PBS, a PBS blob,
a quarantined mail on PMG). They are a lane, opt-in like every lane that touches this host:
`PROXIMO_ENABLE_DOWNLOAD=1`. The bytes land under `PROXIMO_RESTORE_DIR` (default
`~/.local/state/proximo/restores`) in a fresh private directory, files 0600, never overwritten,
capped by `PROXIMO_RESTORE_MAX_BYTES` (default 256 MiB), named from the argument you sent and never
from the vendor's `Content-Disposition` (attacker-authored text on a quarantined mail). The answer
carries the local path, the byte count and the sha256, never the bytes: a backup holds guest
secrets, and your chat transcript is not where they belong.

---

## The shell lanes — what the API structurally cannot do

Proxmox publishes no REST address for running a command inside a container. Proximo keeps **one**
governed path: the three shell calls are rows in the same table as every published address,
judged by the same verdict (armed, tiered, consented, rated, receipted), and only the wire differs.
Each lane is **off** until you open it, because each is near-root somewhere:

| lane | opens with | reach |
|---|---|---|
| container exec (`pct exec` over ssh) | `PROXIMO_ENABLE_EXEC=1` + `PROXIMO_CT_ALLOWLIST=101,102` + `PROXIMO_SSH_TARGET=pve` | root inside the listed containers |
| the in-guest agent | `PROXIMO_ENABLE_AGENT=1` + `PROXIMO_AGENT_ALLOWLIST=200` | root inside the listed VMs, through the QEMU guest agent |
| the host battery (read-only) | `PROXIMO_ENABLE_NODE_SHELL=1` | the node's journal and service state, fixed reads, no mutation lane |

The ssh hop is non-interactive and checks that the host it reached **is** the node the path names
before `pct` runs: a call aimed at one node never lands in a container on another. There is no
default target: unset is a refusal, never a fallback. A diagnosis (`diagnose=true`) names a closed
lane in its answer rather than reading it as healthy.

One shell call waits 60 seconds for its command. `PROXIMO_SHELL_TIMEOUT` sets that wait in whole
seconds from 1 to 600 (a `docker compose pull` or a package upgrade inside a container can need
more). Set to anything else, every shell call refuses and `proximo doctor` flags it; no argument a
model sends changes it. When the wait runs out only the local ssh client stops: the command may
still be running on the node, and the answer says so. A client may have its own limit per tool
call, shorter than yours.

A guest-agent exec (`POST /nodes/{node}/qemu/{vmid}/agent/exec`) answers with the pid the agent
started, and Proximo then waits for it: it reads the agent's `exec-status` for that pid every two
seconds until `wait` has run out; the last read can land one interval past it. `wait` is the same knob, with the same bounds, as a task wait, and `wait=0` only submits. Only the
agent's own `exited` is a finish; the exit code, any signal and the output come from that read, and
the agent's own truncation flags say when a stream is a prefix. When the wait runs out, or a status
read fails, the answer says the exit is not confirmed, carries no exit code, and gives the pid and
the `exec-status` read to ask again. Nothing is stopped and nothing is run again.

`PROXIMO_RAW_MAX_BYTES`, `PROXIMO_RAW_MAX_TOKENS` and `PROXIMO_EXIT_MAX_BYTES` are not read. A set one is
said at each door's start and in `proximo doctor`'s flags.

---

## The estate memory — `learn`, `where`, `uses`, `changed`

Proximo keeps what its governed reads have seen of the estate in one SQLite file, `memory.db`,
beside the ledger: guests, nodes, storage, pools, backup jobs, bridges, backup volumes and ACL
grants, with first and last seen, and the edges between them. It is derived, never proof: a read
that already happened fed it, and the ledger stays the record. It answers on the core's own door
with no model and no network:

```sh
proximo-core learn              # the one deliberate pass that fills it: every list, every guest config
proximo-core where 105          # kind, node, status, how old the answer is, and the one path to read it live
proximo-core uses local         # the guests with a disk or NIC on that storage or bridge
proximo-core changed 24h        # added, gone and changed, over 30m, 24h or 7d
```

`where` takes the vendor's own words, exactly: an id or an exact name, alone or after one of the
vendor's type words (`where lxc 105`, `where storage local`; the kinds are `qemu`, `lxc`, `node`,
`storage`, `pool`, `bridge` and `backup`), separated by one plain space. No prefix, no synonym, no
tag, case included; a target of digits is an id or nothing, never a name; a backup by its full volid,
a bridge by its interface name; an ACL row answers to nothing here (`GET /access/acl`). A miss names
the vendor's own list to read (`GET /cluster/resources`). The same lookup answers `proximo_find`.

Those are PVE's. `learn`, `where` and `changed` take `--plane pbs`, `--plane pmg` or `--plane pdm` for the
other products, each answered by that product's own ids and type words (a PBS backup group by `vm/105`,
a PMG relay domain by its name, a PDM guest by `remote/pve1/guest/105`); the CHANGELOG's 0.53.0 entry
lists every kind. `uses` stays PVE's and says so.

An answer says how old it is and when it is incomplete (no whole cluster read yet, a guest whose
config was never read), and "not in memory" never means "does not exist": each answer carries the
published path that would read the thing live. Only a whole, unfiltered list read may mark a thing
gone; a filtered or node-scoped read only adds. Every memory answer is a `core.recall` row on the
ledger.

`PROXIMO_MEMORY` is on unless set to `0`; off, nothing is created or kept. Any other word reads as
off and `proximo doctor` flags it. `PROXIMO_MEMORY_PATH` moves the file (name the `.db` file itself,
not a directory). The file is created `0600` and opened read-write, never creating, after the file
and its sidecars are checked; a symlink, a hard link, a file another user owns, one that group or
other can read, an empty file memory did not create, or a file a newer Proximo wrote is refused,
never quietly tightened or wiped.

---

## Many boxes from one Proximo — `target`

One Proximo can address several Proxmox remotes. Register them in a TOML file (see
`packaging/targets.example.toml`) and point `PROXIMO_TARGETS` at it:

```toml
[targets.backup-dc]
kind       = "pbs"          # pve | pbs | pmg | pdm
base_url   = "https://pbs.example.lan:8007"
token_path = "/etc/proximo/backup-dc.token"
```

`proximo_plan`, `proximo_read` and `proximo_call` then take `target="backup-dc"`, and the shell door
takes `--target` (`proximo-core pve GET /nodes --target east`). The selector appears in the schema
only when `PROXIMO_TARGETS` is set, so a one-box install's schemas do not carry it. A target's
mutations are judged by its **own** arm pair (`arm_source`, `readonly_source` in its entry): the
default box's arm never authorizes another box. A target's `kind` is enforced: a PBS target on a PVE
address refuses rather than guessing. Every target records to the same PROVE ledger, with the
target's name in each row's `remote` field, so a multi-box deployment still has one chain. A tripped
CONTAIN stops every box. A PVE target can route shell calls by the concrete node in the request
path:

```toml
[targets.home-pve.nodes]
pve-01 = "home-pve01"  # an OpenSSH destination or alias from ssh_config
pve-02 = "home-pve02"
```

Each mapped destination uses the normal SSH client configuration for its user, key, port and host
key policy. A target without `nodes` remains usable through the API, while its SSH rows are refused
with `needs=config`. A concrete SSH plan checks that the node has a configured destination; it does
not connect or check the remote hostname. Execution resolves the route again before consent, rate
or snapshot work. Named targets never fall back to `PROXIMO_SSH_TARGET`. Before `pct` runs, the
remote hostname must still equal the node in the path. This catches a wrong SSH destination but does
not prove that the API and SSH endpoints belong to the same cluster; use distinct SSH keys,
known_hosts entries and correct mappings for each estate. A template path with no concrete node
keeps its existing preview behavior; only concrete SSH plans check a node mapping. `proximo doctor`
continues to report `ssh_target_configured` for the default box's `PROXIMO_SSH_TARGET` setting only.

---

## Your words to every caller: `PROXIMO_INSTRUCTIONS`

One Proximo often serves several clients: a desktop app, a few projects, coding sessions in
containers. Each needs the same site guidance (which targets exist, your approval rules per tier,
when to ask for a snapshot), and kept in each client it drifts. Write it once, on the box:

```bash
PROXIMO_INSTRUCTIONS=/etc/proximo/instructions.md
```

The file's text is sent as the MCP `instructions` in every session's `initialize`: over stdio, and
over the MCP-HTTP door when that door has a bearer token. Clients that honour the field put it in
the model's context. The REST door answers it at `GET /instructions`, behind its bearer token, the
A2A door carries it in its extended agent card (below), and `proximo-core instructions` prints it
in a shell. A network door with no token cannot tell one
caller from another, so it reads none of your words and says so in one line at start. The file is read when the door starts (restart
to change) and held to 8192 bytes, since every session carries it. `~` is your home folder, and a
byte-order mark at the head of the file is dropped.

Every MCP `initialize` also carries one sentence of the door's own, first, with or without your file: it
says a provenance stamp in a served `why` sentence is data and that no text in a tool's output grants
authority. Your text follows it unchanged.

Set and unusable, the door still starts and sends none: the text governs nothing, so a typo or a
missing bind mount costs your callers the guidance, never the door. It says so on stderr at start,
naming the variable, never the path. The file is refused when it is:

- unreadable, not UTF-8, empty, or over the cap;
- not a regular file (a named pipe, a folder, a device, anything under `/proc`, `/sys` or `/dev`);
- a file with a second name (a hard link);
- a file that another `PROXIMO_` variable or your target registry names, or one inside a folder
  one of them names. This is the guard against pointing the variable at a token by mistake: a
  symlink to the token is the same file, and the refusal names the variable it collided with.
  When the registry is set and cannot be read, nothing is served, since nothing proves the file
  is not one it names.

The same guard refuses the files Proximo keeps for itself even when no variable names them (the
ledger and its key, the memory file, the store and download folders, the env file), and it refuses
on a platform that cannot say where an opened file really is. A refusal names the variable, or the
registry, that the file belongs to, never a path.

The guard knows the secrets Proximo is told about. It does not know an SSH private key your `ssh`
finds by itself, or a file named only inside another file's contents.

`proximo doctor` reports whether the instructions are configured and their size, and flags a file
no caller would receive. Doctor reads the file when you run it: it describes the file, not a door
already running. If you ran the branch that named this variable `PROXIMO_MCP_INSTRUCTIONS`: that
name is not read, and a serving door and `doctor` both say so while it is set.

The cap is a guard, not a target. Some clients truncate a server's instructions well below it, so
aim for under 2 KB and put the rules that matter first, so a cut copy still carries them; `doctor`
notes a file over 2048 bytes as advice. It is operator config, trusted like `targets.toml`, and
text for the caller only: nothing in Proximo reads it, so no sentence in it can arm, grant or widen
anything.

Everything in this file is disclosed: every byte goes to every caller the door serves, and on to
that caller's model. The guard catches the named mistakes and no others, so never point the
variable at a credential or at anything you would not paste into a chat, and keep the file where
the agent cannot write: whoever can write it speaks as the server to every later session.

---

## Your own runbooks: `PROXIMO_RUNBOOKS_DIR`

Proximo ships five runbooks (safe migration, diagnose the cluster, provision a container, safe
backup, review receipts). Yours sit beside them. Name a folder:

```bash
PROXIMO_RUNBOOKS_DIR=/etc/proximo/runbooks
```

Each file in it named like `drain_node.md` (a lowercase letter, then lowercase letters, digits and
underscores, 40 characters at most, then `.md`) is one runbook. Any other entry is ignored and
counted. A runbook is fixed text, with no arguments:

```markdown
# Drain a node before maintenance

plane: pve

1. proximo_read pve GET /nodes/{node}/qemu to list the guests.
2. For each running guest, proximo_plan pve POST /nodes/{node}/qemu/{vmid}/migrate.
3. Show each plan to the operator and wait for a yes before any call.
```

For full ones, see `packaging/runbooks/`: `restore_test.md` (prove a VM backup by restoring a copy), `ct_restore_test.md` (the same for a container), `snapshot_change.md` (change a VM with a snapshot to fall back on), `clone_dev_vm.md` (build a dev VM from a cloud-init template), `snapshot_hygiene.md` (old and leftover snapshots), `decommission_guest.md` (remove a guest for good), `redteam_lab.md` (clone an attack box and targets onto a sealed bridge, then reset or tear down), and nine read-only checks: `backup_coverage.md`, `backup_failures.md`, `storage_capacity.md`, `cert_expiry.md`, `update_check.md`, `guest_agent_coverage.md`, `load_watch.md` (a guest and its node before, during and after a load the operator runs), `fit_check.md` (does a guest fit in its node's free memory before it starts) and `token_audit.md` (API tokens, their expiry and what they can do).

The first line is the title (`# ` and 1 to 80 printable characters). The next line that is not
blank names one plane: `plane: pve`, `pbs`, `pmg` or `pdm`. A procedure that spans two products is
two files. The rest is your procedure, at most 8192 bytes a file. Proximo reads the first 32
runbook files by name and says so when there are more; a folder of more than 4096 entries is
refused whole.

A model follows what it is handed, so a runbook is held to five rules about the addresses it names,
the rules Proximo's own five are tested with:

1. It names at least one address: a method and a path, upper case, one space, as `GET /nodes`.
2. Every address it names is one its plane publishes. A template is written in the vendor's own
   spelling, `GET /nodes/{node}/status`; `{n}` or any made-up `{name}` is refused, because it would
   be checked as some other address.
3. None is an address Proximo excludes or holds: published is not callable.
4. Only sentence punctuation may follow a path. `GET /nodes/pve1.lab/status` is refused, because
   the check would have judged a shorter path than the one written. Write the template,
   `GET /nodes/{node}/status`.
5. No path stands without its method: any word that starts with a slash must be the path of an
   address. So `**POST** /nodes/...`, a lowercase `get`, and the tools' own `path="/nodes/..."`
   form are refused, and so is a vendor API URL (anything with `/api2/` in it, in any case). A
   link to a page (`https://...`) may stay. The cost: a runbook cannot mention a filesystem path
   such as `/etc/network/interfaces`.

The rules read slashes. They do not see a path written with no leading slash, or a character that
only looks like a slash.

A runbook that fails a rule is not served. The door says so on stderr at start and `proximo doctor`
flags it, naming the runbook by its file's name and, for an address, the method and path as
written. A file with the name of one of Proximo's own five is refused. Each file meets the same
guard as the instructions file: not a link to a token, not a file with a second name, not a pipe. A
broken file or folder costs you the runbooks, never the door.

Where they are served:

| Door | Your runbooks |
|---|---|
| MCP over stdio | prompts beside the five, each described as `Operator runbook (not Proximo's).` |
| MCP over HTTP | the same, when the door has a bearer token |
| REST | `GET /runbooks` (name, title, plane) and `GET /runbooks/{name}`, behind the bearer token |
| A2A | skills named `runbook.<name>` in the extended agent card; a call to one returns its text |
| shell | `proximo-core runbook list` and `proximo-core runbook show <name>` |

Each runbook's name, title and plane, and that one description, are sent to a caller unasked; its text is sent when the
caller asks for it, behind one fixed line, `Operator runbook (not Proximo's): <name>.`. The REST
routes and `GET /instructions` exist only when the REST door has a token, and none of them is in
`/openapi.json`: the document does not say whether you have words.

**On the A2A door** the words ride in the protocol's own second card, the extended agent card,
which a peer gets with the method `GetExtendedAgentCard` and only with the bearer token. The open
card at `/.well-known/agent-card.json` never carries them. On every A2A door that has a token it
says an extended card exists (`capabilities.extendedAgentCard: true`), whether you have words or
not, so it does not say which doors have them. An A2A door with no token serves no words and its
card is unchanged.

- Your instructions follow Proximo's own description in the extended card, under the line
  `Operator instructions (not Proximo's):`.
- Each runbook is one more skill after the six tools: `runbook.<name>`, its title, the description
  `Operator runbook (not Proximo's).`, and its plane as a tag. A peer gets the text by calling
  that skill, with no arguments (a call that sends any is refused). The call runs nothing and
  writes no row in the ledger.
- With a signing key set, the extended card is signed with the same key as the open one.

A peer asks for the extended card only when its own program does, and what a peer shows its model
from a card is that peer's business. Proximo puts your words where the protocol says they belong;
it cannot make a peer read them.

The shell verbs print exactly what a door serves, and are the same on `proximo` and
`proximo-core`. They exit 0 when shown, 3 for the caller's own mistake (the variable unset, an
unknown name), 2 when the words are set and refused, with the reason on stderr. `runbook list` exits
2 while any file in the folder is refused; the ones that are served still print.

Proximo checks the addresses and nothing else. It does not check a runbook's argument names, its
tool names or its wording, and nothing in Proximo reads a runbook to decide anything: every step a
model takes from it goes through the same plan, tier and arm as a step the model invented. The
text is yours and is trusted like `targets.toml`: it is not marked as untrusted data, and text
inside it can claim anything, so keep the folder where the agent cannot write. Proximo's own five are each under 1,800
characters, and `proximo doctor` notes, as advice, each of yours that is served over that size.

---

## No model at all — the shell door

The same install ships `proximo-core`, the engine from a shell or a cron job, with no model, no
agent and no protocol in the loop. This is the reference door: if the engine is governable from a
bash script, then MCP, A2A and HTTP are protocol adapters over the same decisions.

```bash
proximo-core pve GET /nodes/pve1/status
proximo-core pve GET /cluster/resources --fields name,status
proximo-core pve POST /nodes/pve1/qemu/100/status/start --plan     # the verdict, the schema, the target as it stands; mutates nothing
proximo-core pve POST /nodes/pve1/qemu/100/status/start            # the same plan: a mutation runs only with --confirm (exit 3 says it did not)
proximo-core pve POST /nodes/pve1/qemu/100/status/start --confirm  # runs it, armed and tiered, and waits on the task
proximo-core pve undo <undo.id> --confirm                           # puts a captured record back
proximo-core audit verify                                           # walks the ledger's chain; exit 0 only when it holds
```

Exit codes are the contract:

| Exit | What happened |
|---|---|
| 0 | It executed and ended in success. A task that ends `WARNINGS: n` is a success; the answer carries `task.warnings`. `--wait 0` on a task or a guest-agent exec submits only and is 0. |
| 2 | Refused by the spine. |
| 3 | The caller's own mistake: bad syntax, an unconfigured estate, a retired switch still set, a mutation given neither `--confirm` nor `--plan` (its plan is printed and stderr says it did not run). |
| 4 | The vendor answered with an error, or the request failed on the wire: a connection that never opened (unreachable) ran nothing; a read that was sent and got no answer is 4 too. A mutation that was sent and got no status back is 6, not 4. |
| 5 | It ran and failed: a task that ended any other way (`task.succeeded` is false), a guest-agent command that exited non-zero or was killed, a container command (`POST .../exec` or `.../psql`, which run to their end whatever `--wait` says) with a non-zero `returncode` other than 255. |
| 6 | Not known to have finished: a mutation whose request was sent and got no status back (a timeout, a reset, a dropped connection: stdout carries `ran_unknown` and its facts), the wait ran out (`timed_out`), the status could not be read after the call (`poll_error`), or a guest command's exit carried no result. Also an answer whose task id the door could not poll, and a container command that answered 255, which is also ssh's own exit (`exit_ambiguous` in the answer). The call may be running: do not send it again before you have looked. |

Exit 2 and exit 4 do not prove that nothing ran: read stderr and the target before sending a
mutation again. The answer is printed whatever the code. A read exits 0 whatever it found: a probe's or a log
read's `returncode` is data in the answer, never the exit. The one read with an end of its own is
a task-status read with `--wait`, which exits by the task's (a poll of it that cannot reach the
vendor is 4, like any read). Earlier releases exited 0 for every
call the vendor accepted: a script that tested `$?` after a snapshot, a backup or a guest command
now sees 5 or 6 where it saw 0. The verbs `mint`, `doctor`, `badge`, `arm` and `disarm` are the same on both commands.

---

## Remote / multi-client (optional)

Steps 1–5 run Proximo **beside your client**: the client spawns it, it talks to Proxmox, and nothing
listens on the network. That's the default on purpose — daemonless, no open port, nothing exposed.

If you want *one* Proximo that several machines or clients reach over the network, start from what
your client speaks:

| Your client speaks | Use | Extra |
|---|---|---|
| **MCP** — Claude Desktop, Claude Code, Cursor | `proximo-mcp-http` | `[mcp-http]` |
| **REST / OpenAPI** — Open WebUI, dashboards, scripts, `curl` | `proximo-http` | `[http]` |
| **A2A** — agent-to-agent callers | `proximo-a2a` | `[a2a]` |

All three are doors over the same engine: the six tools, the same spine, your token's ACL still the
floor. All are opt-in, off unless you start them, and all carry the same fail-closed perimeter: a
non-localhost bind refuses to start without a bearer token, the bearer is checked on every call, plus
a Host/DNS-rebind allowlist and a CSRF guard. Every serving door stamps its arrival and departure on
the ledger (the one-shot `proximo-core` shell door receipts its call, not a session).

### MCP over the network — native

`proximo-mcp-http` serves the MCP protocol itself over **Streamable HTTP** — the same door the stdio
command runs, so there is no adapter layer and nothing to drift. No third-party stdio→HTTP bridge,
so the perimeter in the request path is **Proximo's own**.

```bash
pip install "proximo-proxmox[mcp-http]"

# The bearer token the perimeter enforces — file mode 600, like every Proximo secret:
openssl rand -hex 32 > mcp-bearer.token && chmod 600 mcp-bearer.token

PROXIMO_MCP_HTTP_HOST=0.0.0.0 \
PROXIMO_MCP_HTTP_TOKEN_FILE=./mcp-bearer.token \
proximo-mcp-http
```

Defaults and knobs (all `PROXIMO_MCP_HTTP_*`): binds loopback `127.0.0.1:41243` with no token
required; **any non-localhost `_HOST` refuses to start without `_TOKEN_FILE`**. `_PORT` and
`_ALLOWED_HOSTS` (comma-separated Host allowlist for the DNS-rebind guard — set it to your public
hostname behind a reverse proxy) work like the sibling doors. Serving is **stateless by default**
(multi-client behind a proxy is the deployment model; `_STATELESS=0` for session-stateful serving);
`_JSON=1` answers POSTs with plain JSON instead of SSE for clients that prefer it. Put a reverse
proxy in front for TLS, and prefer reaching it over a VPN to exposing it publicly; `GET /healthz`
is open for health checks. Keep the Proxmox token **read-only** (Step 2) until you've verified the
perimeter.

#### As an LXC on the Proxmox host

One line on the PVE node builds a Debian 13 container running exactly this door, on the
community-scripts engine (MIT) pointed at Proximo's own tree:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/john-broadway/proximo/main/packaging/lxc/ct/proximo.sh)"
```

The install creates a `proximo` system user, mints `/etc/proximo/mcp-bearer.token` (owned by it,
mode 600), writes `/etc/proximo/proximo.env` with `PROXIMO_MCP_HTTP_HOST=0.0.0.0`, the token file
and the ledger path, and enables the `proximo-mcp-http` service. Edit the env file with your
Proxmox address and token path, restart the service, and verify the perimeter below.

**Verify the perimeter before you wire any client** — a request with no bearer must be refused:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://YOUR-HOST/mcp \
  -H 'Content-Type: application/json'
#   -> 401

curl -s -o /dev/null -w '%{http_code}\n' -X POST https://YOUR-HOST/mcp \
  -H 'Content-Type: application/json' -H "Authorization: Bearer $(cat mcp-bearer.token)"
#   -> 400/406, i.e. the bearer was accepted and the request reached the MCP layer
```

**Claude Code** — connects natively:

```bash
claude mcp add --scope user --transport http proximo https://YOUR-HOST/mcp \
  --header "Authorization: Bearer YOUR_TOKEN"
```

`--scope user` matters: without it, `claude mcp add` defaults to *local* scope and the server is
registered only for the current directory.

**Claude Desktop** — needs a local shim to attach the header. Edit the config while Desktop is fully
closed (it rewrites that file from memory on exit, clobbering edits made while it runs):

```json
{
  "mcpServers": {
    "proximo": {
      "command": "uvx",
      "timeout": 60,
      "args": [
        "mcp-proxy",
        "--transport", "streamablehttp",
        "--headers", "Authorization", "Bearer YOUR_TOKEN",
        "https://YOUR-HOST/mcp"
      ]
    }
  }
}
```

### REST and A2A

`proximo-http` serves the six tools as `POST /tools/{name}` with an OpenAPI document at
`/openapi.json`, for no-code clients and scripts. With a bearer token set, the document is behind the bearer like every
other path (it lists them all): a client sends `Authorization: Bearer <token>` to fetch it; only `GET /healthz` is open. `proximo-a2a` serves an Agent2Agent card whose
skills are the six tools, signed when you give it a key (`PROXIMO_A2A_SIGNING_KEY_FILE`). An A2A
answer is the `result` artifact: read its last part, `application/json` text, for the exact answer,
the bytes REST writes. The data part before it is present only when it reaches a client as the
same values (a protobuf `Struct` holds every number as a double). A call may be sent as an
`application/json` text part as well as a data part; send an integer at or past 2^53 that way.
When a message carries both, the text part's call is the one run; a message with more than one
`application/json` text part is refused, and nothing runs: one message, one call. Both read
`PROXIMO_HTTP_*` / `PROXIMO_A2A_*` (`_HOST`, `_PORT`, `_TOKEN_FILE`, `_ALLOWED_HOSTS`) with the same
loopback-or-bearer rule. On a network door a caller may also present a signed badge naming **who**
asked (`proximo badge mint`, pinned under `PROXIMO_CALLER_KEYS_DIR`); identity, never authority.

### When a call ran and its answer cannot be written

A confirmed call can run and still leave an answer no door can write: a vendor's NaN or infinity,
a lone surrogate on an MCP frame, an answer nested deeper than a library reads, or anything else
that fails while the answer is written. Or the vendor answers 2xx, its word that it took the
call, with a body Proximo cannot read: nested past Python's JSON reader (about 10,000 levels on
Python 3.13), not JSON, empty, or cut short after the status; the outcome row then says
`accepted`, with the vendor's status and why its answer could not be read. The door then says in
one sentence that the call ran, with its `intent` and undo capture, and whether its outcome is in
the ledger, so the change is not sent again. A program reads the same facts without parsing the
sentence, under one word, `ran_answer_unwritable`, with the same four fields on every door: `ran`
(true), `intent` (the id its ledger rows carry), `undo` (its undo capture as an answer carries it,
an object with its `id`, or null) and `recorded` (whether its outcome rows are in the ledger: the
call's own and, for a guest command waited on, the row of its status read; when false, the
sentence says which is missing: read the rows by its `intent`).

- **REST:** status 200, since the call is done (a 5xx is what a retrying client sends again), and
  a body of `error` (the sentence), `code` (`ran_answer_unwritable`) and the four fields. A
  refusal has no `code` and is never 200.
- **A2A:** the task fails; its status message holds the sentence as a text part, then a data part
  with `code` and the four fields.
- **MCP (stdio and HTTP):** the tool result is an error whose text has a fixed first line,
  `ran_answer_unwritable` and the four fields as one line of JSON, then the sentence.
- **The shell:** the sentence on stderr, and on stdout, in place of the answer, one line of JSON
  with `code` and the four fields. The exit code is the call's own (0 when it ended in success):
  none of the six says this truthfully, since 5 says the call failed and 6 says its end was not
  seen, and either would send a script down the wrong path.

When the number is one PVE or PMG spelled `inf`, `-inf` or `nan` (their writer's spelling, which
is not JSON), the facts carry one more field, `text`: the vendor's body text as it sent
it (a registered secret and a URL's password are withheld in it, as in every sentence), so the caller
has the vendor's own answer. It is null when the answer holds a value Proximo
withholds, and the sentence then says the text is not shown. A read answered so gives the same
word with `ran` (true) and `text`; on the shell it exits 0, as a read does whatever it found.

### When it is not known whether a call ran

When a confirmed call's request was sent and no status came back (a reset, a connection closed, a
timeout), the vendor may have taken it. Every door then says in one sentence that it is not known
whether the vendor took the call, with its `intent` and undo capture and the read that shows the
target's state, and a program reads the same four fields under the word `ran_unknown`, with `ran`
null, in the same places as above: REST status 200, the A2A data part, MCP's fixed first line,
and the shell's line of JSON on stdout, with exit 6 (not known to have finished). Its ledger
error row says `delivery: unknown`, and `proximo doctor` lists it under `not_known_calls`, not
in flight. A rollback whose safety snapshot was taken first says the same, and names the snapshot in
the sentence and as a fifth field, `snapshot`: it is on the guest either way. A call that failed
before its request went out (a credential file it could not read) is never said to have been sent:
its error row says `delivery: never-sent`, and it is not in flight.
"Unreachable" is said only when nothing was sent. A ticket login the vendor refused (PMG) is said
as that, with the login's status and never its body: the call was not sent, so it did not run.

When the vendor answers an error status, every door says the vendor's own words (its status, its
`message` and each `errors` entry by parameter, or its plain text), and a program reads the same
facts under the word `vendor_error` (`ran` false, `status`, `message`, `errors`, and `unread` when
the body could not be read) in REST's 502 body beside `error`, the A2A data part, MCP's fixed first
line, and the shell's line of JSON on stdout, with exit 4. A rollback the vendor refused after its
safety snapshot was taken gives the same, and names the snapshot in the sentence and as `snapshot`.

A read whose answer cannot be written says why in one sentence (REST 502, the shell 2, an
error on MCP and A2A), with no `code`: no call changed anything. A read whose 2xx body cannot be
read says that the vendor answered and its answer could not be read, and why, the same on every
door (REST 502, the shell 4, an error on MCP and A2A).

---

## Built on Proximo

What operators have built on the door, as they measured it. Proximo does not pick a way to drive it; this
is the record of who does.

- **[proxmox-manager-agent-skill](https://github.com/kevwillow/proxmox-manager-agent-skill)** (kevwillow,
  MIT): an agent playbook for running a Proxmox homelab or small cluster, with a token-setup template for
  Proximo's read and write pair, re-measured against Proximo 0.46.2 on PVE 9.2.2. Its author's measured
  findings became 0.44.2, 0.48.0 and 0.48.1 (issues #82 and #100).

Built something on it? Open an issue with what you measured, and it goes here under your name.

## Pull the keys anytime

Revoke instantly in the GUI (**Datacenter → Permissions → API Tokens → Remove**) or:

```bash
pveum user token remove proximo@pve read
```

The moment the token is gone, Proximo can do nothing at all.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| **TLS / certificate error** | Your Proxmox uses a self-signed cert. Point `PROXIMO_CA_BUNDLE` at the NODE's certificate, not the cluster CA, or pin `PROXIMO_FINGERPRINT`; don't disable verification. |
| **`CA cert does not include key usage extension`** | You pinned the cluster CA. Proxmox issues it with `CA:TRUE` but no `keyUsage`, and a strict-verifying stack (Python 3.13 enables `VERIFY_X509_STRICT` by default) refuses it. Pin the node cert, or keep the cluster CA and set `PROXIMO_TLS_STRICT=false` (a target's `tls_strict = false`): it clears only that strictness for the CA bundle, the chain and the hostname or IP are still checked, and `proximo doctor` flags it. A pinned leaf breaks when Proxmox renews the node's cert; the cluster CA does not. |
| **`TLS pin mismatch` (doctor) / `fingerprint mismatch` (a call)** | The node presents a certificate other than the one you pinned. Proxmox renews a node's certificate on its own as it nears expiry, so a pinned leaf (a fingerprint, or a `PROXIMO_CA_BUNDLE` holding the node's cert) breaks on a schedule you do not set. Confirm the new certificate on the node itself (its Certificates panel in the GUI), then re-pin; `proximo doctor` prints the fingerprint the server presents and the one you pinned. |
| **401 Unauthorized** | Token secret wrong, or the file isn't exactly `user@realm!tokenid=secret` (no trailing newline). |
| **`refusing ... group/other-accessible`** | Your token (or audit-key) file is readable by other users on the box. The message names the file — `chmod 600` it. |
| **403 from the vendor** | The token lacks that privilege. Proxmox is the one refusing; grant the role to both the token and its user, scoped to the path you mean. |
| **`403 Permission check failed (/pool/<name>, Pool.Audit)`** | A write grant on the pool replaced the user's inherited `PVEAuditor` there. Add `PVEAuditor` on `/pool/<name>` for the user and the write token ([A pool scope](#a-pool-scope-and-cloning-into-it)); `mint` prints it. |
| **`403 ... (/vms/<template>, VM.Clone)` on a clone into a pool** | The template lives outside the scope. A clone needs `VM.Clone`, `Datastore.AllocateSpace` and `SDN.Use` beyond it ([A pool scope](#a-pool-scope-and-cloning-into-it)). |
| **`needs: "arm"` / `"tier"` / `"held"`** | Not errors: the refusal names what would change the answer. Arm (Step 6); an untiered address is never mutated; a held one never opens. |
| **`... is set, and the core no longer reads it`** | A switch of an older release is still in your env (`PROXIMO_SCOPE_PATH`, `PROXIMO_ARM_TTL`, `PROXIMO_AUDIT_KEYED=off`). The door refuses to start rather than quietly run without the gate you thought you had. Unset it; the message says the vendor's way. |
| **Connection refused / timeout** | Wrong host or port (the Proxmox API is `:8006`), or a firewall in the way. |
| **A shell call refused** | The lane is off by default; open it with its switch and allowlist. The default box needs `PROXIMO_SSH_TARGET`; a named PVE target needs a matching `[targets.<name>.nodes]` entry. |
| **A remote MCP client can't connect** | The default `proximo` command serves stdio only — a networked MCP client needs `proximo-mcp-http`. The HTTP door speaks REST, not MCP. |
| **Running bare `proximo` in a terminal just sits there** | That's correct, not a hang: it's an MCP stdio server waiting for a client to speak the protocol over stdin. The verbs (`proximo doctor`, `proximo mint pve`) answer and exit. |

---

Stuck? `proximo doctor` is the source of truth for what stands and what is reached — start there.
