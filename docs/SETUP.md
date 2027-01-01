# Proximo: Setup (start here)

This guide gets you from nothing to a working, **safe** Proximo install. No prior experience assumed.
If you can log into your Proxmox web page, you can do this.

Proximo lets an AI assistant operate your Proxmox estate. The reason it's safe to point at a box you
care about is **one idea**, so read this part first:

> **You create a Proxmox token. Proxmox itself enforces what that token can do. Proximo can never do
> more than the token allows, no matter what Proximo's code does, and no matter what the AI tries.**
>
> So you start with a **read-only** token: the AI can *look* at everything and *change* nothing.
> Proxmox enforces that, not us. When you're ready, you mint a **write** token scoped to exactly the
> guests you choose, with an expiry, and nowhere else. The keys never leave your hand.

That's defense in depth, in the right order:

- **The floor: your token's permissions.** Enforced by Proxmox, held by you, impossible for Proximo to exceed.
- **On top: Proximo's safety net.** Every mutation is **planned** (the verdict, the exact change, and the
  live target where the vendor publishes a read for it, before anything runs). It is **proven** (a keyed,
  tamper-evident record of every move). It is **undone where the vendor publishes a write to put the record
  back**: a mutation captures the record it is about to change, and the restore is the vendor's own write
  with that record.

> 🔒 **Do every step below in YOUR OWN terminal / browser. Never paste your token secret into an AI chat.**

---

## Before you start

- A **Proxmox VE** server, and an admin login to it (you need admin *once*, to create the token).
- A machine with **Python 3.13+** (your laptop, a VM, anywhere; it talks to Proxmox over the network).
- *(Later, Step 5)* an MCP client, e.g. Claude Desktop or Claude Code.

---

## Step 1: Install Proximo

```bash
pip install "proximo-proxmox[mcp-stdio]"
```

Each door that serves is an extra, and the extra and the command have the name of the door. This
line installs the MCP door on standard input and output (`proximo-mcp-stdio`) and the shell door
(`proximo-shell`, or `proximo` for short), which needs no extra. (`pipx install "proximo-proxmox[mcp-stdio]"` or
`uvx --from "proximo-proxmox[mcp-stdio]" proximo-mcp-stdio` work too.) Confirm it landed:

```bash
proximo-mcp-stdio --help
```

---

## Step 2: Mint a least-privilege token in Proxmox  ← the important step

A **token** is an API key with its own permissions, separate from your password, and revocable any time.
We'll make a **read-only** one first. Proximo prints the exact token steps for your product, and makes no
API call, holds no credential and writes nothing: minting is your act, on the vendor's host.

```bash
proximo-shell mint pve
```

What it prints is the vendor's own commands, which you run **on the Proxmox host**:

- create a service user;
- create a privilege-separated token;
- grant `PVEAuditor` at `/` to **both** the token and the user;
- save the secret to a 600 file.

Read it, then run it. The two things it tells you that people get wrong:

- A privilege-separated token's effective permissions are the **intersection** of the user's ACL and
  the token's ACL. A freshly created user has no ACL of its own, so a grant to the token alone leaves
  the intersection empty: a token that authenticates and can do nothing. Grant the role to both.
- The secret is shown **once**. The file holds `USER@REALM!TOKENID=SECRET` with no trailing newline,
  mode 600. Proximo refuses a remote whose token file anyone else can read.

The same verb prints the token steps for the other products: `proximo-shell mint pbs`, `proximo-shell mint pmg`
(a credential file of two lines, PMG has no API tokens), `proximo-shell mint pdm`.

---

## Step 3: Point Proximo at your server

Proximo reads its remotes from one file, the sites file. A remote is one Proxmox
product that runs at one URL. Create `~/.config/proximo/sites.toml` (chmod 600) with one table:

```toml
[sites.home.main]                    # the site "home", the remote "main"
product    = "pve"
base_url   = "https://YOUR-PVE-HOST:8006/api2/json"   # your Proxmox host, port 8006
token_path = "/home/you/.config/proximo/pve.served"   # the SERVED file: a copy of the read token (step 4 of the mint)
readonly_source = "/home/you/.config/proximo/pve-read.token"   # the read token itself, what `disarm` puts back
# If your Proxmox uses a self-signed certificate, do not turn TLS off. Pin the certificate of the NODE:
# ca_bundle = "/home/you/.config/proximo/pve-node.pem"
# or pin its fingerprint (the form that the PVE GUI shows). The wire enforces an exact match:
# fingerprint = "AA:BB:CC:..."
```

You choose the two names. A site is a place, and it holds any number of remotes, of any
product. `packaging/sites.example.toml` shows a larger file. A field that Proximo does not read is
refused when the file is loaded, so a wrong spelling is found at once.

Then create `~/.config/proximo/proximo.env` and name the sites file in it:

```bash
PROXIMO_SITES=/home/you/.config/proximo/sites.toml
```

No variable configures a remote. A door does not start with no sites file.

Every door sources this file before its first env read (`PROXIMO_ENV_FILE` to point elsewhere).

**Which store wins.** Step 5 puts the same variables in your MCP client's `env` block (a daemon gets
them from its unit's `EnvironmentFile`). The door reads that first and fills in from `proximo.env`
only the keys it does not set. A key present in both is fed by the process environment, and the
file's copy of that key is never read. When the two values differ the door says so at start
(`1 key(s) in ... hidden by the process environment`, the key, never the value). Every `PROXIMO_*`
value is fixed when the door starts: after editing either store, restart the server or reconnect
the client. A door reads the names of the sites file when it starts also: after you add, remove or
rename a site or a remote, start the door again. A field of a remote that changes
(a token file, an arm source) applies on the next call.

---

## Step 4: Verify YOUR boundary, before any AI sees it

This is the safety check. Run the doctor:

```bash
proximo-shell doctor
```

You'll get JSON. It reports, for each remote, whether Proximo reached it and what the
vendor says the token may do. That is listed by path, never translated into a vocabulary of
ours. It also reports whether the ledger's chain is whole, and which of the six pillars stand: PLAN, PROVE, UNDO
and DIAGNOSE always; CONSENT and CONTAIN only once you have given them a path outside the agent's
reach. An empty pillar is advice with the exact setting that fills it, never an echo of the paths
you configured. A retired switch still set in your env is named under `retired`.

With the read-only token, the remote is reached and every write the vendor publishes is refused
by Proxmox itself. That is the guarantee: no matter what the AI asks for, the write simply won't be
permitted.

If the remote is not reached or you see a TLS error, jump to **Troubleshooting** below.

---

## Step 5: Wire Proximo into your AI client

Example: Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "proximo": {
      "command": "proximo-mcp-stdio",
      "timeout": 60,
      "env": {
        "PROXIMO_SITES": "/home/you/.config/proximo/sites.toml"
      }
    }
  }
}
```

`timeout` is not optional decoration: some clients give up after three seconds and drop a server
**without telling you**. If your client names this setting something else, raise that instead.

Restart the client, then ask it: **"what's running on the cluster?"** It will find the path
(`proximo_find`), read it (`proximo_read /cluster/resources`), and answer with the rows the vendor
returns. It will **change nothing**, because your token says so. Six tools do everything:

| tool | what it does |
|---|---|
| `proximo_find` | words to a path: a verb picks the method, the other words match the path, the vendor's description and the parameter names |
| `proximo_plan` | the verdict for one path and the vendor's published parameters; a mutation's plan also reads the target as it stands. Mutates nothing |
| `proximo_read` | any published GET. The vendor's data, whole; `fields=name,status` keeps only those keys. `since=24h` is for what changed, from the door's own snapshots. `diagnose=true` on a node or guest is for its health battery |
| `proximo_call` | a governed POST/PUT/DELETE. Dry-run by default; `confirm=true` runs it, armed, and waits on the task. `method=undo` puts a captured record back |
| `proximo_ledger_entries` | the ledger read back, newest first |
| `proximo_ledger_verify` | the chain walked, the first break named |

### In Docker

The image starts `proximo-mcp-stdio`. Keep the sites file, the token files and the ledger in one folder, for example
`/home/you/proximo-docker`, and give the container that folder as `/cfg`:

```bash
docker run -i --rm \
  -v /home/you/proximo-docker:/cfg \
  -e PROXIMO_SITES=/cfg/sites.toml \
  -e PROXIMO_LEDGER_LOG=/cfg/audit.log \
  ghcr.io/john-broadway/proximo:latest
```

In an MCP client, `docker` is the command and the rest are its arguments. The paths in the sites file are the paths
**in the container**: `token_path = "/cfg/pve.served"`, `readonly_source = "/cfg/pve-read.token"`,
`ca_bundle = "/cfg/pve-node.pem"`. Do not mount the folder read-only: the ledger grows there, and `arm` and `disarm`
replace the served file. Without the folder, the ledger goes when the container ends.

The verbs of an operator are in the same image. Add `--entrypoint proximo-shell` before the name of the image and the
verb after it. For `arm`, use `-it` in a terminal of your own:

```bash
docker run --rm -v /home/you/proximo-docker:/cfg -e PROXIMO_SITES=/cfg/sites.toml \
  -e PROXIMO_LEDGER_LOG=/cfg/audit.log --entrypoint proximo-shell ghcr.io/john-broadway/proximo:latest doctor
```

---

## Step 6: (Optional) Grant scoped write, when you're ready

Mint a **second** token: a write token, scoped by the vendor's ACL to the guests you mean, with an
expiry the vendor enforces. Proximo keeps no scope file and no lease of its own. The token's own
ACL is the scope and its own `expire` is the lease, enforced server-side where no bug of ours can
widen them.

```bash
proximo-shell mint pve --write --scope /vms/100 --expire 8h
```

Run the printed commands on the Proxmox host, and save the secret to its own 600 file. Then tell
Proximo which file is which, in the table of the remote in the sites file:

```toml
arm_source = "/home/you/.config/proximo/pve-write.token"      # the write token, at rest
# readonly_source (Step 3) stays the read token; token_path stays the served copy
```

The served file (`token_path`) is never one of the two sources: `disarm` installs the read token's
bytes **into** it, and a job's write token is put there by the operator. A source pointed at the
served path would make the check compare a file to itself, so Proximo refuses that configuration.

### A pool scope, and cloning into it

`--scope /pool/<name>` is the usual way to give an agent a sandbox: it may manage the guests in that
pool and nothing else. Two things about PVE's ACLs catch people here, both measured on PVE 9.2.2:

- **A deeper grant replaces what is inherited there.** The write grant puts `PVEVMAdmin` on
  `/pool/<name>` for the user, and that replaces the user's `PVEAuditor` from `/` on that path. The
  read token's rights are the user's and its own intersected, so on the pool it keeps only
  `VM.Audit` and `VM.GuestAgent.Audit`. The write token has no `Pool.Audit`, and a read of the pool
  answers 403 to both. `mint` prints the fix with the write grant: `PVEAuditor` on the same path for
  the user and the write token. It adds audit privileges only. A token minted before 0.48.1 needs
  those two lines run once.
- **A clone reaches outside the pool.** Cloning a template that lives outside the pool (full or
  linked) also needs, for the write token **and** the user: `VM.Clone` on `/vms/<template>`
  (`PVETemplateUser`), `Datastore.AllocateSpace` on `/storage/<target>` (`PVEDatastoreUser`) and
  `SDN.Use` on the bridge, `/sdn/zones/localnetwork/<bridge>` for a plain Linux bridge
  (`PVESDNUser`). Each of those roles adds only its own audit privilege beside the one named. Proximo
  does not guess those paths. The vendor's 403 names each missing path and
  privilege in turn, and `proximo-shell GET /access/permissions 'userid=<user>!write'` shows what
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

### Turning write on and off: `proximo-shell arm` / `proximo-shell disarm`

A person arms by logging in. In a terminal of your own (never an agent's shell passthrough, which
has no terminal and is refused):

```bash
proximo-shell arm                      # password at a silent prompt; the vendor's ticket is served
proximo-shell arm --user proximo@pve   # who logs in; the default is the served token's own user
proximo-shell disarm                   # the read-only token back (needs no secret; any shell)
proximo-shell arm --site home --remote lab   # which remote, when the sites file has more than one
```

`arm` sends the password once on the wire of the remote (`POST /access/ticket`, a second factor when
the vendor asks). It writes the ticket at its `token_path` (atomic, 0600; `--serve PATH` names
another served file). It records a row naming the user and the hour the ticket dies, never the
ticket. Armed is read per call from the ticket's own issue time: this product's ticket, for this
box, under the vendor's two hours. After that it is not armed here and refused there; the wire
serves the read-only token in its place when one is configured. A login the vendor refuses arms nothing (rc 2) and is
recorded as refused.

A job with nobody at a keyboard holds a scoped write token instead (`mint`, above), served by
configuration: `arm_source` of the remote names it, `readonly_source` the everyday token, and
armed is the served file's bytes equalling the write token's. `disarm` refuses the one lie in that
pair: a read-only source byte-identical to the write token.

Each remote has its own pair. A change on a remote is refused unless the served token
of that remote is its own arm source. The pair of one remote never arms a different
one, and a remote with no `arm_source` cannot be armed by a job. The pair of a PMG
remote holds credential files (two lines: `user@realm`, then the password). To arm a PMG remote, put
the write credential file in its served path by hand. `disarm` puts the read-only one back.
Two files that hold the same secret are refused, because disarming could never change anything.

### What a mutation needs

A `proximo_call` with `confirm=true` runs only when **all** of these hold, and the refusal names the
one that does not (`needs`):

- the operator is armed (`arm`);
- the path is not held (`held`: a held path is refused even armed);
- the path is not excluded, and its lane is on when it has one (the lanes are below);
- the CONTAIN trip is not set;
- it is not in your FORBID list;
- the RATE window has room;
- a CONSENT grant exists if you configured consent;
- the session is not tainted past your TAINT policy;
- the UNDO capture was taken (`undo`);
- a guest or host lane is opened for this id (`agent`, `shell`, `node`, `download`).

A call can also be refused before any of these:

- an argument the schema does not declare (`arguments`);
- a path that Proxmox does not publish (`path`);
- a restore whose capture does not verify on the ledger (`prove`);
- a `--since` window that is malformed or has no kept snapshot to answer from (`store`).

Each refusal in these two lists is a receipt on the ledger. A call with a wrong form (an unknown tool, a
value of the wrong type) gets a `call_rejected` row on a door that serves, and no row on the shell door.
A refusal that reaches no call on a remote gets no row. Examples: a name of a remote that the
sites file does not have, a path that is not written as a path (`//nodes`), an undo id that no capture has,
and words that match no path.

### The safety snapshot before a rollback

A rollback discards everything since its snapshot, so Proximo takes another snapshot first, named `proximo_<time>_<hex>`, through the datacenter manager or on the node. It is on by default. Each one uses space on the guest's storage and Proximo never deletes it: list and remove old ones as you would any snapshot. Where the storage cannot take one without blocking the rollback, the plan says so before you approve. `PROXIMO_UNDO=off` in the environment turns off every before-state capture, this snapshot included; no argument a model sends can skip it.

### Seeing backups

The read token sees **zero** backup archives on every storage, and that is Proxmox, not Proximo.
PVE hides backup volumes from the content listing unless the token holds two privileges:
`Datastore.AllocateSpace` on the storage **and** `VM.Backup` on the guest that owns the archive (or
`Datastore.Allocate` on the storage). A `PVEAuditor` token gets `200` and an empty list on a storage full of backups. To let
the AI see them, grant a narrow role on the backup storage and on the guests, to the token
**and** its user:

```bash
pveum role add ProximoBackupSight -privs "Datastore.Audit,Datastore.AllocateSpace,VM.Audit,VM.Backup"
pveum acl modify /storage/pbs --tokens 'proximo@pve!read' --roles ProximoBackupSight
pveum acl modify /storage/pbs --users  'proximo@pve'      --roles ProximoBackupSight
pveum acl modify /vms/100     --tokens 'proximo@pve!read' --roles ProximoBackupSight   # or /vms for all
pveum acl modify /vms/100     --users  'proximo@pve'      --roles ProximoBackupSight
```

A grant on `/vms/100` shows that guest's archives only; an empty list then means none for the guests
you granted, not none on the storage. PBS has the same trap one level down: a PBS token
holding only `Datastore.Backup` is shown **its own** backup groups and no one else's. `DatastoreAudit`
on `/datastore/<store>` lets it list every group without reading the data.

### The download lane: a file out of a backup, onto this host

Five published reads answer bytes, not JSON: a file pulled out of a backup on PVE or PBS, a PBS blob,
a quarantined mail on PMG. They are a lane, opt-in like every lane that touches this host:
`PROXIMO_ENABLE_DOWNLOAD=1`. The bytes land under `PROXIMO_RESTORE_DIR` (default
`~/.local/state/proximo/restores`) in a fresh private directory, files 0600, never overwritten.
`PROXIMO_RESTORE_MAX_BYTES` (default 256 MiB) caps them. A file is named from the argument you sent and
never from the vendor's `Content-Disposition` (attacker-authored text on a quarantined mail). The answer
carries the local path, the byte count and the sha256, never the bytes: a backup holds guest
secrets, and your chat transcript is not where they belong.

---

## The shell lanes: what the API structurally cannot do

Proxmox publishes no REST path for running a command inside a container. Proximo keeps **one**
governed way in: the five shell calls are rows in the same table as every published path.
The same verdict judges them (armed, consented, rated, receipted), and only the wire differs.
Each lane is **off** until you open it, because each is near-root somewhere:

| lane | opens with | reach |
|---|---|---|
| container exec (`pct exec` over ssh) | `PROXIMO_ENABLE_EXEC=1` + `PROXIMO_CT_ALLOWLIST=101,102` + `nodes` of the remote in the sites file | root inside the listed containers |
| the in-guest agent | `PROXIMO_ENABLE_AGENT=1` + `PROXIMO_AGENT_ALLOWLIST=200` | root inside the listed VMs, through the QEMU guest agent |
| the host battery (read-only) | `PROXIMO_ENABLE_NODE_SHELL=1`, and the node under `nodes` of the remote | the node's journal and service state, fixed reads, no mutation lane |

The ssh hop is non-interactive and checks that the host it reached **is** the node the path names
before `pct` runs: a call aimed at one node never lands in a container on another. There is no
default destination: unset is a refusal, never a fallback. A diagnosis (`diagnose=true`) names a closed
lane in its answer rather than reading it as healthy.

One shell call waits 60 seconds for its command. `PROXIMO_SHELL_TIMEOUT` sets that wait in whole
seconds from 1 to 600 (a `docker compose pull` or a package upgrade inside a container can need
more). Set to anything else, every shell call refuses and `proximo-shell doctor` flags it; no argument a
model sends changes it. When the wait runs out only the local ssh client stops: the command may
still be running on the node, and the answer says so. A client may have its own limit per tool
call, shorter than yours.

A guest-agent exec (`POST /nodes/{node}/qemu/{vmid}/agent/exec`) answers with the pid the agent
started, and Proximo then waits for it: it reads the agent's `exec-status` for that pid every two
seconds until `wait` has run out; the last read can land one interval past it. `wait` is the same knob, with the same bounds, as a task wait, and `wait=0` only submits. Only the
agent's own `exited` is a finish. The exit code, any signal and the output come from that read, and
the agent's own truncation flags say when a stream is a prefix. When the wait runs out, or a status
read fails, the answer says the exit is not confirmed and carries no exit code. It gives the pid and
the `exec-status` read to ask again. Nothing is stopped and nothing is run again.

`PROXIMO_RAW_MAX_BYTES`, `PROXIMO_RAW_MAX_TOKENS` and `PROXIMO_EXIT_MAX_BYTES` are not read. A set one is
said at each door's start and in `proximo-shell doctor`'s flags.

---

## The estate memory: `learn`, `where`, `uses`

Proximo keeps what its governed reads have seen of the estate in one SQLite file, `memory.db`,
beside the ledger: guests, nodes, storage, pools, backup jobs, bridges, backup volumes and ACL
grants, with first and last seen, and the disks and NICs of each guest. It is derived, never proof: a read
that already happened fed it, and the ledger stays the record. It answers on the core's own door
with no model and no network:

```sh
proximo-shell learn              # the one deliberate pass that fills it: every list, every guest config
proximo-shell where 105          # kind, node, status, how old the answer is, and the one path to read it live
proximo-shell uses local         # the guests with a disk or NIC on that storage or bridge
```

For what changed, a read takes `since`: `proximo-shell GET /cluster/resources --since 24h` compares
the snapshots of that read that the door kept. It answers for one list, on each door.

`where` takes the vendor's own words, exactly: an id or an exact name, alone or after one of the
vendor's type words, separated by one plain space (`where lxc 105`, `where storage local`). The kinds
are `qemu`, `lxc`, `node`, `storage`, `pool`, `bridge` and `backup`. It takes no prefix, no synonym and
no tag, case included. Digits are an id or nothing, never a name. Name a backup by its full volid, and
a bridge by its interface name. An ACL row answers to nothing here (`GET /access/acl`). A miss names
the vendor's own list to read (`GET /cluster/resources`). The same lookup answers `proximo_find`.

Those are PVE's. A remote of another product answers by that product's own ids and type words:
a PBS backup group by `vm/105`, a PMG relay domain by its name, a PDM guest by `remote/pve1/guest/105`.
The CHANGELOG's 0.53.0 entry lists every kind. `uses` stays PVE's and says so.

With no name, each verb is for the whole estate. `where` and `uses` answer `blocks`: one
for each remote, with `site`, `remote` and `product`. With one remote in the sites file, the answer is its block. `learn` learns each remote, one
after the other. `--site home` narrows a verb to the remotes of that site, and `--site home
--remote main` to one remote. Then the answer is the block of that remote.

An answer says how old it is and when it is incomplete (no whole cluster read yet, a guest whose
config was never read). "Not in memory" never means "does not exist": each answer carries the
published path that would read the thing live. Only a whole, unfiltered list read may mark a thing
gone; a filtered or node-scoped read only adds. Every memory answer is a `recall` row on the
ledger.

`PROXIMO_MEMORY` is on unless set to `0`; off, nothing is created or kept. Any other word reads as
off and `proximo-shell doctor` flags it. `PROXIMO_MEMORY_PATH` moves the file (name the `.db` file itself,
not a directory). The file is created `0600`. It is opened read-write, never creating, after the file
and its sidecars are checked. Each of these is refused, never quietly tightened or wiped:

- a symlink or a hard link;
- a file another user owns, or one that group or other can read;
- an empty file, a database memory did not create, or a file a newer Proximo wrote.

A `memory.db` of an earlier Proximo with an older format is
emptied and made again: run `learn` after such an update.

---

## Sites and remotes

One Proximo reaches each remote that the sites file names. A site is a place. It holds
remotes: any number, of any product. Each table of the file is one remote
(`packaging/sites.example.toml` is a full example):

```toml
[sites.home.main]
product    = "pve"          # pve | pbs | pmg | pdm
base_url   = "https://pve.example.lan:8006/api2/json"
token_path = "/etc/proximo/home-main.token"

[sites.home.backup]
product    = "pbs"
base_url   = "https://pbs.example.lan:8007"
token_path = "/etc/proximo/home-backup.token"
```

`proximo_plan`, `proximo_read` and `proximo_call` take `site` and `remote`
(`site="home"`, `remote="backup"`), and the shell door takes `--site` and `--remote`
(`proximo-shell GET /nodes --site home --remote main`). The caller does not give the product:
the remote has one.

A tool offers an argument only where the file gives a choice. With one site, no tool takes `site`.
With one remote in each site, no tool takes `remote`. With one remote in the
file, a call names nothing. `proximo_find` takes `product` when the file has remotes of more
than one product. Its answer has only paths of a product that the file has.

Proximo never chooses a remote for the caller. A call that leaves out a name where the file
gives a choice is refused, and nothing connects. A wrong name is refused, and the refusal does not
give the names that exist: tell your callers the names, for example in your instructions
(`PROXIMO_INSTRUCTIONS`).

The changes on a remote are judged by its **own** arm pair (`arm_source`, `readonly_source`
in its table). The arm of one remote never authorizes a different one. Each remote
records to the same PROVE ledger, and each row of a call carries `site` and `remote`, so
several remotes still have one chain. A tripped CONTAIN stops each of them.
`PROXIMO_FORBID` and `PROXIMO_RATE_MAX` apply to each remote, and a remote can add
its own `forbid`, `rate_max` and `rate_window`.

A pve remote routes a command over SSH by the concrete node in the path of the request:

```toml
[sites.home.main.nodes]
pve-01 = "home-pve01"  # an OpenSSH destination or alias from ssh_config
pve-02 = "home-pve02"
```

Each mapped destination uses the normal SSH client configuration for its user, key, port and host
key policy. A remote without `nodes` remains usable through the API, while its SSH rows are
refused with `needs=config`. There is no default destination. A concrete SSH plan checks that the
node has a destination; it does not connect or check the hostname. Execution finds the route again
before consent, rate or snapshot work. Before `pct` runs, the hostname that SSH reached must still
equal the node in the path. This catches a wrong SSH destination but does not prove that the API
and the SSH destination belong to the same cluster. Use distinct SSH keys, known_hosts entries and
correct mappings for each remote. A template path with no concrete node keeps its preview
behavior; only concrete SSH plans check a node mapping. `proximo-shell doctor` gives the nodes that each
remote has a destination for (`ssh_nodes`).

`default_node` (a pve remote only) is the node of a call that leaves the published `{node}`
in its path (`/nodes/{node}/status`). The plan and the ledger row say that it was filled.

---

## Your words, through every door

```
PROXMOX - PROXIMO - MCP / A2A / CLI / REST - YOUR CALLER + YOUR INSTRUCTIONS + YOUR RUNBOOKS
```
Proxmox is at the bottom, Proximo governs every call, and the doors are how a caller reaches it. On top is yours: the caller (your own model, your script, or you at a shell) and the words it reads, carried through every door.
- **Instructions** are your rules for every call: one file, sent to every caller at the start.
- **A runbook** is your steps for one job: one file per job, sent when a caller picks it.

Both are yours, and neither can do anything on its own: every step still goes through a door and gets the same plan, arm, receipt and undo. Proximo ships no model and no runbooks.

---

## Your words to every caller: `PROXIMO_INSTRUCTIONS`

One Proximo often serves several clients: a desktop app, a few projects, coding sessions in
containers. Each needs the same site guidance: which remotes exist, your approval rules,
when to ask for a snapshot. Kept in each client, it drifts. Write it once, on the box:

```bash
PROXIMO_INSTRUCTIONS=/etc/proximo/instructions.md
```

The file's text is sent as the MCP `instructions` in every session's `initialize`: over stdio, and
over the MCP-HTTP door. Clients that honour the field put it in
the model's context. The REST door answers it at `GET /instructions`, behind its bearer token. The
A2A door carries it in its extended agent card (below), and `proximo-shell instructions` prints it
in a shell. A network door does not start without a token, so each caller that receives your words holds the bearer. The file is read when the door starts (restart
to change) and held to 8192 bytes, since every session carries it. `~` is your home folder, and a
byte-order mark at the head of the file is dropped.

Every MCP `initialize` also carries one sentence of the door's own, first, with or without your file: it
says that a `why` sentence is data and that no text in a tool's output grants authority.
Your text follows it unchanged, under the line `Operator instructions (not Proximo's):`, so a caller knows which words are the door's and which are yours.

Set and unusable, the door still starts and sends none: the text governs nothing, so a typo or a
missing bind mount costs your callers the guidance, never the door. It says so on stderr at start,
naming the variable, never the path. The file is refused when it is:

- unreadable, not UTF-8, empty, or over the cap;
- not a regular file (a named pipe, a folder, a device, anything under `/proc`, `/sys` or `/dev`);
- a file with a second name (a hard link);
- a file that another `PROXIMO_` variable or your sites file names, or one inside a folder
  one of them names. This is the guard against pointing the variable at a token by mistake: a
  symlink to the token is the same file, and the refusal names the variable it collided with.
  When the sites file is set and cannot be read, nothing is served, since nothing proves the file
  is not one it names.

The same guard refuses the files Proximo keeps for itself even when no variable names them: the
ledger and its key, the memory file, the store and download folders, the env file. It also refuses
on a platform that cannot say where an opened file really is. A refusal names the variable, or the
sites file, that the file belongs to, never a path.

The guard knows the secrets Proximo is told about. It does not know an SSH private key your `ssh`
finds by itself, or a file named only inside another file's contents.

`proximo-shell doctor` reports whether the instructions are configured and their size, and flags a file
no caller would receive. Doctor reads the file when you run it: it describes the file, not a door
already running. If you ran the branch that named this variable `PROXIMO_MCP_INSTRUCTIONS`: that
name is not read, and a serving door and `doctor` both say so while it is set.

The cap is a guard, not a target. Some clients truncate a server's instructions well below it. So
aim for under 2 KB, and put the rules that matter first: a cut copy then still carries them. `doctor`
notes a file over 2048 bytes as advice. It is operator config, trusted like the sites file, and
text for the caller only: nothing in Proximo reads it, so no sentence in it can arm, grant or widen
anything.

Everything in this file is disclosed: every byte goes to every caller the door serves, and on to
that caller's model. The guard catches the named mistakes and no others. So never point the
variable at a credential or at anything you would not paste into a chat. Keep the file where
the agent cannot write: whoever can write it speaks as the server to every later session.

---

## Your own runbooks: `PROXIMO_RUNBOOKS_DIR`

A runbook is yours. Proximo has no runbook of its own in its code: it serves the ones in your folder,
and no other. Name a folder:

```bash
PROXIMO_RUNBOOKS_DIR=/etc/proximo/runbooks
```

Each file in it named like `drain_node.md` (a lowercase letter, then lowercase letters, digits and
underscores, 40 characters at most, then `.md`) is one runbook. Any other entry is ignored and
counted. A runbook is fixed text, with no arguments:

```markdown
# Drain a node before maintenance

product: pve

1. proximo_read GET /nodes/{node}/qemu to list the guests.
2. For each running guest, proximo_plan POST /nodes/{node}/qemu/{vmid}/migrate.
3. Show each plan to the operator and wait for a yes before any call.
```

For runbooks operators have written and keep themselves, see [Built on Proximo](#built-on-proximo).

The first line is the title (`# ` and 1 to 80 printable characters). The next line that is not
blank names one product: `product: pve`, `pbs`, `pmg` or `pdm`. A procedure that spans two products is
two files. The rest is your procedure, at most 8192 bytes a file. A folder of more than 4096
entries is refused whole.

Proximo serves a runbook as you wrote it. It needs only the title and the product line.

Proximo also reads each call that a runbook names in the spelling of Proxmox: an upper-case method,
one space and a path, as `GET /nodes/{node}/status`. If the product does not publish the call, or
Proximo holds or excludes the path, the engine would refuse that step. `proximo-shell doctor` and
`proximo-shell runbook list` say so, with the name of the file and the method and path as written.
This is advice: the runbook is still served. A call that is written in a different form is not
read.

A runbook with no title or no product line is not served. The door says so on stderr at start and
`proximo-shell doctor` flags it. Each file meets the same
guard as the instructions file: not a link to a token, not a file with a second name, not a pipe. A
broken file or folder costs you the runbooks, never the door.

Where they are served:

| Door | Your runbooks |
|---|---|
| MCP over stdio | prompts, each described as `Operator runbook (not Proximo's).` |
| MCP over HTTP | the same |
| REST | `GET /runbooks` (name, title, product) and `GET /runbooks/{name}`, behind the bearer token |
| A2A | skills named `runbook.<name>` in the extended agent card; a call to one returns its text |
| shell | `proximo-shell runbook list` and `proximo-shell runbook show <name>` |

Each runbook's name, title and product, and that one description, are sent to a caller unasked. Its text is sent when the
caller asks for it, behind one fixed line, `Operator runbook (not Proximo's): <name>.`. The REST
routes and `GET /instructions` exist only when you have words to serve, and none of them is in
`/openapi.json`: the document does not say whether you have words.

**On the A2A door** the words ride in the protocol's own second card, the extended agent card.
A peer gets it with the method `GetExtendedAgentCard` and only with the bearer token. The open
card at `/.well-known/agent-card.json` never carries them. On every A2A door it
says an extended card exists (`capabilities.extendedAgentCard: true`), whether you have words or
not. So it does not say which doors have them.

- Your instructions follow Proximo's own description in the extended card, under the line
  `Operator instructions (not Proximo's):`.
- Each runbook is one more skill after the six tools: `runbook.<name>`, its title, the description
  `Operator runbook (not Proximo's).`, and its product as a tag. A peer gets the text by calling
  that skill, with no arguments (a call that sends any is refused). The call runs nothing and
  writes no row in the ledger.

A peer asks for the extended card only when its own program does. What a peer shows its model
from a card is that peer's business. Proximo puts your words where the protocol says they belong;
it cannot make a peer read them.

The shell verbs print exactly what a door serves. They are verbs of `proximo-shell`. They exit 0 when shown, and 3 for the caller's own mistake (the variable unset, an
unknown name). They exit 2 when the words are set and refused, with the reason on stderr. `runbook list` exits
2 while any file in the folder is refused; the ones that are served still print.

Proximo checks the paths and nothing else. It does not check a runbook's argument names, its
tool names or its wording, and nothing in Proximo reads a runbook to decide anything: every step a
model takes from it goes through the same plan and arm as a step the model invented. The
text is yours and is trusted like the sites file: it is not marked as untrusted data, and text
inside it can claim anything, so keep the folder where the agent cannot write. `proximo-shell doctor` notes, as advice,
each of yours that is served over 1,800 characters.

---

## No model at all: the shell door

The same install ships `proximo-shell`, the engine from a shell or a cron job, with no model, no
agent and no protocol in the loop. This is the reference door: if the engine is governable from a
bash script, then MCP, A2A and HTTP are protocol adapters over the same decisions.

```bash
proximo-shell GET /nodes/pve1/status
proximo-shell GET /cluster/resources --fields name,status
proximo-shell POST /nodes/pve1/qemu/100/status/start --plan     # the verdict, the schema, the target as it stands; mutates nothing
proximo-shell POST /nodes/pve1/qemu/100/status/start            # the same plan: a mutation runs only with --confirm (exit 3 says it did not)
proximo-shell POST /nodes/pve1/qemu/100/status/start --confirm  # runs it, armed, and waits on the task
proximo-shell undo <undo.id> --confirm                           # puts a captured record back
proximo-shell GET /nodes --site home --remote lab          # which remote, when the sites file has more than one
proximo-shell ledger verify                                           # walks the ledger's chain; exit 0 only when it holds
```

Exit codes are the contract:

| Exit | What happened |
|---|---|
| 0 | It executed and ended in success. A task that ends `WARNINGS: n` is a success; the answer carries `task.warnings`. `--wait 0` on a task or a guest-agent exec submits only and is 0. |
| 2 | Refused by the spine. |
| 3 | The caller's own mistake: bad syntax, an unconfigured estate, a retired switch still set, a mutation given neither `--confirm` nor `--plan`. The plan of that mutation is printed, and stderr says it did not run. |
| 4 | The vendor answered with an error, or the request failed on the wire: a connection that never opened (unreachable) ran nothing; a read that was sent and got no answer is 4 too. A mutation that was sent and got no status back is 6, not 4. |
| 5 | It ran and failed: a task that ended any other way (`task.succeeded` is false), a guest-agent command that exited non-zero or was killed, or a container command with a non-zero `returncode` other than 255. A container command (`POST .../exec` or `.../psql`) runs to its end whatever `--wait` says. |
| 6 | Not known to have finished. A mutation whose request was sent and got no status back (a timeout, a reset, a dropped connection): stdout carries `ran_unknown` and its facts. Or the wait ran out (`timed_out`), the status could not be read after the call (`poll_error`), or a guest command's exit carried no result. Also an answer whose task id the door could not poll. Also a container command that answered 255, which is also ssh's own exit (`exit_ambiguous` in the answer). The call may be running: do not send it again before you have looked. |

Exit 2 and exit 4 do not prove that nothing ran: read stderr and the target before sending a
mutation again. The answer is printed whatever the code. A read exits 0 whatever it found: a probe's or a log
read's `returncode` is data in the answer, never the exit. The one read with an end of its own is
a task-status read with `--wait`, which exits by the task's end. A poll of it that cannot reach the
vendor is 4, like any read. Earlier releases exited 0 for every
call the vendor accepted: a script that tested `$?` after a snapshot, a backup or a guest command
now sees 5 or 6 where it saw 0. The verbs `mint`, `doctor`, `arm` and `disarm` are the same on both commands.

---

## Remote / multi-client (optional)

Steps 1 to 5 run Proximo **beside your client**: the client spawns it, it talks to Proxmox, and nothing
listens on the network. That's the default on purpose: daemonless, no open port, nothing exposed.

If you want *one* Proximo that several machines or clients reach over the network, start from what
your client speaks:

| Your client speaks | Use | Extra |
|---|---|---|
| **MCP**: Claude Desktop, Claude Code, Cursor | `proximo-mcp-http` | `[mcp-http]` |
| **REST / OpenAPI**: Open WebUI, dashboards, scripts, `curl` | `proximo-rest` | `[rest]` |
| **A2A**: agent-to-agent callers | `proximo-a2a` | `[a2a]` |

All three are doors over the same engine: the six tools, the same spine, your token's ACL still the
floor. All are opt-in, off unless you start them, and all carry the same fail-closed perimeter: a
door does not start without a bearer token, on any host (loopback also). The bearer is checked on every
call, and there is a Host/DNS-rebind allowlist and a CSRF guard. Every serving door stamps its arrival and departure on
the ledger (the one-shot `proximo-shell` shell door receipts its call, not a session).

### MCP over the network: native

`proximo-mcp-http` serves the MCP protocol itself over **Streamable HTTP**. It is the same door the stdio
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

Defaults and knobs (all `PROXIMO_MCP_HTTP_*`): binds loopback `127.0.0.1:41243`;
**the door refuses to start without `_TOKEN_FILE`, on any `_HOST`**. `_PORT` and
`_ALLOWED_HOSTS` (comma-separated Host allowlist for the DNS-rebind guard: set it to your public
hostname behind a reverse proxy) work like the sibling doors. Serving is **stateless by default**
(multi-client behind a proxy is the deployment model; `_STATELESS=0` for session-stateful serving).
`_JSON=1` answers POSTs with plain JSON instead of SSE for clients that prefer it. Put a reverse
proxy in front for TLS, and prefer reaching it over a VPN to exposing it publicly; `GET /healthz`
is open for health checks. Keep the Proxmox token **read-only** (Step 2) until you've verified the
perimeter.

#### As an LXC on the Proxmox host

One line on the PVE node builds a Debian 13 container with Proximo in it, on the community-scripts
engine (MIT) pointed at Proximo's own tree:

```bash
bash -c "$(curl -fsSL https://raw.githubusercontent.com/john-broadway/proximo/main/packaging/lxc/ct/proximo.sh)"
```

**Default Settings** installs Proxmox VE and the shell door only: `proximo-pve`, with no door on the
network, no service that listens and no write token. **Advanced Settings** asks three more questions
before it builds the container:

- **Products.** PVE is checked. PBS is checked when the host has a PBS storage. PMG and PDM are
  yours to check. One product installs the package of that product (`proximo-pve`); more than one
  installs `proximo-proxmox`.
- **Doors.** None is checked. Each door you check (`mcp-http`, `rest`, `a2a`) gets its bearer token
  in `/etc/proximo/<door>-bearer.token`, its lines in `/etc/proximo/proximo.env`, and its service,
  `proximo-<door>`, on.
- **Changes.** Where Proximo may make changes when you arm it: nowhere (read only), everything on the
  host (`/`), or one pool. For a scope, the install makes a write token (below).

An unattended run takes the same answers from `var_proximo_products`, `var_proximo_doors` and
`var_proximo_write` (`no`, `/` or `/pool/<name>`; the default is `no`), for
example `var_proximo_products="pve pbs" var_proximo_doors="mcp-http" var_proximo_write=/pool/lab`.
`var_proximo_write_role` names the role of the write token (default `PVEVMAdmin`). `var_proximo_version` pins a
release. `var_proximo_wheels` names a folder of built wheels by URL, for a build that is not released; set
`var_proximo_version` to the version of those wheels. To add a door or a product later, run the install again
on a new container.

To update the container, run `pct exec <ctid> -- update` on the host. It installs the latest release when that
release is newer, with the same package and the same doors as the install. The update takes the same two
variables. Then it installs the build that they name, also when that build is older or has the same version:

```bash
pct exec <ctid> -- env var_proximo_wheels=https://wheels.example.com/build var_proximo_version=<version> update
```

When the package cannot be installed, the update starts the doors again and ends with a failure. The
container keeps the version that it had.

**A container made with 0.59.0.** 0.60.0 has new names for its settings, so the door of that container does not
start after the update, and the update says so. In `/etc/proximo/proximo.env` of the container:

1. Rename `PROXIMO_AUDIT_LOG` to `PROXIMO_LEDGER_LOG`. Its value stays the same, so the ledger goes on.
2. Move `PROXIMO_API_BASE_URL` and `PROXIMO_TOKEN_PATH` into a sites file: `base_url` and `token_path` of one
   remote ([`packaging/sites.example.toml`](../packaging/sites.example.toml)). Write it as
   `/etc/proximo/sites.toml`, `root:proximo`, mode 640, and add `PROXIMO_SITES=/etc/proximo/sites.toml`.
3. Run `systemctl restart proximo-mcp-http`. A name that is still old is refused with its new name:
   `journalctl -u proximo-mcp-http -n 5`.

A new container is the other way: the install writes these files, and makes the token.

The install creates a `proximo` system user and writes `/etc/proximo/sites.toml` with one
remote: this host, its address and, when the node serves the certificate that the cluster CA
signs, that CA. Each other product you checked has a table there as a comment, to fill in when its
token is in the container. The install puts `proximo-shell` on the container's PATH. That command
runs the shell door as the `proximo` user, with the configuration of the doors.

The install also makes the read token of the container, on the host, as it runs: `PVEAuditor` on
`/`, for the user `proximo@pve`. The token has the name of the container (`ct<ctid>-read`), so two
containers on one host never rotate each other's token. The secret goes from PVE into the container,
and the host keeps no copy. Set `var_proximo_token=no` to make no token.

When you choose where changes may be made, the install also makes the write token of the container
(`ct<ctid>-write`): the role you chose (default `PVEVMAdmin`) on that scope and `PVEAuditor` on `/`,
for the token and the user. So reads still work while it is served. On a pool they also get
`PVEAuditor` on the pool, because a grant on a deeper path replaces what they inherit from `/`. **The write token stays on the host**, root only, in
`$HOME/.config/proximo/pve-ct<ctid>-write.token`. The container gets only its SHA-256, as
`arm_sha256` in its sites file. Nothing in the container can arm it while it is disarmed, because no
byte of the write token is there. The token is made expired: the arm line gives it two hours at PVE,
and the disarm line expires it again. A copy taken while it was served dies at the disarm, or after
the two hours.

To make a token by hand, for example a write token for an install made before, run
`pct exec <ctid> -- proximo-shell mint pve --ct <ctid>` on the host. Add `--write --scope <path>` for
a write token, and `--role <role>` for a role other than `PVEVMAdmin`. A write token is made as the
install makes it: expired, on the host, with the same grants. The steps give the arm line and the
disarm line, and say how to name the token in the container. The command prints the token steps of
Step 2 for this container. The container prints those steps, and the host runs them as root: so read
each grant before you run it, every time, and most of all for a write token.

Then check the token from the host, with a command that the container did not print. PVE answers
it, and the container cannot change the answer:

```bash
pveum user token permissions proximo@pve ct<ctid>-read
```

It must show only the roles you meant to grant. Then ask the doctor (Step 4) through the container:

```bash
pct exec <ctid> -- proximo-shell doctor
```

To turn on changes when the install made the write token, from the host:

```bash
pvesh set /access/users/proximo@pve/token/ct<ctid>-write --expire $(( $(date +%s) + 7200 )) &&
  pct exec <ctid> -- proximo-shell arm --token-stdin < ~/.config/proximo/pve-ct<ctid>-write.token
```

The first line gives the token two hours at PVE. `arm --token-stdin` reads the token from the file on
the host and serves it in the container only when its SHA-256 is `arm_sha256`. Any other token is
refused, and nothing is written. After the two hours PVE refuses the token, whatever the container holds. Each change still needs its plan and its receipt.

With no write token, log in from a terminal on the host instead (`arm` refuses when there is no
terminal to ask for the password):

```bash
pct exec <ctid> -- proximo-shell arm --user <user>@<realm>
```

`arm` asks for the password at a silent prompt. Proxmox gives a ticket for two hours, and for that
time the doors of the container can change what that user may change. A ticket is the user's whole
ACL (SECURITY.md, "A ticket is the user's whole ACL"): narrow the user, not the ticket. Log in as a
user whose role covers only the paths an agent may change, for example a pool. `root@pam` can change
everything on the host for the two hours. The user `proximo@pve` of the install has no password and
only `PVEAuditor`, so it cannot log in to change things. Each change still needs its plan
and its receipt.

The user needs a password: a host whose `root` logs in only by key cannot arm as `root@pam`. To make
a user that can change one guest and read the rest (here guest 100, a VM or a container), on the
host:

```bash
pveum user add power@pve
pveum passwd power@pve
pveum acl modify / --users power@pve --roles PVEAuditor
pveum acl modify /vms/100 --users power@pve --roles PVEVMUser
```

`PVEAuditor` on `/` keeps the reads of the doors working while the ticket is served: the ticket
replaces the read token, and it can read only what its user can. `PVEVMUser` gives power, the
console, backup, the CD-ROM, cloud-init and the guest agent. The guest agent can read and write files
in the guest (`pveum role list` shows each privilege). For power alone, make a role with only
`VM.PowerMgmt` and `VM.Audit` (`pveum role add`) and grant it in place of `PVEVMUser`. Give the role
on a pool in place of `/vms/100` to cover a group of guests.

To turn off changes before the two hours end, from the host:

```bash
pct exec <ctid> -- proximo-shell disarm
```

With the write token of the install, expire it too: `pvesh set
/access/users/proximo@pve/token/ct<ctid>-write --expire $(date +%s)`.

`disarm` puts the read token back, and a served write token leaves the container. Sometimes it cannot:
the install made no read token, or the file is gone. Then it removes the ticket or the write token all the
same and says that reads are refused too.

Arming keeps out a caller that cannot reach the container's files: an agent on a network door with
a bearer token and no shell in the container cannot read the ticket or arm itself. With the write token
on the host, a caller in the container cannot arm it at all while it is disarmed: the container holds
only the SHA-256. A caller that runs
as the `proximo` user or as root in the container can read the ticket while it lives. A user
that is armed can make a token that outlives the ticket (SECURITY.md, "The two hours bound the
session, not the user"). Whether an arm is a real boundary is a question of file ownership and of
who holds the password.

For PBS or PDM, add `--remote <name>` with the name of its table in the sites file. PBS and
PDM log in in the same way. PMG has no login ticket, so `arm` does not serve it: its remote
uses a pair of credential files, and you put the write one in the served path by hand (see "Turning
write on and off"). `disarm` works on a PMG remote as on each other: it puts the read-only credential back.

When you destroy the container, remove its token too. The wire step of the token steps gives the
commands: the token's grants first, then the token. The grants of the user `proximo@pve` stay,
because every container on the host shares that user. Then verify the perimeter below.

**Verify the perimeter before you wire any client**: a request with no bearer must be refused:

```bash
curl -s -o /dev/null -w '%{http_code}\n' -X POST https://YOUR-HOST/mcp \
  -H 'Content-Type: application/json'
#   -> 401

curl -s -o /dev/null -w '%{http_code}\n' -X POST https://YOUR-HOST/mcp \
  -H 'Content-Type: application/json' -H "Authorization: Bearer $(cat mcp-bearer.token)"
#   -> 400/406, i.e. the bearer was accepted and the request reached the MCP layer
```

**Claude Code** connects natively:

```bash
claude mcp add --scope user --transport http proximo https://YOUR-HOST/mcp \
  --header "Authorization: Bearer YOUR_TOKEN"
```

`--scope user` matters: without it, `claude mcp add` defaults to *local* scope and the server is
registered only for the current directory.

**Claude Desktop** needs a local shim to attach the header. Edit the config while Desktop is fully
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

`proximo-rest` serves the six tools as `POST /tools/{name}` with an OpenAPI document at
`/openapi.json`, for no-code clients and scripts. The document is behind the bearer like every
other path (it lists them all): a client sends `Authorization: Bearer <token>` to fetch it; only `GET /healthz` is open. `proximo-a2a` serves an Agent2Agent card whose
skills are the six tools. An A2A
answer is the `result` artifact: read its last part, `application/json` text, for the exact answer,
the bytes REST writes. The data part before it is present only when it reaches a client as the
same values: a protobuf `Struct` holds every number as a double. A call may be sent as an
`application/json` text part as well as a data part; send an integer at or past 2^53 that way.
When a message carries both, the text part's call is the one run. A message with more than one
`application/json` text part is refused, and nothing runs: one message, one call. Both read
`PROXIMO_REST_*` / `PROXIMO_A2A_*` (`_HOST`, `_PORT`, `_TOKEN_FILE`, `_ALLOWED_HOSTS`) with the same
rule: no token, no door. To tell the programs that call apart, give each one a door of its own with its own token,
and set `PROXIMO_PRINCIPAL` on it: each row then names **who** asked. Identity, never authority.

### When the answer of a call is lost, or its end is not known

A confirmed call can run and leave an answer that no door can write. A request can also go out and get no
status back. Each door then says so in one sentence, and a program reads the same facts under one word:
`ran_answer_unwritable`, `ran_unknown` or `vendor_error`. [outcomes.md](outcomes.md) says what each door gives.

---

## Built on Proximo

What operators have built on the door, as they measured it. Proximo does not pick a way to drive it; this
is the record of who does.

- **[proxmox-manager-agent-skill](https://github.com/kevwillow/proxmox-manager-agent-skill)** (kevwillow,
  MIT): an agent playbook for running a Proxmox homelab or small cluster, with operator runbooks (`runbooks/`) and a token-setup template for
  Proximo's read and write pair. It was re-measured against Proximo 0.46.2 on PVE 9.2.2. Its author's measured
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
| **TLS / certificate error** | Your Proxmox uses a self-signed cert. Give the remote `ca_bundle` with the NODE's certificate, not the cluster CA, or pin `fingerprint`; don't disable verification. |
| **`CA cert does not include key usage extension`** | You pinned the cluster CA. Proxmox issues it with `CA:TRUE` but no `keyUsage`, and a strict-verifying stack (Python 3.13 enables `VERIFY_X509_STRICT` by default) refuses it. Pin the node cert, or keep the cluster CA and give the remote `tls_strict = false`: it clears only that strictness for the CA bundle, the chain and the hostname or IP are still checked, and `proximo-shell doctor` flags it. A pinned leaf breaks when Proxmox renews the node's cert; the cluster CA does not. |
| **`TLS pin mismatch` (doctor) / `fingerprint mismatch` (a call)** | The node presents a certificate other than the one you pinned. Proxmox renews a node's certificate on its own as it nears expiry. So a pinned leaf (a fingerprint, or a `ca_bundle` that holds the certificate of the node) breaks on a schedule you do not set. Confirm the new certificate on the node itself (its Certificates panel in the GUI), then re-pin. `proximo-shell doctor` prints the fingerprint the server presents and the one you pinned. |
| **401 Unauthorized** | Token secret wrong, or the file isn't exactly `user@realm!tokenid=secret` (no trailing newline). |
| **`refusing ... group/other-accessible`** | The ledger key or a bearer file is readable by other users on the box. The message names the file: `chmod 600` it. |
| **`the arm source is group/other-accessible`** | The write token at rest (`arm_source`) is readable by other users, so the remote is not armed and each change is refused. `chmod 600` it. |
| **`remote ... is not usable: other users on this machine can read the file of its secret`** | The token file of that remote is readable by other users. `chmod 600` it. The door serves the other remotes. |
| **403 from the vendor** | The token lacks that privilege. Proxmox is the one refusing; grant the role to both the token and its user, scoped to the path you mean. |
| **`403 Permission check failed (/pool/<name>, Pool.Audit)`** | A write grant on the pool replaced the user's inherited `PVEAuditor` there. Add `PVEAuditor` on `/pool/<name>` for the user and the write token ([A pool scope](#a-pool-scope-and-cloning-into-it)); `mint` prints it. |
| **`403 ... (/vms/<template>, VM.Clone)` on a clone into a pool** | The template lives outside the scope. A clone needs `VM.Clone`, `Datastore.AllocateSpace` and `SDN.Use` beyond it ([A pool scope](#a-pool-scope-and-cloning-into-it)). |
| **`needs: "arm"` / `"held"`** | Not errors: the refusal names what would change the answer. Arm (Step 6); a held path never opens. |
| **`... is set, and the core does not read it`** | A switch of an older release is still in your env (`PROXIMO_SCOPE_PATH`, `PROXIMO_ARM_TTL`, `PROXIMO_AUDIT_KEYED=off`). The door refuses to start rather than quietly run without the gate you thought you had. Unset it; the message says the vendor's way. |
| **Connection refused / timeout** | Wrong host or port (the Proxmox API is `:8006`), or a firewall in the way. |
| **A shell call refused** | The lane is off by default; open it with its switch and allowlist. The pve remote needs the node of the path under `nodes` in the sites file. |
| **A remote MCP client can't connect** | The `proximo-mcp-stdio` command serves standard input and output only. A networked MCP client needs `proximo-mcp-http`. The REST door speaks REST, not MCP. |
| **Running `proximo-mcp-stdio` in a terminal just sits there** | That's correct, not a hang: it's an MCP stdio server waiting for a client to speak the protocol over stdin. The verbs (`proximo-shell doctor`, `proximo-shell mint pve`) answer and exit. |

---

Stuck? `proximo-shell doctor` is the source of truth for what stands and what is reached: start there.
