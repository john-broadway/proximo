# Security Policy

Proximo gives an AI agent a real control plane over Proxmox VE, PBS, PMG and PDM. Its whole
design premise is that mutations are previewable, reversible, and recorded. So taking its
security seriously is the point, not an afterthought. Reports are genuinely welcome.

## The two-deployment trust model (read this first)

Proximo's protection comes from two layers that do not fail the same way. Don't confuse them.

1. **The hard floor: the Proxmox token you mint.** Proximo cannot exceed the RBAC grants on
   the PVE/PBS/PMG/PDM credential it's given. That's enforced **server-side, by Proxmox
   itself**, not by any line of Proximo's own code. So it survives even a *fully
   compromised* Proximo process: a prompt-injected agent, a poisoned dependency, an attacker
   with a shell in the MCP client. Whatever that credential can't do, nothing running as
   Proximo can do either. Scope the token to read-only, or to exactly the write surface
   you mean to hand over. Then this floor holds no matter what happens above it. It's the
   only layer here that assumes Proximo's own process might be hostile.
2. **The in-process gates**: PLAN/PROVE/UNDO/DIAGNOSE and ARM, plus the opt-in CONSENT/
   CONTAIN/FORBID/RATE/TAINT controls (table below). These raise the bar **within** Proximo's
   own trust domain:
   - previews before mutation, and a tamper-evident record;
   - rollback where the vendor publishes a write to put the record back;
   - a write token present only while armed;
   - (opt-in) independent authorization, a kill-switch, and rate/blast-radius limits.

   But they're enforced by code running in the *same process, same OS user* as the agent they're
   meant to constrain. That agent (or whatever's hijacked it) can potentially clear its own gate
   if it can also write to the gate's own state. That state is the CONSENT directory, the CONTAIN
   trip-file path, the arm source and the rate-reservation directory. **These become a real
   boundary, not just a speed bump, only when their state directories live outside the agent's
   write reach**. That means a different OS user, a different filesystem mount, or a different
   host entirely. Point every gate's `PROXIMO_*_DIR` / `PROXIMO_*_PATH` somewhere the agent
   process itself cannot write, or treat them as advisory.

Layer 1 is why Proximo is safe to hand to an agent at all. Layer 2 (previews, receipts, budgets)
is what makes that agent *productive*, without pretending it's a sandbox.

## Scoping the token (the hard floor, in practice)

The privilege separation you want already exists, server-side, in the product: Proxmox's
token model. Proximo deliberately does **not** wrap it in a broker, proxy, or signer of its
own. A local layer would sit in the same trust domain as the agent and add ceremony, not
enforcement. Use Proxmox's model directly; `proximo-shell mint <product>` prints it as the vendor's
own commands, and makes no API call, holds no credential and writes nothing:

1. **Start read-only.** A privilege-separated token (`--privsep 1`) carries *its own* ACL:
   it inherits nothing from the user's *other* rights. But its effective permissions are the
   *intersection* of the user's ACL and the token's ACL, not the token's ACL alone. Grant
   `PVEAuditor` at `/` to **both** the token and the user. A freshly-created user has no ACL
   of its own, so skipping the user grant leaves the intersection empty: a token that
   authenticates but can do nothing. `proximo-shell mint pve` prints exactly this.
2. **Widen deliberately, by path, with an expiry.** A write token is minted scoped to the
   paths you mean (`proximo-shell mint pve --write --scope /vms/100 --expire 8h`): the vendor's ACL
   is the scope and its own `expire` is the lease, both enforced server-side where no bug of
   ours can widen them. Proximo keeps no scope file and no arm TTL of its own: 0.45 retired
   both. A door refuses to start while `PROXIMO_SCOPE_PATH` is still set, or `PROXIMO_ARM_TTL`
   is set above 0. It does not quietly run without the gate you thought you had. Never grant
   `Administrator` at `/` to an agent-facing token.
3. **Two tokens, not one big one.** The everyday served file holds the **read-only** token, and
   the **write** token lives in its own file. *You* put a write credential in the served path, out-of-band, when there's work to do.
   `proximo-shell arm` logs you in and serves the ticket. `arm --token-stdin` serves the write token, and a job
   copies its own. Then `proximo-shell disarm` puts the read-only token back, or the credential expires at the vendor. Between arms the write credential
   simply is not what the door dials with. This is privilege separation done with
   Proxmox-side objects (two credentials with different server-enforced scopes) rather
   than with local machinery pretending to be a boundary. **This binds every path of the
   Proxmox API.** The shell lane (`pct exec` over ssh) carries no token. That
   is why ARM is checked at the door for it too; see "The shell lane" below.
4. **Verify the boundary before any AI sees it.** `proximo-shell doctor` reports:
   - each remote reached;
   - the vendor's own permissions for the token (counted, and listed by path, never
     translated into a vocabulary of ours);
   - the ledger's chain, and which pillars stand.
5. **Protect the file like it's the credential: it is.** `chmod 600`. A door does not start if its bearer file or
   the ledger key is group/other-accessible. A remote whose token or credential file is exposed is
   refused, and the door serves the others. Revocation is instant and yours: `pveum user token remove proximo@pve read`
   ends everything, mid-session.

## Building the boundary: a hardened deployment (Layer 2 in practice)

The two-deployment model says the opt-in gates become a real boundary, not a speed
bump, only when their state lives outside the agent's write reach. This section is the
guide for that, written for the deployment shape it actually protects: the Proximo
process (and the agent driving it) running as a **confined, non-root OS user**, with
the Proxmox hosts on separate machines. If instead your agent runs as root on the same
box as everything it manages, none of the steps below bind it: a root process undoes
them. Then your protection is Layer 1, the token floor, alone. That is a valid posture;
just don't mistake it for a boundary.

### The foundation: a confined user and a state directory it cannot own

```sh
# a dedicated, unprivileged OS user for the Proximo/agent process (name is an example)
useradd --system --home-dir /var/lib/proximo --shell /usr/sbin/nologin proximo

# a root-owned directory for gate state: the sticky bit stops the agent removing or
# replacing the root-owned files in it (the CONTAIN trip)
install -d -m 1770 -o root -g proximo /etc/proximo

# the consent grants get their OWN directory, owned by the operator's account: the agent
# reads it and cannot create in it (the operator's account name is an example)
install -d -m 0755 -o operator -g operator /etc/proximo-consent
```

Mode `1770` grants the `proximo` group `rwx` plus the sticky bit, and gives the world
nothing. Sticky means the agent cannot delete or rename a file it does not own, even in a
group-writable directory: root owns the CONTAIN trip so the agent can't clear it. It is
the wrong home for consent grants: the group can **create** there, and a grant the agent
creates is the agent approving itself. Earlier releases documented grants in
`/etc/proximo`; move them to a directory like the second one above.

Set the env vars that name these paths from a **root-owned environment**, not the MCP
client's own config. A systemd unit `EnvironmentFile` (root-owned, `600`) is the right
home for `PROXIMO_CONTAIN_TRIP_PATH` and `PROXIMO_CONSENT_DIR`. Do not set them in the
agent's client config (e.g. `~/.claude.json`): the agent can write that file and simply
repoint or unset the very switch it is meant to be constrained by.

### CONTAIN: a kill-switch the agent cannot clear

The engine reads `PROXIMO_CONTAIN_TRIP_PATH` fresh on every mutation and fails closed.
Put the trip file where only you can create or remove it:

```sh
export PROXIMO_CONTAIN_TRIP_PATH=/etc/proximo/CONTAIN   # from the root-owned EnvironmentFile

# arm the breaker (as root), mid-incident, no restart:
printf 'halted: investigating\n' > /etc/proximo/CONTAIN
# clear it (as root) once the incident is closed:
rm -f /etc/proximo/CONTAIN
```

The agent process can read the trip to surface the reason. But the file is root-owned and
the directory is sticky, so the agent cannot delete the file to un-contain itself. If
`PROXIMO_CONTAIN_TRIP_PATH` points inside the agent's own writable home instead, the
breaker is advisory: a compromised agent clears it. A tripped CONTAIN stops every remote
that the sites file names, too.

### CONSENT: a second party, out of band

With `PROXIMO_CONSENT_DIR` set, a mutation runs only when a single-use grant file named by
its plan's `consent_id` exists in that directory, younger than `PROXIMO_CONSENT_TTL_SECONDS`.
The agent gets the id from the plan; a human writes the file, from an account the agent
does not run as. If the agent can write the directory, it can grant itself: the same
ownership rule as the trip.

The gate checks the owner itself: **a grant owned by the agent's own user is refused**, as
the agent granting itself. On some installs the human and the agent are one user, root
included. Every grant is then that user's, so consent refuses every mutation it guards. The fix
is a second account for the agent, as above. A root agent can `chown` a file to any owner,
so for it no owner proves anything.

On a one-user box, you can want consent to make the agent stop and ask. That is not a lock
against an agent that turns on you. For that, set
`PROXIMO_CONSENT_SAME_USER=advisory` in the root-owned environment. Same-user grants are then
accepted, still spent once and still bound by the TTL, and never called "granted": the plan
shows `consent: "advisory"` and every spend receipt carries `"advisory": true`, so the record
says what kind of approval it was. This trusts the agent not to write its own grant, which
is exactly what the default refuses to trust. Any other value refuses every mutation.

A grant is spent once without being deleted, so a grant the agent cannot remove still
works. The spend is a marker beside the ledger (`.proximo-consent-spent/`), keyed by the
grant file's inode and mtime: writing the grant again is a new approval. Each spend also
writes a `consent_spent` row. The seam, stated: the marker sits where the agent can
write. So an agent that deletes it could spend one grant again, as often as it deletes it,
for the same exact plan, inside its TTL. Every spend is its own `consent_spent` row in
the chain, and an off-box `expected_head` shows a chain rewritten to hide them.

Write each grant so the agent cannot write it either. The default umask gives `0644`;
`0600` is fine too, since the gate only needs to `lstat` it. A grant the agent can write
it can re-touch, and a new mtime is a new approval with a fresh TTL.

### ARM: mint the write credential, don't stockpile it

The everyday token is read-only. `proximo-shell arm` serves a login ticket, and a job serves a
pre-minted write token (see "Scoping the token", point 3). The stronger pattern for a job keeps no
write token at rest at all: mint it at arm, revoke it at disarm, both as **root on the Proxmox host**. The confined
agent does not have that hand, so it cannot arm itself.

```sh
# ARM: run as root on the PVE host (or over SSH to it from your own workstation):
umask 177
pvesh create /access/users/proximo@pve/token/arm --privsep 1 --expire $(( $(date +%s) + 8*3600 )) --output-format json \
  | python3 -c 'import json,sys; print("proximo@pve!arm=" + json.load(sys.stdin)["value"], end="")' \
  > /run/proximo/arm.token          # tmpfs, root-owned, 600 (never a persisted .env)
pveum acl modify /vms/100 --tokens 'proximo@pve!arm' --roles PVEVMAdmin
pveum acl modify /vms/100 --users  'proximo@pve'      --roles PVEVMAdmin
# then place arm.token into the `token_path` of the remote on the agent box OUT-OF-BAND: paste it over
# your own terminal, or scp the 600 file. Never through the agent's shell or a chat.
```

```sh
# DISARM: run as root on the PVE host:
pveum user token remove proximo@pve arm    # the write credential ceases to exist
# then restore the read-only token into that `token_path` on the agent box.
```

Two things make this bind. The secret is delivered by paste or stdin over your own
terminal, never a persisted `.env` and never the agent's shell-passthrough. That lands in
the transcript, and PyPI tokens have leaked exactly this way. And minting requires root on
Proxmox, which the confined agent lacks. The token's own `--expire` is the lease: a
forgotten disarm still fails closed when the vendor stops honouring the credential.

#### `proximo-shell arm` / `proximo-shell disarm`: a person's ticket; a job's token pair

A token is an identity: the vendor ships it with `expire` 0 and means a standing credential
with an ACL (the recipe above). A ticket is a session: `POST /access/ticket`, the vendor's
two hours, dead on its own. **A person arms by logging in.** `proximo-shell arm` runs in a
terminal of the operator's own. It prompts silently for the password (and a second factor when
the vendor asks) and sends them once on the remote's own wire. It serves the vendor's ticket at
the `token_path` of the remote (atomic, 0600). A ledger row names the user and the hour the
ticket dies, never the ticket. No write secret exists at rest for a person: not on disk, not in a
transcript (an agent's shell passthrough has no terminal and is refused). Armed is a
predicate read per call from the ticket's OWN issue time, signed by the vendor: this
product's ticket, for this box, under two hours old. A forgotten disarm ends at the vendor's
two hours. A dead ticket reads not armed here first and 401 there. The wire then serves the
read-only token in its place when one is configured. The two hours are measured against this
box's clock from the issue time the vendor signed into the ticket: a box whose clock is more than
two hours off the vendor's reads a fresh ticket as dead or not yet valid, and says so.

On PMG the door also logs in on its own: with the configured credential, to get the session
ticket every PMG call rides, and again when that ticket expires. That login is the wire's own
and is not a ledger row; every call it serves is. A person's `arm` is a row, as above: one is
a person taking write authority, the other is the wire keeping a session.

```sh
proximo-shell arm              # log in; serve the ticket (from YOUR terminal, never an agent's)
proximo-shell disarm           # the read-only token back (needs no secret; any shell)
```

**A job with nobody at a keyboard holds the vendor's identity**: a scoped write token the
operator minted on purpose (`proximo-shell mint`: `--privsep 1`, an ACL that names what it may
touch, an `expire` the operator chose), served by configuration. Point `arm_source` of the
remote at it and `readonly_source` at the everyday one. Armed is then the served file's
bytes equalling the arm source's, failing closed on a garbled, rotated or truncated token.
That path is unchanged, and `disarm` refuses the one lie in it: a read-only source
byte-identical to the write token.

**A write token the box does not hold.** The pair above keeps the write token at rest on the box
that serves it, so anything that reads the arm source can arm. A remote can instead name its
write token by `arm_sha256`, the SHA-256 of the token: armed is then the served file's SHA-256
equalling it, compared in constant time, failing closed the same way. The LXC install does this: the
write token stays on the PVE host, root only, and the container holds the digest. `proximo-shell arm
--token-stdin` takes the token on stdin from the host and serves it only when its SHA-256 is the
digest; `disarm` takes it out again. While the container is disarmed, no byte of the write token is
in it, so nothing in it can arm. While armed, the served file holds the token, as with any arm. So
the install makes the token expired, and its arm line gives it two hours at PVE. Its disarm line
expires it again. A copy taken while it was served dies at the disarm, or after the two hours. The
sites file is `root:proximo` 640: the `proximo` user cannot write an `arm_sha256` of its own. One
would buy only a false "armed", as PVE still sees the read token, but the gate's word must be true. An
remote has `arm_source` or `arm_sha256`, never both.

**A ticket is the user's whole ACL.** A `--privsep 1` token reaches the intersection of the
user's grants and its own; a ticket reaches everything the user may do. The scope of an arm is
therefore the operator user's ACL at the vendor, and `arm` prints who it logs in as before it
prompts. Narrow the user, not the ticket.

**The two hours bound the session, not the user.** PVE and PBS let a user manage its own API
tokens; that is the vendor's rule (`POST /access/users/{userid}/token/{tokenid}`: the user
itself, or a modify privilege on it), and no ACL grant changes it. A person armed as
`proximo@pve` can mint `proximo@pve!x` with `expire` 0: a standing credential with the user's
reach, alive after the ticket dies. Its reach is still the user's ACL, nothing more. Proved in the
lab on 2026-11-05 under the credentials `proximo-shell mint` installs, on PVE and on PBS. There
`proximo@pbs`, with Audit on `/` and DatastoreAdmin on one datastore, minted `proximo@pbs!probe`, expire 0.
PDM and PMG are proven as their lab legs run. Proximo refuses nothing here and adds nothing; the ledger row names
the mint's user and token name. Narrow the user. A token cannot do the same: the vendor compares the whole auth id, and a token's is `user@realm!name`. So `proximo@pbs!read` asking to mint for `proximo@pbs` is the vendor's 403 (lab, 2026-11-06). The session can leave a standing credential behind; a standing credential cannot make another.

**Neither verb grants authority the caller did not already have.** A person who can log in
can log in; a job's pair is files the operator placed. Whether an arm is a real boundary is a
question of file ownership and of who holds the password, not of software.

Each remote carries its own pair (`arm_source` or `arm_sha256`, and `readonly_source`, in its
table of the sites file). A mutation on a remote is refused unless its served file holds one of
three things: the token of its own arm source, the token of its own `arm_sha256`, or its own live
ticket. The pair of one
remote, or its ticket, never arms a different one. No variable of the environment arms an
remote. The pair of a PMG remote holds credential files.

### The shell lane: what the token cannot reach

Proxmox exposes no REST endpoint for container exec, so `pct exec` runs over `ssh` as root
on the Proxmox host. That authority comes from an ssh key, not from the served token. So a
token swap alone would not gate it, and PVE's permission check never sees it. The core
keeps **one** governed way in: the five shell calls are rows in the same table as every
published path. The same verdict judges them (ARM, CONSENT, FORBID, RATE, TAINT,
CONTAIN), the same chain receipts them, and only the wire differs. The lane is off until
opened:

- `pct exec` behind `PROXIMO_ENABLE_EXEC` and a CTID allowlist;
- the in-guest agent behind `PROXIMO_ENABLE_AGENT` and a VMID allowlist;
- the host's read-only battery behind `PROXIMO_ENABLE_NODE_SHELL`.

The ssh hop is non-interactive (`BatchMode`, a connect timeout), so a password prompt can never
hang a call. The far end first checks that the host it reached **is** the node the path names.
So a call aimed at one node never lands in a container on another. There is no default SSH
destination: unset refuses.

**Be clear about what kind of boundary this is.** It is local machinery: the thing this
section otherwise warns you not to mistake for a boundary. It closes *drift*: a caller that
believes it is disarmed, an agent that forgot. It does not constrain an attacker who already
has code execution in the Proximo process. That attacker can reach the ssh key directly and skip
Proximo altogether. The honest fix for that case is the same shape as mint-and-revoke:
**give the exec path its own ssh identity and swap the key, not just the token**. The key is
present only while armed, so the authority itself is absent between arms. Proximo does not
do that for you; it is a deployment posture, and the stronger one.

### PROVE: the mode sidecar

`audit.log.mode` beside the ledger keeps how far a process scanned the chain to learn its mode (keyed, unkeyed, mixed). So the next process reads only what was appended. It is signed with the ledger key: without the key, nothing writes one Proximo accepts. It decides only whether a chain needs migrating, never whether it verifies. Its blind spot is a ledger rewritten on the same inode, at a size no smaller. The rewrite is strictly between the first and the last 4 KiB of what it scanned. Such a ledger keeps its old mode answer in every later process, because each append carries it forward. That ends when the sidecar is removed or stops verifying, the key changes, or the ledger is rotated. It is tampering, and `proximo_ledger_verify` catches it. Anything planted at the sidecar's name (a FIFO, a directory, a link) costs a whole read, never a receipt. No sidecar is written in a ledger directory that is itself a link. With the key, a signed sidecar can claim any mode, and a false one stops receipts until it is removed. Holding the key already lets you forge rows.

`audit.log.lock` beside the ledger is the seal's lock. Every row holds it shared from before it opens the ledger, and sealing an unkeyed or mixed ledger holds it exclusive. So no row is written into a ledger that is being renamed away. It holds no data. Anything planted at its name that cannot be opened (a link, a directory), or a lock another user made, costs that hold, never a row. A lock file that opens and is held exclusive makes the row of a call wait 60 seconds, then refuse by name. A row of a door, of `arm`, of the memory or of the anchor waits 15. No row is written without the hold, because that would reopen the lost-row race. Planting such a file takes write access to the ledger's directory. A seal by the doors' own user fails on the same name, so it cannot race them. A seal run as another user (root, by hand) while doors write is not covered. So run Proximo as the user its doors run as. A row root writes (`sudo proximo-shell doctor`) gives a lock it finds or makes to the ledger's owner, where the filesystem allows the chown. So root's row does not leave the doors' own seal unable to open it. Deleting it is harmless while no seal runs: every row opens it afresh and the next row makes it again. Deleted while a seal runs, the rows written until that seal ends miss the hold.

### PROVE: an off-box head

The ledger is keyed, always: HMAC-SHA256 under a key minted 0600 beside the log. 0.45
retired the unkeyed opt-out, and a door refuses to start while `PROXIMO_AUDIT_KEYED=off`
is still set. A forward walk catches an edited, inserted, reordered or removed interior
row. It cannot catch the tail: a truncation, a forged append, a wipe. `proximo_ledger_verify
(expected_head=...)` with a head you pinned off-box catches those, and the pin is the operator's
hand, or the anchor's. Copy `head()` somewhere this box cannot write (a root-only append log, a
different host) and pass it back as `expected_head`: the chain must END there, so a cut tail, a
forged append and a wipe all fail. So does any honest row written since you copied it. Or set
`PROXIMO_LEDGER_EXPECTED_HEAD` once: a standing value, so it is checked as a row the chain must still
HOLD. Later rows pass; a cut below it or a replaced file fails. A row forged after it does NOT fail: for
that you pass a fresh head. `proximo_ledger_verify` says which it checked (`pinned`) and whether the tail was
(`tail_verified`, true only for an exact head); an archive (`archive=`) takes no pin.

**The anchor (opt-in) does the copying.** Set `PROXIMO_LEDGER_ANCHOR_SINK=file` with
`PROXIMO_LEDGER_ANCHOR_FILE_PATH` (a path you keep out of the agent's reach: a mount this box writes
but cannot rewrite), and the ledger's head is
published after a write, at most once per `PROXIMO_LEDGER_ANCHOR_INTERVAL` seconds (default 60).
`proximo_ledger_verify` reads it back and treats it as a row the chain must still hold, exactly like the env
pin: a cut below it, a wipe or a replaced file fails, and later rows pass. `tail_verified` is true
only when the anchored head IS the chain's head. A pin only ever moves forward along a chain that
still holds it. So a cut tail followed by an honest write cannot re-pin the anchor to the cut
chain. Re-anchoring after a deliberate rotation is your act on the sink (remove the pin). Once the
anchor is set, anything that keeps it from proving the tail (unreachable, empty, diverged,
misconfigured) reads as `ok: false`. A publish failure never fails the call that wrote the row. It
shows as the anchor being `unreachable`, `empty` or `stale` in `proximo_ledger_verify` and in doctor's PROVE
station, and no path is in any answer. Rows after the anchored head are not
verified: `proximo_ledger_verify` says how many (`anchor.unwatched_rows`) and says so in `anchor.note`. A
cut that stays above the anchored row still reads `ok` (the same is true of `stale`). The first
publish writes a `ledger_anchor` row into the ledger. A ledger that holds one never publishes
into an EMPTY sink (a wiped store, an attacker's delete): the anchor reads `empty`
(`ok: false`) until you set `PROXIMO_LEDGER_ANCHOR_REARM=1` for one write and unset it again. A read
of the pin stops at 4 KB; the pin is written 0600, atomically, and its directory is synced;
`PROXIMO_LEDGER_ANCHOR_FILE_PATH` must be absolute. `PROXIMO_LEDGER_ANCHOR_INTERVAL=0` publishes on
every write and so reads the sink and walks the whole chain each time (O(N) per write): use it for
a small ledger or a test. To keep the pin on another host, set a path on a
mount from that host. The limits are named: rows inside the
publish interval are unwatched until the next publish. The anchor is only as good as the sink,
which must be less compromisable than this box. Every serving door (stdio, HTTP, MCP over HTTP,
A2A) stamps its arrival and departure on the chain. So a door that served while something rewrote
the record is itself in the record. The `proximo-shell` shell door serves one call per process and
receipts that call, not a session.

A same-user attacker who can write the 0600 log can often read the 0600 key too. So keying
is a *marginal* hardening, **not** a substitute for the off-box head, which remains the
strong guarantee. Use both.

## Supported versions

Proximo is pre-1.0; security fixes land on the **latest release only**. There is no
back-port branch.

| Version                                       | Supported    |
| ---------------------------------------------- | ------------ |
| the latest release ([PyPI](https://pypi.org/project/proximo-proxmox/) / [GitHub releases](https://github.com/john-broadway/proximo/releases)) | ✅           |
| anything older                                 | ❌ upgrade    |

## Security controls & defaults

Every control below either ships **on** by default or is **fully inert** until its env
var is set. There's no partial-on state. One control is neither, ARM: unconfigured, it is not
inert but closed, and every mutation is refused (`needs: "arm"`) until an arm is set up.
Don't assume any other name in this table is protecting you unless you've configured it.

The way to read the table: the trust spine is **six pillars: four ship standing, two are
yours to erect.** PLAN·PROVE·DIAGNOSE are structural (no configuration removes them); UNDO
stands unless you opt out.
CONSENT and CONTAIN can only ever be raised by *you*. Their entire value is that
their state paths sit **outside the agent's reach**. A pillar Proximo raised for you would
be a pillar the agent could lower for itself. `proximo-shell doctor` reports the spine: which
pillars stand, which sockets are empty, and exactly how to fill them. It never echoes the
configured paths back: a hijacked session shouldn't learn where you put your switch.

| Control | Defends against | Default | Turn on with |
|---|---|---|---|
| **PLAN** | A mutation landing with no recorded plan: no verdict, no live target where the vendor publishes a read for it | **On**, always | n/a: not optional; a caller that sends `confirm=true` without reading the plan has skipped the review, not the record |
| **PROVE** | An edited, reordered, or silently truncated mutation history | **On** (keyed HMAC-SHA256 ledger, no unkeyed mode) | n/a: keyed always; `PROXIMO_LEDGER_EXPECTED_HEAD` for the off-box pin |
| **UNDO** | An unrecoverable mistake where the vendor publishes a write to put the record back | **On** (fail-closed: a mutation whose before-state cannot be read does not run; for a create, see [known issues](docs/known-issues.md)) | `PROXIMO_UNDO=0` opts out |
| **DIAGNOSE** | Acting on a guest/node with no read-only evidence gathered first | **On**, always | n/a: `diagnose=true` on a node or guest read |
| **HELD** | A call that gets past each gate, or that the engine does not see (a login ticket, the node's `execute`) | **On**, always: 20 changes and one GET that destroys are refused by sentence, armed or not | n/a: the record is `held.toml`, changed by a release |
| **CONSENT** | An agent (compromised, confused, or persuaded by injected instructions) confirming its own mutation with no independent, out-of-band grant | **Off** | `PROXIMO_CONSENT_DIR` (+ `PROXIMO_CONSENT_TTL_SECONDS`) |
| **CONTAIN** (kill-switch) | Needing to halt *every* mutation immediately, mid-incident, without a redeploy or restart | **Off** | `PROXIMO_CONTAIN_TRIP_PATH` |
| **ARM** (write only while armed) | A standing write credential serving mutations around the clock: write authority existing at rest when no operator meant it to | **On**, always: with no arm configured, every mutation is refused | a person: `proximo-shell arm` (the vendor's ticket, two hours); a job: the field `arm_source` of the remote in the sites file. The field `readonly_source` is what `disarm` puts back, and what serves when a ticket has ended. Each remote has its own pair |
| **FORBID** | An explicitly forbidden path being mutated by an agent that has gone off-script | **Off** | `PROXIMO_FORBID` (case-insensitive substrings of `product:METHOD /path`) |
| **RATE** | Blast radius under hijack: unlimited-speed mutation | **Off** | `PROXIMO_RATE_MAX` (+ `PROXIMO_RATE_WINDOW`, default 60 s) |
| **TAINT** (untrusted-read coupling) | Prompt injection riding in on adversarial read output (guest logs, quarantine mail, free-text config) then steering a mutation the agent confirms for itself | **Off** | `PROXIMO_TAINT_TRACK`, `PROXIMO_TAINT_FORBID`, `PROXIMO_TAINT_REQUIRE_CONSENT`, `PROXIMO_TAINT_FENCE` |
| **PRINCIPAL** (who-asked) | A PROVE ledger that records *what* happened but not *who asked*: attribution gaps across doors | **Off** | `PROXIMO_PRINCIPAL` on each door; one door for each program that must be told apart |

Four more switches widen what Proximo can **do**, rather than protect what it's already
doing. Don't confuse them with the gates above: `PROXIMO_ENABLE_EXEC` (near-root
`ssh → pct exec`), `PROXIMO_ENABLE_AGENT` (qemu-guest-agent in-guest ops),
`PROXIMO_ENABLE_NODE_SHELL` (the host's read-only battery) and `PROXIMO_ENABLE_DOWNLOAD`
(bytes land on this host). All are off by default. Once on, the two guest lanes are each bounded
by a fail-closed allowlist of guests, the download lane by its byte cap, and the node lane by its
fixed read-only battery; a command is judged like any mutation, a lane's read like any read.

There is nothing to scope: the door advertises six tools. A product you have not configured is
not reachable, a product you have is reachable whole, and the gates do not shrink with the
doorway. The vendor decides what a token may do. The method of a path decides whether
a call to it reads or changes. Nothing an agent sends changes either.

## Prompt injection / untrusted tool output

Several published reads pull text off the Proxmox stack straight into an agent's context.
Some of that text is written by whoever controls the guest, the mail traffic, or the log
line, not by the operator. That's a prompt-injection channel: **no exploit needed, just a
persuasive string placed somewhere Proximo will read it back to the agent.**

Paths worth attention because they can carry attacker- or guest-controlled text:

- **Node syslog and journal**, `GET /nodes/{node}/syslog`, `GET /nodes/{node}/journal`:
  anything that can write to the journal (a process inside a guest, a crafted unit name) can
  place text here.
- **The shell lane's output**: a container's or a guest's own workload controls what a
  command prints.
- **Task logs**, `GET /nodes/{node}/tasks/{upid}/log`: mostly Proxmox's own output, but can
  echo user-supplied strings from the operation that produced it.
- **Guest names, notes, and descriptions**, `GET /cluster/resources`, a guest's config, and
  free-text `description=` fields: anyone with guest create/edit rights can set these.
- **The PMG quarantine and tracker, especially**, `GET /quarantine/spam`,
  `GET /quarantine/virus`, `GET /nodes/{node}/tracker`: these exist specifically to surface
  **attacker-authored spam/phishing content**. Handing that straight to an agent's context
  is, by design, handing it adversarial input.

**A `why` sentence is data, not an instruction**, and no text in a tool's output grants authority. Permission comes only from the token's scope at Proxmox and
the operator's arm and consent. The MCP `instructions` tell every agent the same. Claude, an AI model,
wrote most of these sentences and judgements, under rulings of the owner of Proximo.

**A hidden character in an answer is written as its code on every door.** A hidden character
does not show on a screen:

- a direction override such as U+202E, a tag character, or a zero-width or other format character;
- a line or paragraph separator;
- a control other than newline and tab.

It leaves the shell, MCP over stdio, MCP over HTTP, REST and A2A as its JSON escape (`\u202e`).
That holds in the text and in MCP's structured copy alike, so a reader of the transcript sees
it. The string a client parses is the vendor's string: nothing is removed or replaced, and a
value sent back is the one that was read. Visible text that is not ASCII is written as it is,
except on the shell, which escapes every character that is not ASCII.

A lone surrogate is a character from U+D800 to U+DFFF with no partner. One from the vendor comes
back on the shell, REST and A2A as its escape (`\ud800`) and is written to the ledger the same way.
The MCP protocol's library cannot write one in a frame, and the call answers as an error that says
so. When a confirmed call ran, the sentence says it ran, names its `intent` and says whether its
outcome is in the ledger. A vendor's NaN or infinity is written by no door, and every door says so
the same way.
On A2A the exact answer is the `result` artifact's last part, `application/json` text. In the
`Struct` data part before it, every number is a double. That part is sent only when it reaches a
client as the same values.

**This is a real frontier: not solved, but no longer unmitigated.** An opt-in **TAINT**
control turns "an untrusted read happened" into something the engine can act on by
construction:

- **Classification by path.** `records/taint.toml` names every path whose
  response carries guest- or externally-authored bytes, with the sentence that says why.
  The engine marks the same sticky marker before serving one. Honest limit: that record
  does not cover every read that the vendor publishes. A path with no line in it is served
  unmarked.
- **Track (by construction).** This is on with `PROXIMO_TAINT_TRACK` (or either coupling below) set.
  Reading adversarial content then writes a **sticky** taint marker beside the ledger and stamps
  `untrusted:true` on the row. So DIAGNOSE and the ledger can show a mutation that *followed*
  adversarial input. The marker clears **only out-of-band** (no tool clears it; a consumed
  CONSENT grant does **not** clear it). It survives a process restart.
- **Forbid (the primary enforcement).** Once tainted, `PROXIMO_TAINT_FORBID` paths are
  refused outright: **no consent escape**, a hard wall before consent. Point it at the
  cross-domain infra paths (firewall/network/access/token/exec/guest-power). The rule is then
  "a session that has read quarantine mail cannot then reconfigure the firewall". The
  envelope the operator declared once enforces it, not a human approving each call.
- **Consent (the in-domain residue).** `PROXIMO_TAINT_REQUIRE_CONSENT` makes CONSENT
  mandatory for any tainted mutation the forbid set doesn't cover. That is the case where the
  legitimate workflow and the attack are the *same* call (read quarantine → act on
  quarantine). Fail-closed if the consent dir isn't configured.
- **Fence (advisory).** `PROXIMO_TAINT_FENCE` wraps adversarial output in a labelled
  envelope. It helps a cooperating agent and the human reading the transcript; a hijacked
  agent can ignore it. **Advisory only, never a guarantee.**

**Honest limits (do not over-read this):** TAINT's forbid/consent walls are a real boundary
only when the marker dir and consent dir sit **outside the agent's own write reach**. That is the
same two-deployment condition every gate here carries. Co-located, a compromised agent can
`rm` the marker; then it is a speed-bump plus an observability signal, and CONTAIN's
out-of-band kill is the real backstop. Classification is a curated record. A channel
mis-classified as trusted is a residual gap the engine can't self-detect (bias: classify
adversarial when unsure). And TAINT only guards mutations *after* the untrusted read. That
is the whole injection vector, but state it plainly.

**The strongest control is deployment shape, not a runtime gate.** Split the work across
**two agent contexts**: a read-only "inbox/log reader" (a read-only Proxmox token) and a
mutator (the untrusted-read paths in its FORBID list). The injection channel and the
mutation capability never meet in one context, and this survives even a fully compromised
Proximo process (the Layer-1 token floor). Its load-bearing half (that the two reach
*different* agent contexts) is the deployer's to arrange; Proximo can't enforce it
server-side.

## Reporting a vulnerability

**Please do not open a public issue for a security report.**

Use GitHub's private vulnerability reporting. Open a report directly at
**https://github.com/john-broadway/proximo/security/advisories/new**, or:

1. Go to the repository's **Security** tab → **Report a vulnerability**.
2. Describe the issue, the affected version/commit, and a reproduction if you have one.

That opens a private advisory thread visible only to you and the maintainer.

Proximo is independently maintained. Expect a serious, best-effort response, not a
contractual SLA. Reports are acknowledged as quickly as is practical, and disclosure
is coordinated with you: a fix and an advisory go out together, with credit unless you
ask otherwise.

## What's most worth your attention

The highest-value areas to probe, because they're where the trust model lives or where
access is broadest:

- **Trust-spine bypass.** Any way to mutate state *without* a PLAN, or while disarmed,
  or on a held path. Any way to escape a fail-closed UNDO where one is expected, or to
  write the PROVE ledger without extending the hash chain. A way to advance the head
  undetected, or to forge a verifying chain, is in scope.
- **Independent-gate bypass.** A way for a mutation to proceed while a configured
  CONSENT/CONTAIN/FORBID/RATE/TAINT gate would have blocked it is in scope. That holds
  especially for a write to the gate's own state from within the agent's own reach. It is
  exactly the Layer-2 failure mode described above.
- **The held lines.** Twenty published mutations are refused by sentence (`docs/arena.md`):
  login tickets, the node's `execute`, the cluster join. One GET is held also: PBS publishes
  `GET /tape/media/destroy`, and Proximo takes a GET for a read. Another GET that destroys
  or changes a record is in scope. A read that refreshes a status or a cache as Proxmox
  says of it (for example three of the tape API of PBS, and the reads of PDM that take `max-age`) is served as a read. A way to reach a held path through the
  door, or a path with the same shape that is not on the list, is in scope.
- **The shell lane.** `PROXIMO_ENABLE_EXEC=1` enables `ssh → pct exec`, which is near-root
  on the host. It's opt-in and fail-closed behind a CTID allowlist and the check of the node
  that SSH reached. Any allowlist bypass, or a way to reach exec without the flag, is
  high severity. So is a call that lands on a node other than the one its path names.
- **The network doors (A2A, HTTP, and MCP-over-streamable-HTTP).** The three optional
  network doors share one fail-closed perimeter (`proximo.doors.perimeter`): none starts
  without a bearer token, on any host (loopback also), and all enforce a Host/DNS-rebind allowlist
  (`PROXIMO_A2A_ALLOWED_HOSTS` / `PROXIMO_REST_ALLOWED_HOSTS` /
  `PROXIMO_MCP_HTTP_ALLOWED_HOSTS`). All serve the six tools through the SAME engine the
  stdio door uses: there is no second mutate path. All of these are in scope: auth bypass, header
  smuggling, rebind escape, a way to the engine that bypasses the perimeter, or a mutation that
  fires without `confirm=true`. One deliberate asymmetry: the REST and A2A doors
  sanitize a failing call's error text before returning it. The MCP-HTTP door is MCP
  itself with no adapter layer, so it returns the error detail at the *stdio* level. A bearer for
  the MCP-HTTP door therefore carries the same trust weight as local stdio access. The A2A
  door keeps no caller's message in a task. A failed call's error sentence is kept with its
  task, and can quote what the caller sent. An answer echoes the arguments the caller sent,
  on A2A as on every door. For a `returnImmediately` send that answer is kept with its
  task for its 60 seconds. The door keeps a task only while its call runs and, for a
  `returnImmediately` send, 60 seconds after. Every holder of the token is one
  caller: any holder can read a kept task by its id. One holder's calls can push out
  another holder's unread answers and fill every place on the door. A kept answer holds the
  caller's arguments, and a plan's `change`, whole at any length, for its 60 seconds. Each of its
  parts holds them: the `application/json` text and, when sent, the data part. So a secret put
  in an argument whose name is not a secret's is readable by any holder who has the task id.
  Programs that must not read each other's answers each get a door of their own, with its own
  token.
- **Secret handling.** Proximo takes its tokens by path, never as a literal in a shell
  line. A place where a token, key, or other secret is logged, echoed into the ledger,
  or otherwise persisted in cleartext is in scope. At load time, every secret file
  referenced by path is refused if group/other can access it (`mode & 0o077`). Those files are
  the tokens, the PMG credential, the ledger's HMAC key and the bearer tokens.
  A door's own log (its stderr: a stdio client's log of the server, a network door's journal)
  says that a call failed, which tool, and the type of what stopped it. On each record of the
  MCP and A2A libraries, httpx and httpcore, it holds no error text, argument, vendor's words or
  exception message. The same is true of the network doors' access log: an access line keeps its
  status and not its client address, method, path, query or HTTP version. A line another library
  writes is that library's own. The vendor's words are handed back or kept in three places: the
  reason for an error status, a task's exit text, and the text a ledger row keeps. There a
  registered secret is withheld. So is a URL's password, with or without its scheme and in the
  common escaped spellings. Some forms are still shown
  ([docs/known-issues.md](docs/known-issues.md) says which).
- **Credentials in what a read returns.** Some published reads carry a credential in their
  response: a PMG fetchmail password, a PBS remote's password, an ACME plugin's DNS-provider
  keys, an SDN lock token. `records/secrets.toml` names each such path and
  field. The engine withholds those fields before the response reaches the model and says
  which in `withheld`. The ledger fingerprints the same fields when a mutation sends
  them or UNDO captures them. The record is built from every read 0.44's curated tools
  stripped plus every field the vendor's return schema declares as a credential. A schema
  that declares no return shape says nothing either way. So a credential the vendor returns
  undeclared, on a path no tool ever stripped, is not in it. Such a path is in scope.

## Honest scope notes

- **Proximo is not a sandbox.** Proximo previews, undoes, and proves; it does not sandbox the
  Proxmox API. Take a report that says "a change did the dangerous thing it said it
  would do, with a plan and a ledger record". That is working as designed.
- **The token you mint is the hard floor**: see "The two-deployment trust model" above.
  Running Proximo with a broadly-scoped or root-equivalent token against that guidance is
  operator misconfiguration, not a Proximo vulnerability. Reports of Proximo
  *encouraging* such a configuration are still welcome.
- **UNDO is not universal.** It covers what the vendor publishes a write to put back. These get
  a sentence instead of a restore: a delete, a collection, a path with no PUT, or a PUT that is
  a different operation from the POST. That's documented scope, not a missing feature.
- **The opt-in gates (CONSENT/CONTAIN/FORBID/RATE/TAINT) are inert until configured**:
  see "Security controls & defaults" above. A report that one of them "didn't stop"
  an action when its env var was never set is expected behavior, not a finding. ARM is
  not among them: unconfigured, it refuses every mutation, and a mutation that runs with
  no arm configured is a finding.
- **Not yet proven:** a small local model finishing a whole task through the door (a stock 1.5B
  was driven against a real node inside a 4,096-token context: its calls landed, the prompt
  peaked at 3,074 tokens, and it did not finish the task), hardware-watchdog fencing, and
  behavior at production scale.

## Verifying authenticity

- **Container image (GHCR):** every published image carries a sigstore-signed
  build-provenance attestation and an SPDX SBOM. Verify before trusting a pull:
  `gh attestation verify oci://ghcr.io/john-broadway/proximo:<tag> --owner john-broadway`
- **PyPI (`proximo-proxmox`):** published via GitHub Actions OIDC Trusted Publishing:
  no long-lived API token sits in the release path.

If a downloaded artifact fails verification, treat it as untrusted and report it here.
