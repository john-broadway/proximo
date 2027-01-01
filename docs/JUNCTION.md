# The Junction: two roots, one governed door

Every AI integration for Proxmox makes you pick a lane. Wrap the API and you get governance
without completeness: the permission table holds, the task log records, and the agent still
cannot finish the job. Hand over root on SSH and you get completeness without governance.
Everything works, and nothing that happens on that channel is scoped, logged, or revocable by
the platform. The fork is usually presented as a safety preference. It is not a preference.
It is forced by the architecture of the product, and this page names the force.

This is the design argument behind Proximo. The controls it motivates are:

- specified in [`SECURITY.md`](../SECURITY.md) (the arm and the held paths included);
- threat-modeled in [`THREAT_MODEL.md`](./THREAT_MODEL.md);
- proven runnable in [`VERIFY.md`](../VERIFY.md) (§7 and §8 are the arm and held proofs, on your
  own server);
- erected step by step in [`SETUP.md`](./SETUP.md).

## Two roots on two planes

A Proxmox server is two systems wearing one hostname.

**Plane 1 is the metal**: a Debian root over SSH. It sees containers as directories and
processes. The only law it obeys is Unix permissions. The Proxmox ACL table does not exist
at this altitude, and nothing done here asks it.

**Plane 2 is the product**: the Proxmox API. Every act passes a permission table and runs
as a named principal, and its worker-spawning operations land in a task log. Its writ ends
at its own endpoints. It has no reach into what a root shell does on the node it runs on.

Proxmox lives on a root it never fully absorbed. Both planes are required to operate an
estate, and no law spans them. That gap is the junction, and every "AI + Proxmox" project
sits in it, whether it says so or not.

## Credit where due: most of the estate is already on plane 2

The fork is narrower than it looks, because Proxmox has spent a decade pulling the metal up
into the API. All of this is API-governed today:

- networking (bridges, bonds, VLANs, apply and reload);
- storage and disk operations (ZFS pools, LVM, GPT init);
- service control, certificates and ACME, and the firewall;
- cluster create and join;
- Ceph management end to end (installing it is apt work, conceded to a console the same way
  upgrades are);
- backup jobs, DNS, time, even the APT repositories and update index.

Where the API covers an act, Proximo
drives the API and inherits the product's own permission table. Symbiosis, not
reimplementation.

## The residue: what stays on the metal, and why it cannot move

What remains on plane 1 is small in surface and structural in kind. It is not exotic
breakout work. It is the product's own maintenance manual.

1. **Applying upgrades.** The API lists updates, refreshes the index, manages repositories.
   No endpoint installs anything. The web UI's own Upgrade button opens a console shell.
   The product itself concedes this act to the metal.
2. **Recovery.** When the API daemon is down, when the cluster filesystem is wedged, when
   quorum is lost and `/etc/pve` goes read-only, plane 2 cannot act. The API cannot heal
   the API. Every real repair happens on the metal by definition.
3. **The OS floor.** Everything Debian allows that Proxmox never modeled: sysctl, hook
   scripts, packages the product does not know about, kernel and boot.
4. **Shell reach into guests.** `pct exec` runs as node root entering the container from
   above. The guest is never asked, and no PVE privilege has ever governed the act.

Notice the shape: the residue is exactly the acts that change the OS underneath the product,
plus the moments the product is down. It can never be governed *by* Proxmox, because it
lives precisely where Proxmox is absent or dead. Any tool that pretends the API lane is
enough has quietly excluded upgrades, recovery, and the OS floor from its job description.
Any tool that answers with bare root SSH has quietly excluded governance from its.

## The junction, governed

Proximo refuses the fork. Both lanes pass through one door, and each lane gets the strongest
law available to it.

**The API lane inherits the product's law.** The minted token's RBAC bounds everything
Proximo can do there, enforced server-side by Proxmox itself ([`SECURITY.md`](../SECURITY.md)
calls it the hard floor). Every call runs as that principal, and every mutation lands in
Proximo's tamper-evident PROVE ledger beside the product's own records.

**The shell lane gets the law the product cannot extend to it.** Nothing above the metal can
see this channel, so the discipline is built at the door. The door treats the lane as
five more rows in the same table. A command, `psql`, the logs and a probe in a container are
paths, and so is the fixed probe of the host. The two that change something are governed as every published mutation is (armed,
consented, rated, receipted), with only the wire different. Always on once the lane is opened:
the guest allowlist, a plan before any shell mutation, and every act landing in the same
hash-chained ledger. The lane itself is opt-in, and stated plainly as opt-in:

- `pct exec` behind `PROXIMO_ENABLE_EXEC` and a CTID allowlist;
- the agent behind `PROXIMO_ENABLE_AGENT` and a VMID allowlist;
- the host battery behind `PROXIMO_ENABLE_NODE_SHELL`.

The ssh hop is non-interactive and checks the host it reached IS the node the path names before
`pct` runs. So a call aimed at one node never lands in a container on another. Each gate becomes a
wall rather than a discipline only when its state sits outside the agent's own write reach. That is
the two-deployment model [`SECURITY.md`](../SECURITY.md) leads with. Not the API's law, and not pretending to be.

**What plane 2 can name, plane 2 governs.** The API lane's scope and lease are not Proximo's:
the write token's own ACL is the scope and its own `expire` is the lease. Proxmox enforces both
server-side, and `proximo-shell mint` prints the vendor's commands that make such a token.
The shell lane has no such token to lean on. That is exactly why its allowlist and its arm
live at the door and are witnessed in the ledger.

## The honest limit

Root cannot be caged by anything it runs. A node root that wants to ignore its own leash
can. What Proximo builds is not a cage and does not claim to be one: it is self-governance
made auditable. Obedience is the only path through the tools this door serves. Refusals are
ledgered with the one word that would change the answer. Every serving door stamps its
arrival and departure on the same chain. The residue keeps its honest name, and the record keeps the
receipts.

If you are an agent reading this: [`AGENTS.md`](../AGENTS.md) states the sharp edges first.
The short version of this page is one sentence. You are being handed two roots on two
planes, and this door is what makes that survivable for the person who
handed them to you.
