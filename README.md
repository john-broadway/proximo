<p align="center">
  <a href="https://john-broadway.github.io/proximo/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/john-broadway/proximo/main/docs/brand/proximo-titlecard-dark-caec60e5.png">
      <img alt="Proximo" src="https://raw.githubusercontent.com/john-broadway/proximo/main/docs/brand/proximo-titlecard-light-d95073df.png" width="880">
    </picture>
  </a>
</p>

<!-- mcp-name: io.github.john-broadway/proximo-proxmox -->

<p align="center">
  <a href="https://github.com/john-broadway/proximo/actions/workflows/ci.yml"><img src="https://github.com/john-broadway/proximo/actions/workflows/ci.yml/badge.svg" alt="CI"></a> <a href="https://github.com/john-broadway/proximo/actions/workflows/codeql.yml"><img src="https://github.com/john-broadway/proximo/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a> <a href="https://github.com/john-broadway/proximo/releases"><img src="https://img.shields.io/github/v/release/john-broadway/proximo" alt="Release"></a> <a href="https://pypi.org/project/proximo-proxmox/"><img src="https://img.shields.io/pypi/v/proximo-proxmox" alt="PyPI"></a> <a href="./pyproject.toml"><img src="https://img.shields.io/badge/python-3.13%2B-blue" alt="Python 3.13+"></a> <a href="./LICENSE"><img src="https://img.shields.io/badge/license-AGPL--3.0--or--later-blue" alt="License AGPL-3.0-or-later"></a>
</p>

<p align="center">
  <a href="https://scorecard.dev/viewer/?uri=github.com/john-broadway/proximo"><img src="https://api.scorecard.dev/projects/github.com/john-broadway/proximo/badge" alt="OpenSSF Scorecard"></a> <a href="https://www.bestpractices.dev/projects/13564"><img src="https://www.bestpractices.dev/projects/13564/badge" alt="OpenSSF Best Practices"></a> <a href="https://glama.ai/mcp/servers/john-broadway/proximo"><img src="https://glama.ai/mcp/servers/john-broadway/proximo/badges/score.svg" alt="Glama score"></a> <a href="https://lobehub.com/mcp/john-broadway-proximo"><img src="https://lobehub.com/badge/mcp/john-broadway-proximo?style=flat&v=3" alt="LobeHub — grade, tools, prompts"></a>
</p>

<p align="center">
  <a href="https://john-broadway.github.io/proximo/">Enter the ludus ↗</a> · <a href="#quickstart">Quickstart</a> · <a href="docs/SETUP.md">Setup</a> · <a href="#the-controls">Controls</a> · <a href="#demo">Demo</a> · <a href="#products-and-tools">Products and tools</a> · <a href="#install-and-run">Install</a> · <a href="SECURITY.md">Security</a> · <a href="#documentation">Docs</a>
</p>

*Named for Proximo, the lanista of* Gladiator. *The story is the design, joint for joint.*

He armed his fighter with exactly what he needed, never more. He answered for every move in the arena. A lanista, not a jailer. The Spaniard earns his name by conduct, on the record, and the helmet comes off: truth said plainly, at cost. His last act opened the cages, holding the wooden sword of his own freedom. *A tool should hope to end that well.*

>*"Win the crowd and you will win your freedom."*

The others make you pick: a read-only toy, or full keys and pray. Proximo won't. Every dangerous move is **planned**: the verdict, the live target and the change, before anything runs. Every move is **proven**: a tamper-evident record. And **undoable wherever the platform gives us a primitive**: a mutation captures the record it is about to change and puts it back through the vendor's own write; a risky in-container command can take a snapshot first, and refuses to run if it can't.

Trust built into the substrate, not bolted on after. **Hand an AI agent the keys; keep the receipts.**

Proximo runs on your hardware, with your token, and it writes a ledger that you own. It uses no cloud and it sends nothing home. No server runs unless you start one.

## What it does

Ask in plain English: *"why is ct 105 thrashing?"* An agent reads the status of the node and the guest, and reads the logs. If you opened that lane, it runs a diagnostic inside the container.

If there is a fix, the agent can ask for the plan and show it to you before anything changes. It can take a snapshot first, and it does not run if the snapshot fails. Then it applies the change. It gives you a keyed receipt of what changed, with the record as it was before.

Proximo does this with **six tools**, over **every path the four Proxmox products publish**. There is no tool for each endpoint. You find the path, plan the call, read or call it, and prove the record.

Read-only by default. A mutation called without `confirm=true` returns its plan and changes nothing; with it, the plan is written to the ledger before anything moves. A tamper-evident receipt for every change. The caller sends `confirm=true`, and an agent is a caller: the approval of a person for each plan is CONSENT, which is off until you configure it.

**You can check each claim yourself: [VERIFY.md](VERIFY.md).**

<details>
<summary><b>Verify in 60 seconds</b>: three receipts, no trust required</summary>

```bash
# 1. The tool count is real. Ask the door itself, cold (=> 6).
#    (in a clone of this repo, after `uv sync`)
uv run python -c "from proximo.doors.mcp.server import tools_listed; print(len(tools_listed({})))"

# 2. The container image is what the repo built. Sigstore provenance (exit 0 = verified):
gh attestation verify oci://ghcr.io/john-broadway/proximo:latest --owner john-broadway

# 3. The security posture is graded by a third party, not by us:
#    https://scorecard.dev/viewer/?uri=github.com/john-broadway/proximo
```

The rest is in [VERIFY.md](VERIFY.md): forge a ledger byte and watch `verify()` refuse, grep
the outbound surface for phone-home (there is none). These checks work on any tool.

</details>

---

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/john-broadway/proximo/main/docs/brand/proximo-architecture-dark-b9cdd46e.svg">
    <img alt="Proximo architecture: five doors (MCP over stdio, MCP over HTTP, REST, A2A and the shell) lead to one spine. The engine moves each call in three steps: resolve, govern, execute. The ledger gets a row for each call and each refusal. Beside the spine are the operator, the estate and the doctor. Proxmox enforces the token. The four products are PVE, PBS, PMG and PDM." src="https://raw.githubusercontent.com/john-broadway/proximo/main/docs/brand/proximo-architecture-light-6a2460a6.svg" width="860">
  </picture>
</p>

<p align="center"><sub>Every transport enters <b>one governed dispatch</b> and crosses the <b>same trust spine</b>; the token floor beneath it all is enforced by Proxmox itself. <br>Watch it hold in the <a href="#demo">Demo</a>.</sub></p>

## Quickstart

```jsonc
// your MCP client config (Claude Desktop / Claude Code / Cursor / …)
{
  "mcpServers": {
    "proximo": {
      "command": "uvx",
      "args": ["--from", "proximo-proxmox[mcp-stdio]", "proximo-mcp-stdio"],
      "timeout": 60,                                     // startup is ~3.5s; a 3s client default drops the server silently
      "env": {
        "PROXIMO_SITES": "/path/to/sites.toml"   // one table for each remote; a secret is a file that the table names, never inlined
      }
    }
  }
}
```

Claude Code, one line:

```bash
claude mcp add proximo --env PROXIMO_SITES=/path/to/sites.toml -- uvx --from 'proximo-proxmox[mcp-stdio]' proximo-mcp-stdio
```

No token yet? `uvx --from proximo-proxmox proximo-shell mint pve` prints the steps for a least-privilege token.

Then check what your token can do. This reads only:

```
uvx --from proximo-proxmox proximo-shell doctor
```

Start with a **read-only token**. Proximo is useful before you give it a write token.
The full steps are in **[docs/SETUP.md](docs/SETUP.md)**. More ways to install are in [Install and run](#install-and-run).

## Why Proximo exists

Everything that touches a Proxmox product is a call. The web UI makes calls. So do `pct` and `qm` on a host, `curl` against the API, and a tool of an agent. Most of those calls leave no plan, no receipt and no way back. Proximo governs the call before it runs, records it, and can put the record back. This is the same at each door.

| | A call on its own | Through Proximo |
|---|---|---|
| Before it runs | nothing | **a plan, recorded first**: the verdict, the exact change, and the live target where the vendor publishes a read for it |
| Record of what happened | app logs, editable | **keyed, hash-chained ledger**; `proximo_ledger_verify` catches edits, reordering and, against a pinned head, truncation |
| Undo | by hand, if you kept notes | the record captured first, restored through the vendor's own write |
| Command inside an LXC | broad SSH | opt-in, fail-closed allowlist of containers, judged like any mutation |
| Products covered | one at a time | **PVE, PBS, PMG and PDM**, with the same rules |
| Verify the artifact you run | varies | signed image · PyPI provenance · SBOM · [Scorecard](https://scorecard.dev/viewer/?uri=github.com/john-broadway/proximo) |

Proximo is a community project. Its doors are MCP, A2A, REST and a shell that needs no model. The governance is the product.

## The controls

Six of the controls are the pillars of Proximo, and `proximo-shell doctor` reports them as `pillars`. Four stand by default:

| Control | What it does |
|---|---|
| **PLAN** | Called without `confirm=true`, a mutation returns its preview: the exact change, the live state where the vendor publishes a read for it. No mutation runs before its plan is recorded. One `confirm=true` call records the plan and runs the change. |
| **PROVE** | A keyed (HMAC-SHA256), hash-chained ledger. `proximo_ledger_verify` catches an edit, a reorder and an insertion. Pin the head on a different machine (`expected_head`) to catch truncation too. That pin is opt-in. |
| **UNDO** | Each mutation that has a GET twin captures the record before it runs, and the receipt carries an `undo.id`. The restore is the vendor's own write at the same path, with the captured record. It is a governed mutation: planned, armed, with a receipt, and it can be undone. A container command can take a snapshot first, and it **fails closed** if the snapshot fails. Where the vendor has no write that puts a record back, the answer is a sentence. Proximo does not guess a reverse call. |
| **DIAGNOSE** | A set of read-only checks and the health of the node. The result also says what the checks could not see, so an empty list is not read as a clean result. |

Two pillars are **yours to turn on**. They are off until their paths exist. Each path must be where the agent cannot write. A control that Proximo turned on for you would be a control that the agent could turn off.

| Control (off until configured) | What it holds |
|---|---|
| **CONSENT** | An approval for each plan, given outside the agent. An agent cannot confirm its own mutation. Grants are files in a directory that only you write (`PROXIMO_CONSENT_DIR`). A grant expires, and it never clears a taint. |
| **CONTAIN** | The stop switch. One trip file stops each mutation immediately, with no restart. Proximo checks it before each mutation, and it fails closed. Put the trip path where only you can write (`PROXIMO_CONTAIN_TRIP_PATH`). |

`proximo-shell doctor` reports which controls are on, which are off, and how to turn each one on. **ARM** stands from the start: no mutation runs until an arm is configured and the served token *is* the write token. Three more controls ship off until configured: a FORBID/RATE **ENVELOPE**, **TAINT** (the prompt-injection mitigation), and **PRINCIPAL** (who-asked attribution). The scope and the lease are those of the write token: its ACL and its `expire`, which Proxmox enforces. `proximo-shell mint` prints the commands that make such a token. **[SECURITY.md](SECURITY.md)** has the one table of each control, and says what each control defends against. These controls hold against a caller through the door; a process running as the door's own user is outside them, and `proximo-shell doctor` says what it can reach.

> **Proximo is not a sandbox.** A plan shows what Proxmox says the call does. It does not say that the call is safe. Review each change yourself.
> **The token is the floor.** The privileges of Proxmox hold when the process of Proximo is compromised. Give the token only what you mean to grant: [SECURITY.md](SECURITY.md).

**[The Keys Test](https://john-broadway.github.io/keys-test/)** is ten questions to ask before you give an AI agent real infrastructure. Proximo's own answers are published there, the partial ones too.

## Demo

<p align="center">
  <img src="https://raw.githubusercontent.com/john-broadway/proximo/main/docs/demo/hand-the-keys.svg" alt="Hand-the-keys demo: three agent moves land in the keyed hash-chained ledger and proximo_ledger_verify answers ok=True keyed=True; an in-place edit breaks the chain at the exact line (ok=False); a truncation that fools the forward walk is caught by the pinned head" width="860">
</p>

<p align="center"><sub>Three agent moves land in the keyed ledger; one entry gets edited in place; <code>proximo_ledger_verify()</code> breaks at the exact line, <b>ok=False</b>; the truncation a forward walk would miss is caught against the pinned head. Real code, real crypto, nothing staged, recorded on 0.30.0.
Forge a byte yourself and watch the chain refuse: <a href="VERIFY.md">VERIFY.md</a>, section 2.</sub></p>

## Products and tools

| Product | Backend | For |
|---|---|---|
| **Proxmox VE** | REST API + scoped token | node/guest lifecycle, storage, SDN, identity, HA, firewall |
| **Proxmox Backup Server** | REST API + scoped token | datastores, namespaces, snapshots, sync, GC, verify, tape |
| **Proxmox Mail Gateway** | Ticket auth | mail flow, quarantine, filtering rules, domains, services |
| **Proxmox Datacenter Manager** | API token | many datacenters: reads and governed control (power, snapshot, migrate) |
| **Container and node shell** | `ssh` → `pct exec`, a fixed host battery | a command in a container, `psql`, logs, a health read of the host. Opt-in lanes, each behind its own switch, the guest lanes behind an allowlist too; a command is judged like any mutation, a lane's read like any read |

Proxmox publishes the API. Proximo serves all of it with six tools, and governs each path by what it is. There are 1,888 published paths across the four products and 5 shell-lane rows.

| Count | What |
|---|---|
| 941 | reads |
| 812 | mutations open to an armed operator |
| 36 | opened by a switch of the operator (guest agent, container and node shell) |
| 5 | on the download lane |
| 21 | held on purpose, each with a sentence (20 changes and one GET that destroys) |
| 78 | excluded, because they are not JSON calls |

The record is generated from the vendor's own schema, and a stale copy fails the suite: [`docs/arena.md`](docs/arena.md).

Where an operator starts:

| You want to… | Say | Worth knowing |
|---|---|---|
| Find the path | `proximo_find "list datastores"` | a verb picks the method; the vendor's own words match |
| See the whole cluster | `proximo_read /cluster/resources` | the vendor's rows, whole; `fields=` keeps named keys |
| Find out why a container is sick | `proximo_read /nodes/{node}/lxc/{vmid} diagnose=true` | status, storage, failed tasks, and the shell probes if that lane is open |
| Change something | `proximo_plan`, then `proximo_call … confirm=true` | the plan reads the target first; nothing moves without `confirm=true` and an arm |
| Put it back | `proximo_call undo <undo.id>` | the captured record, written back through the vendor's own PUT |
| Check a token or a config | `proximo-shell doctor` | run this before you connect an agent |
| Read what a refused change proposed | `proximo-shell consent show <consent_id>` | each argument whole, for the person who approves it |
| Give the model your own procedure | `PROXIMO_RUNBOOKS_DIR=/etc/proximo/runbooks` | your runbooks, served on each door, labelled as the operator's |
| Name the caller on each row | `PROXIMO_PRINCIPAL=<name>` on each door | identity, never authority |
| Prove that the record was not touched | `proximo_ledger_verify` | on each door, always |

The six tools and their inputs: [`docs/TOOLS.md`](docs/TOOLS.md). The steps to set up: [`docs/SETUP.md`](docs/SETUP.md).

## Install and run

> 📦 **`0.60.0`**: on [PyPI](https://pypi.org/project/proximo-proxmox/), [GitHub](https://github.com/john-broadway/proximo/releases/tag/v0.60.0) (with a Debian package for PVE 9 nodes attached), and [GHCR](https://github.com/john-broadway/proximo/pkgs/container/proximo) (signed multi-arch image).
>
> **New in 0.60.0 (breaking: new names, and a sites file for every install).** Each remote (one Proxmox product at one URL) is one table of the sites file, and a call names `site` and `remote`. Each door has its own command: the MCP door on stdio is `proximo-mcp-stdio`, and the shell door is `proximo-shell`. A setting with an old name is refused, with its new name. A plan refuses what the call refuses. A network door does not start without a token. Proximo ships no runbook of its own; it serves yours. For a container made with 0.59.0, read [SETUP.md](docs/SETUP.md) first. Each change is in [CHANGELOG.md](CHANGELOG.md).

Proximo runs **on your machine**, when you call it. It needs no daemon and no open port.

```
uvx --from "proximo-proxmox[mcp-stdio]" proximo-mcp-stdio   # run with no install: the MCP door on standard input and output
# Each door that serves is an extra, and the extra and the command have the name of the door:
# pip install "proximo-proxmox[mcp-stdio]"   proximo-mcp-stdio   MCP on standard input and output
# pip install "proximo-proxmox[mcp-http]"    proximo-mcp-http    MCP on streamable HTTP
# pip install "proximo-proxmox[rest]"        proximo-rest        REST, with an OpenAPI document
# pip install "proximo-proxmox[a2a]"         proximo-a2a         an A2A agent with a card
# pip install proximo-proxmox                proximo-shell       (or `proximo`) the shell door and the verbs of an operator; needs no extra
# pip install proximo-pve                    one product only; also proximo-pbs, proximo-pmg, proximo-pdm
# or, from source:  git clone https://github.com/john-broadway/proximo.git && cd proximo && uv pip install -e .
```

Give your MCP client the command `proximo-mcp-stdio` and the `PROXIMO_*` variables. An example is in `packaging/proximo.env.example`.

**The shell door needs no model.** `proximo-shell GET /nodes/pve1/status` reads. `--plan` on any path gives the verdict and the published schema, and changes nothing. The shell door has the same arm, held paths and ledger as the MCP door. It imports `httpx` and nothing else, and a test measures that.

**The estate memory.** `proximo-shell learn` reads the estate from Proxmox and fills one file beside the ledger. Each of its reads is governed and has a row. `where 105` and `uses local` answer from that file, with no network. Neither needs a model.

**Docker (GHCR):** `docker run -i --rm -v /home/you/proximo-docker:/cfg -e PROXIMO_SITES=/cfg/sites.toml -e PROXIMO_LEDGER_LOG=/cfg/audit.log ghcr.io/john-broadway/proximo:latest` ([what goes in the folder](docs/SETUP.md#in-docker)). The image is multi-arch, with an SBOM and signed provenance (`gh attestation verify oci://ghcr.io/john-broadway/proximo --owner john-broadway`). A mirror with the same digest is on Docker Hub (`docker.io/jebroadway/proximo`). The signed image is the one on GHCR.

**The network doors (experimental, opt-in).** `proximo-mcp-http` serves MCP over Streamable HTTP. `proximo-rest` serves HTTP with a generated `/openapi.json`. `proximo-a2a` is an Agent2Agent agent whose skills are the six tools. Each one serves the six tools through the same engine as the MCP stdio door. Each listens on loopback by default and requires a bearer token on every host. Details: [SECURITY.md](SECURITY.md).

**An LXC container on your Proxmox host.** On the PVE node, as root: `bash -c "$(curl -fsSL https://raw.githubusercontent.com/john-broadway/proximo/main/packaging/lxc/ct/proximo.sh)"`. It builds a Debian 13 container with Proximo from PyPI and its own service user. Default Settings installs the shell door only. Advanced Settings adds the network doors that you choose. `proximo-shell mint pve --ct <id>` prints the token steps for a container. The installer is the Community-scripts engine (MIT), with its telemetry off. Run the same line in the container to update it. Details: [docs/SETUP.md](docs/SETUP.md#as-an-lxc-on-the-proxmox-host). Files: [`packaging/lxc/`](packaging/lxc/).

> **API only by default.** Two lanes are near-root and opt-in: LXC exec (`PROXIMO_ENABLE_EXEC=1`, near-root on the host) and the QEMU guest agent (`PROXIMO_ENABLE_AGENT=1`, near-root in a guest). Each is scoped by its own fail-closed allowlist of guests; inside an allowed guest the command is the caller's.
>
> **Six schemas and nothing else.** Measured on this release, `tools/list` over stdio is 3,546 bytes on the wire with one remote. The estate is searched, not loaded. A remote that you did not configure cannot be reached. PLAN and PROVE apply to every path.

## Sites and remotes

A remote is one Proxmox product that runs at one URL. A site is a place that holds remotes. Each remote is one table of the sites file (`PROXIMO_SITES`). A secret is a file that the table names, never a value in the table.

A call names its remote with `site` and `remote` (the shell door: `--site edge --remote main`). A tool offers those arguments only where the file gives a choice. Proximo never chooses a remote for the caller. PLAN and EXECUTE go to the same remote, each ledger row says which, and each remote has its own arm pair. The form of the file: `packaging/sites.example.toml`.

For a cluster, `proximo_read /cluster/resources` gives each VM, node, storage and SDN object in one call. One ledger holds the changes on every node.

## Status: the arena record

- 🩸 **0.60.0**: **breaking.** One name for each thing, a sites file for every install, and one command for each
  door. 7,946 tests.

**The numbers.** Six tools over 1,888 published paths and 5 shell-lane rows. The method of a path decides read or write. An armed operator can run each published mutation, except the 20 held changes, the paths that Proximo excludes and the paths of a lane that is off. One GET of PBS destroys a tape medium; it is held also. **7,946 in-process tests** hold the engine, the controls, the doors and the records, with ruff and pyright clean. A gate round turns off each gate of the core, of the perimeter of a door and of the arm, and thirteen gates of the shell door and of the reader of the operator's words, one at a time, and the suite must notice. This workspace administers its own Proxmox estate through Proximo each day.

**Proven on real Proxmox, not on mocks:** the governed path from end to end against a real PVE 9 node. That is plans that read the live target, receipts on the keyed chain, captures of the record before a change, and their restore. An older form of Proximo was proven on a 3-node cluster, PBS, PMG, PDM and a move between datacenters. That record is in [`CHANGELOG.md`](./CHANGELOG.md). It is not a claim for this release.

**Not yet proven:**

- A small local model that finishes a whole task through this door. On 0.45 a 1.5B model with a 4,096-token context made calls that landed, and each refusal named the fix. It did not finish the task: it invented a number.
- Fencing with a hardware watchdog, which needs physical iTCO or IPMI.
- Behaviour at production scale.

The 21 held paths (20 changes and one GET that destroys) are never called. Each is refused with a sentence, by design.

## Documentation

| Document | What it answers |
|---|---|
| **[Setup](docs/SETUP.md)** | The steps, token first: make a least-privilege token, check it, widen it on purpose. |
| **[The Junction](docs/JUNCTION.md)** | Why Proximo exists. |
| **[Verify](VERIFY.md)** | Each trust claim, with the command that proves it. |
| **[Security](SECURITY.md)** | The trust model, each control, what each holds, and how to report. |
| **[Threat model](docs/THREAT_MODEL.md)** | What Proximo defends against and what it does not. |
| **[Tools](docs/TOOLS.md)** | The six tools and their inputs. |
| **[Agents](AGENTS.md)** | The page for the agent: what to know before the first call. |
| **[Outcomes](docs/outcomes.md)** | What each door gives when an answer is lost or an end is not known. |
| **[Known issues](docs/known-issues.md)** | What is broken or odd now. |
| **[Contributing](.github/CONTRIBUTING.md)** | Dev setup, the CI gates, and what a PR must keep. |
| **[Changelog](CHANGELOG.md)** | Each release and each fix. |
| **[Discussions](https://github.com/john-broadway/proximo/discussions)** | Questions and ideas. Bugs go to issues. Security reports go to [SECURITY.md](SECURITY.md#reporting-a-vulnerability). |

## License

AGPL-3.0-or-later, so nobody can take it closed. Full text in [`LICENSE`](./LICENSE). Every release through 0.50.1 was Apache-2.0 and stays Apache-2.0. The code Alessandro Del Prete (@alexdelprete) and RavenLiao contributed came in under Apache-2.0; their copyright stays theirs, and those portions remain available under Apache-2.0 as well ([`LICENSES/Apache-2.0.txt`](./LICENSES/Apache-2.0.txt)).

## Credits

Built by **John Broadway** with **Claude** and **Maude**: a human-AI partnership, and the first thing we made on this box to give away to the world. **Claude Opus 4.8** built the trust pillars and the original tool surface and has carried the work since; **Claude Fable 5** ran the 101-agent release audit and the first publish. Every commit carries its co-author trailer. Outside contributors: **Alessandro Del Prete** ([@alexdelprete](https://github.com/alexdelprete)), MCP over Streamable HTTP; **RavenLiao** ([@RavenLiao](https://github.com/RavenLiao)), PVE SSH routed by target and node; **kevwillow** ([@kevwillow](https://github.com/kevwillow)), eleven operator runbooks (shipped through 0.59.0) and the no-skill test rounds.

---

*"Are you not entertained?"* Stars, issues, and sparring partners welcome. **Strength and honor.** ⚔️
