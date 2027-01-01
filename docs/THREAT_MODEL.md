# Proximo: Threat Model

Proximo gives an AI agent a real control plane over Proxmox (VE / PBS / PMG / PDM). This
document states what it defends, who it defends against, where the trust boundaries sit,
and, just as plainly, what it does **not** defend. It is a map for someone deciding
whether to hand it a token, and for someone probing it for weaknesses.

Authoritative control details live in [`SECURITY.md`](../SECURITY.md); the runnable proofs
live in [`VERIFY.md`](../VERIFY.md). This page is the structure that ties them together.

## Assets: what an attacker would want

| Asset | Why it matters |
|---|---|
| **The Proxmox cluster** | The actual prize: VMs, containers, storage, backups, mail flow, firewall. |
| **The minted PVE/PBS/PMG/PDM token** | Its RBAC grants bound everything Proximo can do: the hard floor of the two-layer trust model ([`SECURITY.md`](../SECURITY.md)). |
| **The ledger** | The record of what happened. An attacker who can edit it undetected erases their tracks. |
| **The agent's context window** | If steered by injected text, the agent itself becomes the attacker's tool. |
| **Secrets in the environment** | Token file, HMAC ledger key, any credential on the host. |

## Trust boundaries: the two-deployment model

Proximo's protection comes from **two layers that do not fail the same way** (full text:
`SECURITY.md` → "The two-deployment trust model"). Getting this boundary right is the
single most important decision a deployer makes.

- **Layer 1: the token floor (assumes Proximo itself may be hostile).** Proximo cannot
  exceed the RBAC on the credential it is handed. This is enforced **server-side by
  Proxmox**, not by any line of Proximo's code. So it holds even against a *fully
  compromised* Proximo process: a prompt-injected agent, a poisoned dependency, a shell
  in the MCP client. Scope the token to read-only, or to exactly the write surface you
  mean to grant. **This is why Proximo is safe to hand to an agent at all.**
- **Layer 2: the in-process gates (raise the bar within Proximo's trust domain).**
  PLAN / PROVE / UNDO / DIAGNOSE plus the opt-in CONSENT / CONTAIN / ENVELOPE / TAINT
  controls (and the PRINCIPAL who-asked identity layer). These run in the *same process and OS user* as the agent
  they constrain. They become a **real boundary rather than a speed bump only when their
  state paths live outside the agent's write reach**. That is a different OS user, mount, or host.
  Co-located, a compromised agent can clear its own gate.

## Adversaries and the threats they pose

| Adversary | Threat | Primary mitigation |
|---|---|---|
| **Prompt-injected agent**: persuaded by text it read | Confirms a mutation the operator never intended | PLAN (no mutation without a recorded preview) + Layer-1 token scope. Opt-in CONSENT for an out-of-band grant; opt-in TAINT to forbid cross-domain actions after an untrusted read |
| **Malicious guest / mail / log author** | Plants an injection string in syslog, a guest name, or quarantine mail that Proximo reads back to the agent | Adversarial-read **classification** (a written record, `records/taint.toml`; a test holds each line of it) + opt-in TAINT tracking/forbid; **strongest: the two-context split** (read-only reader vs. mutator never meet), deployer-arranged |
| **Fully compromised Proximo process**: poisoned dep, hijacked client | Tries to exceed granted authority | Layer-1 token floor (server-side, survives total process compromise). No Layer-2 gate is claimed to stop this. |
| **Tamperer of history** | Edits, reorders, or truncates the ledger to hide activity | PROVE: keyed HMAC-SHA256 hash chain. `proximo_ledger_verify(expected_head=…)` with an **off-box** head catches tail truncation / full wipe. The opt-in anchor (`PROXIMO_LEDGER_ANCHOR_SINK=file`) writes the head to a file that you keep out of the agent's reach, and `proximo_ledger_verify` reads it back. Proof: `VERIFY.md` §2. |
| **Network attacker** (A2A, HTTP, and/or MCP-over-streamable-HTTP door enabled) | Hits any optional network door (all are full control planes); DNS-rebind; loopback-CSRF (a web page the operator loads forging a POST to `127.0.0.1`); header smuggling | One shared fail-closed perimeter (`proximo.doors.perimeter`) so the doors cannot drift apart. No network door starts without a bearer token, on any host, loopback also (`PROXIMO_A2A_TOKEN_FILE` / `PROXIMO_REST_TOKEN_FILE` / `PROXIMO_MCP_HTTP_TOKEN_FILE`, constant-time compare). A Host allowlist against DNS-rebind (`PROXIMO_A2A_ALLOWED_HOSTS` / `PROXIMO_REST_ALLOWED_HOSTS` / `PROXIMO_MCP_HTTP_ALLOWED_HOSTS`). A cross-origin guard on every mutating POST (Sec-Fetch-Site + Origin + Content-Type checks). Every network door lands on the same governed spine as stdio: the MCP-HTTP door serves the stdio door's own server, A2A/HTTP adapt through `proximo.doors.dispatch`. So PLAN/PROVE and the Layer-1 token floor apply identically; no second mutate path |
| **Supply-chain attacker** | Ships a forged image or package | Sigstore build-provenance attestation + SBOM (image), PEP 740 provenance + tokenless OIDC publish (PyPI). Proofs: `VERIFY.md` §4 and §5. |
| **Exec-edge abuser** | Reaches inside a guest or onto the host through an opt-in lane (container shell, guest agent, node shell, download) | Every lane is off and refused until the operator opens it. The switches are `PROXIMO_ENABLE_EXEC` with the CTIDs on `PROXIMO_CT_ALLOWLIST`; `PROXIMO_ENABLE_AGENT` with the VMIDs on `PROXIMO_AGENT_ALLOWLIST`; `PROXIMO_ENABLE_NODE_SHELL`; `PROXIMO_ENABLE_DOWNLOAD` under `PROXIMO_RESTORE_MAX_BYTES`. An allowlist fails closed (empty or garbled denies; a template path names no id). An opened lane's mutation still meets ARM and the pillars, and every call is a receipt. A door writes a `reach_grant` row when the allowlists it starts with differ from the last ones the ledger recorded. So a widening is on the chain. It refuses to start with a lane open if the ledger cannot be read or written. On a chain that does not verify, it starts loudly and doctor flags it. `doctor` reads the grant back. The ssh channel itself answers to no Proxmox ACL, so scope the token at Proxmox for everything else (`SECURITY.md`). |
| **Secret-exfiltration** | Reads a token/key from logs or the ledger | Token taken by path/env, never a shell literal; never echoed into the ledger |

## Residual risks: stated plainly

These are **known and by design**, not oversights. A report that reduces to one of these
is expected behavior (see `SECURITY.md` → "Honest scope notes"):

- **Co-located Layer-2 gates are advisory.** If gate state (CONSENT dir, CONTAIN trip
  file, taint marker) sits where the agent can write, a compromised agent can
  clear it. Real boundary ⇢ put that state out of the agent's reach, or rely on Layer 1.
  The guide to building that reach is `SECURITY.md` → "Building the boundary: a
  hardened deployment (Layer 2 in practice)".
- **A consent grant spends once by a marker the agent could delete.** The grant itself must
  not be the agent's (one it owns is refused). The spent marker beside the ledger is
  agent-writable, so a compromised agent could re-spend one grant for the same exact plan
  inside its TTL. Each spend is a `consent_spent` row, so it shows in the chain.
- **`PROXIMO_CONSENT_SAME_USER=advisory` trusts the agent.** On a one-user box it accepts grants
  the agent's own user owns, which that agent could write itself. It is off by default.
  Each such spend is marked `advisory` in the ledger so the record never claims a lock.
- **Proximo is not a sandbox.** A plan shows what Proxmox says the call does. It does not say that the change is safe. Proximo
  previews/undoes/proves; it does not sandbox the Proxmox API.
- **UNDO is not universal.** It covers what the vendor publishes a write to put back. That includes
  an edit of a firewall, SDN or token record, but not an ACL change or a delete. Documented
  scope, not a gap.
- **Adversarial-read classification is a curated set.** A channel mis-classified as
  trusted is a residual gap the module can't self-detect. The bias is to classify adversarial
  when unsure. The record is not complete: a path with no line in it is served as not tainted.
- **TAINT only guards mutations *after* an untrusted read**, which is the injection
  vector, but state it plainly.
- **The operator's words are disclosed, and trusted.** The instructions file
  (`PROXIMO_INSTRUCTIONS`) and the runbooks folder (`PROXIMO_RUNBOOKS_DIR`) are sent to every
  caller the door serves and on to its model. A network door does not start without a bearer token.
  On the A2A door they ride only in the authenticated extended card and a runbook's own skill. The
  open card says an extended card exists on every door with a token, words or none. So it does
  not say who has them. A runbook a peer fetched with `returnImmediately` stays readable by that
  task's id for 60 seconds, to any holder of the same bearer. Every holder of the bearer may read
  it anyway.

  They are operator config, trusted like the sites file and outside the taint machinery. Whoever
  can write the file or the folder speaks as the server to every later session. So keep both out
  of the agent's reach. No permission check is made on them (it would refuse a root-owned 0644
  file an operator rightly has). The reader refuses a file another `PROXIMO_` variable or the
  sites file names, a link to one, and a file with a second name. It cannot know a secret
  that no variable names. The calls that an operator runbook names are read against the table
  for advice only: a runbook is served as written, and nothing in Proximo reads the words to decide anything.
- **The operator's token scope is load-bearing.** Running with a root-equivalent token
  against guidance is misconfiguration, not a Proximo vulnerability.

## Reporting

Security reports go through GitHub private vulnerability reporting, **not** public issues:
see [`SECURITY.md`](../SECURITY.md) → "Reporting a vulnerability." The highest-value places
to probe are listed there under "What's most worth your attention."
