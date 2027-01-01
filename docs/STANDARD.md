# The Proximo standard: words and names

This document is a rule, not advice. Every change to Proximo follows it.
`docs/NAMES.md` gives the final name of each thing. A change gives a thing the name on that page.
`tests/repository/test_the_rules_of_the_standard_hold.py` checks the rules that a test can check.

## 1. Whose words

1. Proxmox's words stay Proxmox's. Use a Proxmox word exactly as Proxmox uses it.
   This applies to paths, parameter names, descriptions, privileges and error text.
2. If Proxmox has a word for a thing, Proximo uses that word. Proximo does not make a second one.
   Examples: node, guest, vmid, storage, datastore, pool, realm, task, snapshot, rollback, remote.
3. Proximo makes a word only for a thing that Proxmox has no word for.
   Each of these words is in the word list (section 4), with one meaning.
4. A Proximo word must not be a word that Proxmox uses for a different thing.

## 3. How Proximo names

1. One name has one meaning. Do not use a name for two things. The name of a function is the name with its module: `memory.shape` and `unwritable.shape` are two names. The name of a class is the name alone.
2. A folder has the name of what it holds.
3. A file has the name of the one job that it does.
4. A function has the name of what it does. A function that does an action starts with a verb. A function that only gives a thing back can have the name of that thing: `station`, `said`. A function for a `with` block can have the name of the state in the block: `counting`.
5. A door has one file that starts it. Its name is the protocol, then the transport: `mcp/stdio.py`, `mcp/http.py`, `rest.py`.
6. A command has the name of its door: `proximo-mcp-stdio`, `proximo-rest`. The shell door has a short name also, `proximo`.
7. An environment variable of a door has the name of that door: `PROXIMO_REST_*`.
8. A name does not contain history: no version number, no date, no ticket number, no "old" or "new". A name can say that its subject is old: `refuse_old_names` refuses the old names.
9. A name must say something. Do not use `utils`, `helpers`, `common`, `misc`, `compat`, `stuff` or `manager`.
10. Do not shorten a word unless Proxmox shortens it. `vmid` and `upid` are Proxmox's. An acronym that is the common name of a thing is not a shortened word: `url`, `ttl`, `json`. A word of Python stays: `args`, `int`, `str`.
11. A test file has the name of the rule that it holds. It lies in the folder of the part of Proximo that the rule is about.
12. A name of two words has `_` between the words where that is the common form. A file of Python is such a name: `task_wait.py`, `secret_file.py`.

## 4. Proximo's word list

Each word has one meaning. Do not use the word for a different thing.
Do not use a different word for the same thing.

| Word | Meaning |
|---|---|
| core | Proximo's own code that decides and records: the engine, the tools and the ledger. |
| engine | The three functions that every call goes through: `resolve`, `govern`, `execute`. |
| tool | One of the six things that a caller can ask for. `proximo.core.tools` defines each one. |
| door | A way in to the tools. A door carries a call in and carries the answer out. It decides nothing. |
| perimeter | The part of a network door that checks who calls, before a tool runs. |
| plan | The answer that says what a call will do. A plan changes nothing. Proxmox says `dry-run` for a parameter of a few calls (`/cluster/sdn/dry-run`, the sync of a realm). A plan is for each call, and it also gives the verdict of Proximo, so it has its own word. |
| arm | To permit changes. An operator arms Proximo. A Proximo that is not armed refuses each change. |
| consent | The permission of an operator for one change. |
| pillar | One of the six promises of Proximo: PLAN, PROVE, UNDO, DIAGNOSE, CONSENT, CONTAIN. |
| gate | One question that the engine asks before a change. `docs/NAMES.md` lists the gates in order. |
| held | Said of a path that Proximo refuses, armed or not. `records/held.toml` lists each one with its reason. |
| taint | The mark on a session that read text from a guest or from an outside author. `records/taint.toml` lists the paths that give such text. The mark does nothing alone: the operator sets what it refuses (`PROXIMO_TAINT_*`). |
| lane | A way into a guest or onto a host that is off until the operator sets its switch: the guest agent, the container shell, the node shell, the download. |
| reach | What the lanes allow now: the switches that are on and the guests on each allowlist. A `reach_grant` row of the ledger records a change to it. |
| ledger | The record of each call. Each row has a link to the row before it. |
| receipt | The rows of the ledger for one call. |
| undo | To put a record back as it was before a change. |
| product | A kind of Proxmox software: `pve`, `pbs`, `pmg` or `pdm`. This is the word of Proxmox. |
| remote | One product that runs at one URL, which Proximo reaches with a token. A site can hold many remotes of one product. This is the word of Proxmox: PDM says "the remotes this instance is managing", and PBS has `/config/remote`. |
| site | A place. A site holds one or more remotes. The sites file names each site and its remotes. |
| estate | Everything that this Proximo can reach: the sites, their remotes, and the things in them. |
| part | A part of Proximo that a ledger row is about, when the row is not about a call: a door, the ledger, a ticket. |
| operator | The person who installs Proximo and holds its secrets. |
| caller | The person or the program that sends a call through a door. |
| vendor | Proxmox, as the writer of the API. |

### Words that Proximo stops using

Rule 1.4 applies to these words. Proximo used each one for a thing that Proxmox names differently.
Do not add a new use of the old word. Each old word leaves the code in its own change.
Until that change, the old word can stay where it is.

| Old word | Use this word | Why |
|---|---|---|
| target | remote | For Proxmox, a target is the node that a migration goes to. "The target of a change" stays: it is the object that a call changes, as in `target_state.py`. |
| address | path | Proxmox calls a location in the API a "path". For Proxmox, an address is an IP address. |
| audit | ledger | Proximo's record is the ledger. For Proxmox, audit is a read-only privilege (`Sys.Audit`). |
| face | door | Proximo has one word for a way in. |
| plane | product | Proxmox calls PVE, PBS, PMG and PDM its products. |

A Proxmox use of these words stays: the `target` of a migration, an IP `address`, the privilege `Sys.Audit`.

Proximo does not say "installation" for a remote. For Proxmox, an installation is an entry of the automated installer of PDM (`/auto-install/installations`).

## 5. How a change obeys this standard

1. Text and names that a change adds obey this standard.
2. Text and names that a change edits obey this standard after the edit.
3. Text that a change only moves can stay as it is. The commit message says so.
4. A new Proximo word goes in the word list in the same change.
5. If a rule and a clear sentence disagree, write the clear sentence and change the rule in the same change.
