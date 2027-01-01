# The names of Proximo

This page gives each name in its final form. A change renames a thing one time, to the name on this page.
The owner of Proximo decided each name on this page. To change a name, change this page first.

## 1. The things, largest first

| Name | Meaning |
|---|---|
| estate | Everything that this Proximo can reach. |
| site | A place. It holds remotes: any number, of any product. |
| remote | One product that runs at one URL. It has a name in its site. |
| product | A kind of Proxmox software: `pve`, `pbs`, `pmg`, `pdm`. |

Inside a remote are the things of Proxmox, with the names of Proxmox: node, guest, storage, datastore.
`remote` is the word of Proxmox for a product that is reached at a URL with a token: PDM manages remotes (`/remotes/remote`), and PBS has them (`/config/remote`).
A PDM or a PBS that is a remote of Proximo can have remotes of its own. An answer names those where Proxmox names them, inside the block of the remote of Proximo.

The parts of Proximo itself:

| Name | Meaning |
|---|---|
| spine | The backbone of Proximo: the one path that each call goes down. It is `proximo/core/`. |
| engine | The heart of Proximo. It moves a call down the spine in three steps: resolve, govern, execute (`governance.py` holds `govern`). A plan is the first two steps. |
| gate | One question that the engine asks before a change. A gate decides nothing alone. |
| door | How a call arrives. |
| tool | What a caller can ask. There are six. |
| pillar | One of the six promises: PLAN, PROVE, UNDO, DIAGNOSE, CONSENT, CONTAIN. A pillar is a promise, not a place in the code. |
| derived | Said of an answer: Proximo made it from answers of Proxmox (section 5). |
| held | Said of a path that Proximo refuses, armed or not. `records/held.toml` lists each one with its reason. |
| taint | The mark on a session that read text from a guest or from an outside author. `records/taint.toml` lists the paths that give such text. The mark does nothing alone: the operator sets what it refuses (`PROXIMO_TAINT_*`). |
| lane | A way into a guest or onto a host that is off until the operator sets its switch: the guest agent, the container shell, the node shell, the download. |
| reach | What the lanes allow now: the switches that are on and the guests on each allowlist. A `reach_grant` row of the ledger records a change to it. |

The words "backbone" and "heart" tell what a part is to Proximo. They are not second names: the code says "spine" and "engine".

What keeps each pillar in the code:

| Pillar | What keeps it |
|---|---|
| PLAN | `planner.py`: `govern` with no `execute`, and the look at the target. |
| PROVE | The ledger: one row before the wire and one row after, and one row for each refusal. |
| UNDO | The engine reads the record before a change. `undo.py` puts it back with the write that Proxmox publishes. |
| DIAGNOSE | `diagnose.py`: a list of reads that Proxmox publishes. It is not on the path of a call. |
| CONSENT | A gate. The engine looks at the grant in `govern` and spends it in `execute`. |
| CONTAIN | A gate. |

The gates that the engine asks, in order: held, arm, contain, same user, forbid, taint, consent. Then, in `execute`: consent is spent, then rate.
A text of Proximo that names the gates names each of them. It does not say that a change goes through six.

## 2. The folders and files

The spine is the backbone of Proximo: the one path that each call goes down. `proximo/core/` is the spine.
A file is in `proximo/core/` only if it is on that path, or if it sends calls of Proxmox down that path.
The files of each folder are flat. A group of files gets no name of its own.

| Folder | Holds |
|---|---|
| `proximo/core/` | The spine. |
| `proximo/vendor/` | What Proxmox gives: the published map, the wire, and one folder for each product. |
| `proximo/doors/` | How a call arrives. A door decides nothing. |
| `proximo/operator/` | What the operator gives: the sites, the settings, the instructions and the runbooks. |
| `proximo/estate/` | What Proximo has seen of the estate. |
| `proximo/doctor/` | Proximo checks itself. |
| `proximo/errors.py`, `proximo/secret_file.py`, `proximo/echo.py` | Each folder uses them. They import only each other. `echo.py` holds what is said back: how Proximo shows a text it did not write. |

Undo and diagnose make no path of their own. Each one sends only calls that Proxmox publishes, through the engine.

The form that a product gives to the estate memory stays in the folder of that product (`vendor/pve/memory.py`).
A product package then drops one folder, and no other file.

The rules of an import. `tests/repository/test_the_rules_of_an_import_hold.py` holds them: it reads each import of each file, the ones inside a function too.

- `errors.py`, `secret_file.py` and `echo.py` import only each other.
- `proximo/vendor/` imports the top files and `proximo/vendor/`.
- A product folder (`vendor/pve/`, `vendor/pbs/`, `vendor/pmg/`, `vendor/pdm/`) gives its form to the estate memory, so it also imports `proximo/core/` and `proximo/estate/`. No file imports a product folder by its name: `estate/memory.py` loads the folders that are installed.
- `proximo/operator/` imports the top files, `proximo/vendor/` and `proximo/core/`. A runbook names paths, and the spine says which ones it calls.
- `proximo/core/` and `proximo/estate/` import the folders above and each other. They do not import `proximo/doors/` or `proximo/doctor/`.
- `proximo/doctor/` imports each folder but `proximo/doors/`.
- A door imports each folder. A door does not talk to Proxmox: the spine does. Of `vendor/wire.py` a door names only the words of a vendor's error and the types.
- No loop of imports: no file reaches itself through the files that it imports. The engine imports the files under it. A file under the engine does not import the engine: the engine gives it `execute`.
- An import under `if TYPE_CHECKING:` runs nothing, so it makes no loop. The rules of the folders still hold for it.

`tests/repository/test_the_rules_of_an_import_hold.py` can list an import that breaks a rule. The list is empty, and a new one fails the test.

The folders of the tests. A test lies in the folder of the part whose rule it holds:

| Folder | Holds the tests of |
|---|---|
| `tests/core/`, `tests/vendor/`, `tests/doors/`, `tests/operator/`, `tests/estate/`, `tests/doctor/` | The folder of `proximo/` with the same name. |
| `tests/repository/` | What is not in the package: the pages, the packaging, the scripts, the records and the release. |
| `tests/data/` | No test. What a test reads. |

## 3. The commands and the packages

| Command | Door |
|---|---|
| `proximo-mcp-stdio` | MCP on standard input and output |
| `proximo-mcp-http` | MCP on HTTP |
| `proximo-rest` | REST |
| `proximo-a2a` | A2A |
| `proximo-shell` | The shell door |
| `proximo` | The shell door, by its short name |

A command has the name of its door, and each door has one command.
The shell door has a short name also: `proximo`. It is the default door: it listens to nothing, it needs no extra, and it runs one command and ends.
The text of Proximo uses the full name, `proximo-shell`.
A command of a door that serves has no verbs. It serves, or it prints its help.
The verbs of an operator are verbs of the shell door: `proximo-shell doctor`, `proximo-shell mint pve`.
The verb for the ledger is `ledger`: `proximo-shell ledger verify`.
`python -m proximo` starts no door. Each door starts with its module: `python -m proximo.doors.mcp.stdio`.

A package for one product has the name of the product: `proximo-pve`, `proximo-pbs`, `proximo-pmg`, `proximo-pdm`.
Its commands have the same names, and its extras have the same names.
A product package holds one product: the rows of that product in the API map, and the folder of that product in `proximo/vendor/`.
The code of the core and of the doors is the same in each package.
One environment holds one package of Proximo, because each package puts the same files in the same place.
A door does not start when two packages are installed, and the doctor says which two.
A site that has two products installs `proximo-proxmox`.
Proxmox has four products. The products of an install are those whose folder is in the package.
A table of the sites file that names a product that is not installed is refused, and the refusal names the package to install.
A tool does not offer the argument `product` in a product package, because it has one possible value.
The instructions and the runbooks are the operator's. Proximo has no runbook of its own in its code.
A door serves the runbooks of the folder of the operator, and no other runbook.
Proximo has no file of a runbook in the repository. `docs/SETUP.md` has one short example.
A runbook is fixed text. It takes no arguments.
A runbook names its product. An install that does not hold that product does not serve that runbook.
"Prompt" is the word of MCP for a runbook, so only the MCP doors use it.
An install line that a door says names the package of the install.
A product package is built from the same tree by `scripts/build_product_packages.py`. No file of a product package is in the repository.
PyPI allows one publisher for one set of repository, workflow and environment. So each product package has its own environment: `pypi-pve`, `pypi-pbs`, `pypi-pmg`, `pypi-pdm`.
The package with all four products is `proximo-proxmox`.
PyPI refused the name `proximo` at the first release (2026-06-11, commit `28e128be`: "'proximo' is reserved").
PyPI refused it again on 2026-12-17: the form for a pending publisher said "This project name isn't allowed".
So the name of the package is final.
The install line of a door names the package and the extra: `pip install 'proximo-proxmox[mcp-stdio]'`.
With `uvx`, the line names the command also: `uvx --from 'proximo-proxmox[mcp-stdio]' proximo-mcp-stdio`.

An extra has the name of its door: `mcp-stdio`, `mcp-http`, `rest` and `a2a`. The shell door needs no extra.
An install with no extra needs only `httpx`.
The install lines of the documents name the package, the extra and the command.
They are the `uvx` line, the `pip install` line and the configuration of an MCP client.
The MCP registry starts a PyPI package by the command that has the name of the package, and it installs no extra.
No command has the name of the package. So the registry entry (`server.json`) names the container image.
The image starts `proximo-mcp-stdio`. The tag of the image in the entry is the version of the release.
`release-pypi.yml` installs with a pin of `mcp`, so it must install the extra `mcp-stdio`.
`pypi-smoke.yml` must install each extra alone, and its import line must name the modules of today.

## 4. The six tools and their arguments

| Tool | Arguments |
|---|---|
| `proximo_find` | `query`, `product`, `limit` |
| `proximo_plan` | `site`, `remote`, `method`, `path`, `args`, `fields` |
| `proximo_read` | `site`, `remote`, `path`, `args`, `fields`, `since`, `wait`, `diagnose` |
| `proximo_call` | `site`, `remote`, `method`, `path`, `args`, `confirm`, `wait` |
| `proximo_ledger_entries` | `limit`, `path`, `part`, `action`, `changes_only` |
| `proximo_ledger_verify` | `expected_head`, `archive` |

Rules for every tool:

- A tool does not offer an argument that has only one possible value. One site: no `site`. One remote: no `remote`. One product: no `product`.
- The caller does not say the product for plan, read and call. The remote has one.
- A value must have the JSON type that the tool publishes. Nothing is converted. `null` for an optional argument means "left out".
- An argument that the tool does not declare is refused.

What goes:

- `plane`. Use `product`.
- `target`. Use `site` and `remote`.
- `params` on read. It is an old second name for `args`.
- `path` on verify. It is a file, so the name is `archive`.
- `mutations_only`. Use `changes_only`.

## 5. The fields of an answer

| Name | Holds |
|---|---|
| `method` | The HTTP method. |
| `path` | The path that ran. |
| `published_path` | The form of the path in the API document of Proxmox. In a match of find, the path has not run. |
| `product` | The product of the remote. |
| `products` | In a find answer: the products that the answer holds. |
| `product: pve` | The line of a runbook after its title. |
| `permissions` | In a plan, and in the facts of a 403 that names no grant: the permission rule that Proxmox publishes for the call. |
| `derived` | `derived: false`: the answer is the bytes of Proxmox. `derived: true`: Proximo made the answer from answers of Proxmox. |

"Derived" is the one word for that. The word "composed" is not used for it.
The estate memory is derived: Proximo makes it from answers of Proxmox, and it can be made again.

## 6. A row of the ledger

| Name | Holds |
|---|---|
| `path` | In a row for a call: the path that ran. |
| `part` | In any other row: the part of Proximo. `door/rest`, `ledger`, `ticket`. |
| `method`, `published_path` | Fields of the row, not of `detail`. |
| `detail.product`, `detail.path`, `detail.door` | |
| `proposed.product`, `proposed.published_path`, `proposed.path` | The call that a consent is for. |
| `principal.door` | The door that the caller used, by the name of the door: `mcp-stdio`, `mcp-http`, `rest`, `a2a`, `shell`. A row with no caller name has `door` alone. A row that no door wrote (a script that imports the core) has no `door`. |
| `change` | True when the call can change something. |

These actions of a row had other names before. Each name here is final:

- `execute`, `refuse`, `error`, `task`, `undo_point`, `consent_spent`, `arm`, `disarm`, `diagnose`, `recall`, `reach_grant`.
- `door_start`, `door_end`, and `call_rejected` (the door is in `part`).
- `ledger_rotate`, `ledger_anchor`.

`caller_arrived` and `caller_refused` are in the rows of a release before 0.60.0 only.

A row that a ledger already holds is never changed. Proximo reads the old names in it.
`docs/ledger-format.md` gives the table of the old names for a reader of your own.

The files of the ledger keep the names that they have: `audit.log`, its key `audit.key`, and beside the
log `audit.log.mode` and `audit.log.lock`. A file name is not changed, because an install of an earlier
release keeps its ledger and its key: a key under a new name would be a new key, and the rows that the
old key signed would not verify. The settings have the names of today: `PROXIMO_LEDGER_LOG` names the
file, and `PROXIMO_LEDGER_KEY_PATH` names the key.

## 7. The configuration

`PROXIMO_SITES` names the sites file. Each table of it is one remote: `[sites.<site>.<remote>]`, with `product`.
No variable holds a field of a remote.

The variables of the ledger are `PROXIMO_LEDGER_*`. The variables of a network door have the name of the door: `PROXIMO_REST_*`, `PROXIMO_MCP_HTTP_*`, `PROXIMO_A2A_*`.
A variable that is set with an old name (`PROXIMO_AUDIT_*`, `PROXIMO_HTTP_*`) is refused. Proximo never ignores it.

A network door does not start without a token, on any host.
The `mcp` library is an extra, as for each other door.
