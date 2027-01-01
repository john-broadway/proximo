# records/

What Proximo knows about every path Proxmox publishes. Nothing here ships in the package: `scripts/build_proximo_json.py` joins it into `src/proximo/vendor/proximo.json.gz`, the one file the engine reads, and refuses the build on any line that would do nothing. `tests/vendor/test_what_ships_is_what_the_records_build.py` holds the shipped file to what this directory builds.

| File | What it is | Written by |
|---|---|---|
| `vendor.json.gz` | every `(product, method, path)` the official api-viewer publishes, with its parameters, its description, and the derived `access`, `gate` and `excluded` columns | `scripts/build_governance_table.py --fetch` (generated, never hand-edited) |
| `held.toml` | the paths held on purpose | a human, by name |
| `taint.toml` | the reads whose answer carries guest- or outsider-written bytes | a human, by name |
| `secrets.toml` | the fields withheld from an answer and the arguments fingerprinted in the ledger | a human, by name |
| `undo.toml` | the POSTs that create the record their path names, and the rollbacks that take a safety snapshot first | a human, by name |
| `shell.toml` | the shell lane's paths (Proxmox publishes no REST call for `pct exec`), each command's snapshot net | a human, by name |
| `diagnose.toml` | DIAGNOSE's battery: each subject's probes, the fields kept, the advisory flags and their sentences | a human, by name |
| `vocab.toml` | find's synonyms, each quoting the vendor's own use of the word | a human, by name |
| `notes.toml` | what a plan says when a call's arguments meet a condition (a restore without `unique` keeps the archive's identity), or for every call to the path; advice, never a verdict | a human, by name |

## The columns the build computes

The authored columns are `held`, `untrusted`, `channel`, `secret`, `arg_secrets`, `creates`, `net`, `notes` and `arg_public`. Beside them, the build derives what the engine would otherwise have to ask of a path. It does this once, and writes these columns on the row:

- `lane`: the opt-in lane a gated row is served on (agent, shell, node or download).
- `twin`: the GET at the same path (UNDO's capture and the plan's current).
- `state` and `expect`: the parent's `/current` a power action is read through, and the status it aims at.
- `task_status`: where the product reports a task the mutation submits.
- `secret`, merged with the read twin's.

The engine asks the row, never "which command is this?". The build refuses a column the table cannot honour. Examples are a net on a path the door does not serve, and a task path the product does not publish.

## The vendor's trees

| Product | Source | Fetched |
|---|---|---|
| pve | https://pve.proxmox.com/pve-docs/api-viewer/apidoc.js | 2026-09-19 (Last-Modified 2026-09-18); re-fetched 2026-10-19, byte-identical |
| pbs | https://pbs.proxmox.com/docs/api-viewer/apidoc.js | 2026-09-19; re-fetched 2026-10-19, byte-identical |
| pmg | https://pmg.proxmox.com/pmg-docs/api-viewer/apidoc.js | 2026-09-19; re-fetched 2026-10-19, byte-identical |
| pdm | https://pdm.proxmox.com/docs/api-viewer/apidoc.js | 2026-09-19; re-fetched 2026-10-19, byte-identical |

The published trees track the current release; a live host of an older version has fewer operations. When the products move:

1. Re-fetch (`scripts/build_governance_table.py --fetch`).
2. Rebuild (`scripts/build_proximo_json.py`).
3. Move the pinned counts in `tests/core/test_the_engine_refuses_before_the_wire.py`.
4. Commit the diff. Then this table dates the record, not memory.
