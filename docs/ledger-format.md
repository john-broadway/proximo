# The Proximo ledger: its format

Format version: **ledger: 1**. This page is enough to check a Proximo ledger without Proximo:
it says what a row is, how the chain is built, and what a check can and cannot tell you. The
checker that follows it, `scripts/verify_ledger.py`, is one file of standard-library Python.

## Where it lives

One file, append-only, JSON Lines: `~/.local/state/proximo/audit.log` unless
`PROXIMO_LEDGER_LOG` names another. Its key is `audit.key` beside it (32 random bytes, written as
hex with a trailing newline, mode `0600`) unless `PROXIMO_LEDGER_KEY_PATH` names another. Proximo
writes every row under an exclusive lock and `fsync`s it.

## A row

Each line is one JSON object. Its **body** is these fields:

| field | what it holds |
|---|---|
| `ts` | when the row was written, ISO 8601 UTC |
| `action` | what happened, e.g. `execute`, `refuse`, `consent_spent`, `ledger_rotate` |
| `path` | in a row about a call: the Proxmox API path that the call went to, e.g. `/nodes/pve1/qemu/101/snapshot`. Each control character (U+0000 to U+001F) becomes `?`. Text past 512 characters is cut and ends `…[truncated]` |
| `part` | in a row that is not about a call: the part of Proximo that the row is about, e.g. `door/mcp-stdio`, `door/rest`, `ledger`, `ticket`, `token`, `reach`, `memory`. Cleaned like `path` |
| `target` | only in a row from before `path` and `part`. It holds what `path` or `part` now holds. Such a row is not changed, because its hash covers the name. Read the value as a path when it starts with `/`, or with a product and a method and then `/` (`pve:POST /nodes/...`). Read any other value as a part |
| `method`, `published_path` | in a row about a call: the HTTP method, and the form of the path in the API document of Proxmox, e.g. `POST` and `/nodes/{node}/qemu/{vmid}/snapshot`. Cleaned like `path`. A `refuse` row for a path that Proxmox does not publish has no `published_path`, and its `detail.needs` is `path` |
| `change` | `true` when the call can change something |
| `outcome` | a short word: `ok`, `refused`, `rejected`, `error`, `submitted`, `accepted` (the vendor answered 2xx and its body could not be read), `incomplete`, `undo_point`, or `executing` (written before the wire, closed by a later row). The list is open; a checker must not reject a word it does not know |
| `detail` | an object; what the action recorded. A secret-named argument is a fingerprint, never raw |
| `site`, `remote` | the remote that the call ran on, as the sites file names it (on an `arm` and a `disarm` row: the remote that was armed or disarmed); cleaned like `path`. A row from before Proximo had sites has `remote` with no `site`, or neither. Such a row is not changed |
| `principal` | who asked, and through which door. `{id, via, door}` when the caller has a name; `door` is the door that the caller used, and it is absent when no door ran the call (a script that imports the core); `id` cleaned like `path`. `{door}` alone when a door ran the call and the caller has no name: read `id` with a default. Absent on a row from before 0.60.0 with no caller name, and on a row of a process that is not a door |

### The names in a row from before

A row that a ledger already holds is never changed: its hash covers each name in it. A ledger from
release 0.59.0 or before has rows with these names. Proximo reads them. A reader of your own must
read them also.

| In a row from before | Now |
|---|---|
| `target` | `path` or `part` (see the table above) |
| `target` that starts with `face/`: `face/stdio`, `face/http` | `part` with the name of the door: `door/mcp-stdio`, `door/rest` |
| `target` that starts with `memory `: `memory where` | `part` is `memory`; the verb is in `detail.verb` |
| `mutation` | `change` |
| `detail.governed_as`, e.g. `PUT /nodes/{node}/qemu/{vmid}/config` | `method` and `published_path` |
| `principal.face`, with the value `stdio`, `http` or `cli` | `principal.door`. An old row keeps its value. A row of today has the name of the door: `mcp-stdio`, `mcp-http`, `rest`, `a2a`, `shell` |
| `detail.plane`, `detail.called_path`, `detail.face` | `detail.product`, `detail.path`, `detail.door` |
| `proposed.plane`, `proposed.published`, `proposed.called` (a refused call that needs consent) | `proposed.product`, `proposed.published_path`, `proposed.path` |
| an action that starts with `core.`: `core.execute`, `core.refuse` | the same word with no `core.`: `execute`, `refuse` |
| `http_rejected`, `a2a_rejected`; `target` holds the name of the tool | `call_rejected`; the door is in `part`, and the tool is in `detail.tool` |
| `session_start`, `session_end` | `door_start`, `door_end` |
| `audit_rotate`, `audit_anchor` | `ledger_rotate`, `ledger_anchor` |

`proximo_ledger_entries` shows each row with the names of today. Its `action` and `part` filters take a
name of today, and each finds the rows of the two forms. An old name as a filter is refused, and the
refusal gives the name of today.

Three more fields are the **chain**, and are not part of the body:

| field | what it holds |
|---|---|
| `prev_hash` | the previous row's `entry_hash`; the first row's is `0000000000000000000000000000000000000000000000000000000000000000` |
| `entry_hash` | this row's hash, 64 lowercase hex characters |
| `alg` | `hmac-sha256` on a keyed row; absent on an unkeyed one |

Rows are separated by `\n` and nothing else. A JSON string may hold U+2028, U+2029 or U+0085
unescaped, and a lone `\r` is not a break either: split the file's bytes on `\n`, never with a
"split lines" helper or a text-mode reader that translates newlines. Proximo's own checks read
the file this way too. Blank lines are skipped, and so is surrounding whitespace (the `\r` of a
`\r\n` from a copy through Windows included). The hash covers the canonical body, not the bytes:
JSON whitespace added inside a row changes no content and is not a break.

A row the writer cannot have produced is a break at its line, never a crash: bytes that are not
UTF-8 (`row holds bytes that are not UTF-8`), and a number or nesting too large for a JSON reader
(`unparseable line`). An escaped lone surrogate (`\ud800`) is not a break: a vendor may send one,
and the writer writes it that way, the one character UTF-8 cannot hold.

## The chain

For each row, in file order:

1. **body** = the row without `prev_hash`, `entry_hash` and `alg`.
2. **canonical** = `json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`,
   then encoded as UTF-8. Before the encoding, each lone surrogate (a code point from U+D800 to
   U+DFFF) is written as its escape. The escape is `\u` and four lowercase hex digits, as
   `json.dumps` writes it with `ensure_ascii=True`. A body with no lone surrogate is exactly what `json.dumps` writes.
3. **entry_hash** = `HMAC-SHA256(key, prev_hash as ASCII || canonical)`, hex. An unkeyed log uses
   plain `SHA-256` of the same bytes.
4. `prev_hash` must equal the previous row's `entry_hash`.

**The `alg` field is a marker and is never trusted.** Whether a check is keyed is decided by
whether the checker holds the key: with a key, every row must carry `hmac-sha256`, and a row
without it is a downgrade and a break. Without a key, a keyed row is a break too (it cannot be
checked), never a pass.

## Seals and rotation

A `ledger_rotate` row whose `detail` has `"sealed": true` ends a log: any row after it is a break.
Proximo writes one when it moves aside an old log that is unkeyed, or mixed (keyed rows followed
by unkeyed ones). The old file keeps its name plus
`.unkeyed-<stamp>-<head8>`. The new log's first row is a `ledger_rotate`. Its `detail`
carries `prev_log` (the archive's file name), `prev_head` (its last `entry_hash`) and `prev_alg`.
That is the custody seam between the two files. A keyed log is never rotated.

## Rows a reader meets most

| `action` | `detail` holds |
|---|---|
| `execute` | a mutation's `executing` row: `args` (secrets fingerprinted), `consent_id`, `undo`, `intent`, `notes` (the plan notes whose condition the arguments met, as sentences) when any did, `risk_hint` (an advisory reading of a command) on a row that a release before 0.60.0 wrote, and `default_node` (the node that the field `default_node` of the remote, in the sites file, filled into `{node}`) when it did; it is closed by a later `execute` row carrying `params`, or by `error` if the wire failed. A read writes a `execute` row with `params` too |
| `refuse` | `reason`, `needs` (which gate), and that gate's own fields |
| `consent_spent` | `consent_id`, `grant: {inode, mtime_ns}`: one operator approval, used once |
| `undo_point` | the record read back before a change, so the change can be put back; `query` when the read needed a parameter that its path does not name |
| `recall` | an answer served from what Proximo already holds, not the vendor: a `since=` recall of a list, or a memory verb (`part: memory`, the verb in `detail.verb`; `learn` is reads, each its own `execute` row) with the caller's words capped (a long ask keeps a prefix, its length and a fingerprint) |
| `ledger_rotate` | see above |

## What a check tells you, and what it does not

A forward walk catches any row altered, inserted, removed or reordered **inside** the log, and a
row written after a seal. It cannot see a **cut tail**, a **forged row appended** at the end, or a
**whole file replaced**: each of those leaves a chain that is consistent with itself. Only the
head, `entry_hash` of the last row, copied somewhere this box cannot write and compared later,
catches them. Pin it off-box.

The key sits beside the log. Someone who can write the log as Proximo's own user can usually read
the key too, and could rewrite the chain from any point forward. So the key is a marginal
hardening; the off-box head is the strong guarantee. Use both. The ledger is tamper-evident, not
tamper-proof.

## Checking a ledger without Proximo

The checker is `scripts/verify_ledger.py` in Proximo's source repository (it is not in the
installed package; copy the one file). It reads the whole log into memory, as Proximo's own check
does.

```sh
python3 scripts/verify_ledger.py audit.log --key audit.key --expected-head <the head you pinned>
```

- exit `0`, prints `ok <rows> <head>`: the chain holds (and ends at the pinned head, if given);
- exit `1`, prints `broken at line <n>: <reason>` or `broken: <reason>`: the first break, with
  the same reason Proximo's own check gives;
- exit `2`, prints `refused: <why>` on stderr: the check could not run. A missing or unreadable
  file refuses. So does a key that is not hex or is under 32 bytes, and an empty `--key` (an unset
  variable). **A log with no rows** also refuses: an empty ledger proves nothing. A pin is read in
  either case.

Omit `--key` only for an unkeyed archive. The script checks a single-algorithm log; a sealed
archive that mixes keyed and unkeyed rows needs `proximo.core.ledger.verify_chain`. Its test suite
holds it to the core: every planted break is judged by both, and they must agree to the line.
