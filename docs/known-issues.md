# Known issues

This page lists what is broken or odd in this release, and each limit that is there by design.
Each entry says what Proximo does, and what you do.

---

## Two homes for `PROXIMO_*`: the file and the client's `env` block

> **RESOLVED.** Every door (`proximo-mcp-stdio`, `proximo-shell`, `proximo-rest`,
> `proximo-mcp-http`, `proximo-a2a`) sources `~/.config/proximo/proximo.env` (or the file
> `PROXIMO_ENV_FILE` names) before its first env read, under one contract:
>
> - It takes only `PROXIMO_*` keys.
> - It takes only keys the process environment does NOT already hold.
> - At start, it names on stderr, as hidden, a key that both stores hold with a different value
>   (the key, never the value).
>
> The 0.44 commands sourced the file and the first core doors did not. The default-command
> swap of 2026-10-17 closed that, and the cut of 2026-10-18 removed the 0.44 path.

**What it was.** `SETUP.md` documents two homes for the same variables: the env file, and
the inline `"env": {…}` block in an MCP client's `mcpServers` config. For a stdio
deployment the server's environment came only from the inline block, so a flag set in the
file silently did nothing. For a security flag like `PROXIMO_ENABLE_EXEC` (it gates near-root
exec on the host) that was worse than cosmetic. For `PROXIMO_CONSENT_DIR` it failed in
the dangerous direction: an operator who believed the consent gate stood ran without it.

**The honest limit that remains.** The merge is by individual key, not by remote. You can
remove a setting, such as `PROXIMO_ENABLE_EXEC`, from the environment that you run with. That does
not turn the setting off if the file still has it: the copy of the file fills the gap, by design.
Remove a setting from both stores. A remote is not a setting of either store: it is a table
of the sites file.

---

## The arena's held lines move only by a release

`docs/arena.md` lists 21 published calls refused on purpose, each with a sentence (login
tickets, the node's `execute`, the cluster join). Opening one is a line removed from
`records/held.toml`, rebuilt and shipped; there is no switch. That is the design, recorded
here because it reads like a gap when a plan answers `needs: "held"`.

---

## A lone surrogate from the vendor cannot ride an MCP frame

A vendor may send a lone surrogate (a character from U+D800 to U+DFFF with no partner;
`"a\ud800b"` is valid JSON). The shell, REST and A2A doors return the same value, with the
character written as its escape. The exception is an answer that also holds NaN or an infinity,
which no door writes: see below. The MCP protocol's library cannot write one in a frame, in
the text block or the structured copy. Every tool declares an output schema, so the
structured copy cannot be left out.

Over MCP (stdio and HTTP alike) the door refuses such an answer with Proximo's own sentence. The
sentence says that the vendor's answer holds text the library cannot write. It also says that the
shell, REST and A2A doors return it. Nothing of the value is changed or dropped quietly, and the
door goes on.

When the answer is a confirmed call's, the call has run, and the sentence says so first. It gives
the call's `intent` and its undo capture, and says whether the outcome row is in the ledger. When
that row could not be written, it uses the words of REST: `outcome not recorded`. So the change is
not sent again.

---

## A captured lone surrogate cannot be written back

An undo writes the captured record back as a form body, which is UTF-8 and has no bytes for a
lone surrogate. When a captured value holds one, the undo's plan says the capture cannot be
written back, with the names of the fields. The plan is not allowed. Proximo refuses a confirmed
undo with the same sentence before it sends or records the write. The read of the record as it is
now, which the plan needs, is receipted like any read. Restore such a field by hand.

---

## NaN and infinities are not JSON numbers

JSON has no NaN and no infinity, but Python's JSON reader takes the bare tokens `NaN`,
`Infinity` and `-Infinity`. It also reads a number past the range of a double (`1e400`) as an
infinity. On the wire today, a REST body, an MCP request and an A2A request or
`application/json` part holding one are read without complaint. A vendor's answer holding
one is read the same way. Proximo does the same thing with it on every door:

- **In a caller's argument**, Proximo refuses it before it plans, records or sends anything. One
  sentence names the argument ("holds NaN or an infinity, a number JSON cannot write").
  The shell sends every `k=v` value as text, so it never holds one.
- **In a vendor's answer**, no door writes the answer: writing `null` or any other number in
  its place would not be the vendor's value. Every door says so instead, with the same
  sentence. When the answer is a confirmed call's, the call has run, and the sentence says so
  first. It also says whether the outcome is in the ledger, so the change is not sent again.
- **PVE and PMG spell such a number `inf`, `-inf` or `nan`.** Their writer (Perl's JSON::XS)
  puts the bare word where the number goes, as in `{"data":{"v":inf}}`, which is not JSON.
  Such an answer is read: the three words are taken only where a value may stand, never inside
  a string. No other spelling (`Inf`, `NAN`, `infinity`, `+inf`, `-nan`) is accepted. The
  door says what it says for any such number. It also hands the caller the vendor's body text,
  as the vendor sent it, as the fact `text` beside the sentence. Nothing is rewritten but a
  registered secret and a URL's password, which are withheld. No other value is put in a
  number's place. In two cases `text` is null, and the sentence says the text is not shown, and
  why. In the first, the answer holds a value Proximo withholds. In the second, it repeats a key in
  one object (the reader keeps the last value, the text holds both). On a read, the facts
  are `ran` (true) and `text`, under the same word as for a call that ran. PBS and PDM write
  `null` for such a number, which is the vendor's value and is handed as it is.
- **In the read taken before a write**, such a number cannot go into the undo record the write
  needs first. So the write is not sent: the door says so, at its key path, before anything is
  spent. Where consent is enforced the approval is not spent, and the same grant runs the call
  once the record reads back whole.

A vendor's integer is read exactly, at any size, and every door writes it so (A2A in its
`application/json` part). A number with a fraction or an exponent can have more digits than a
double holds (more than about 17 significant digits). Every door alike reads such a number as the
nearest double.

---

## SIGTERM ends the stdio door within 6 seconds

On SIGTERM the stdio door (`proximo-mcp-stdio`) does this:

1. It takes no new call.
2. It gives the calls already running up to 3 seconds (`SIGTERM_CALLS_SECONDS`) to finish and
   write their outcome rows.
3. It writes its `door_end` row, the last row it writes. No row of its own calls is written after
   it, while a writer outside the door in the same process goes on.
4. It gives its output filter up to 3 seconds (`SIGTERM_DRAIN_SECONDS`) to hand on what it still
   holds, then exits 143.

The whole is bounded from the first SIGTERM: the door ends within 6 seconds whatever blocks it. The
block can be a client that holds its end open and reads nothing, or another process holding the
ledger's lock. A second SIGTERM ends it at once, still writing `door_end` first. What is lost:

- The outcome row of a call still running when the 3 seconds for calls are over, or when a
  second SIGTERM comes. Its `executing` row is on the chain, as for a process that dies.
- `door_end` itself, when another process holds the ledger's lock until the end.
- A frame the MCP library was still writing when the signal came. No public name lets the door
  wait for it, and the frame is cut where it stands.
- The rest of any frame the client has not read in time. That frame also is cut where it stands.

---

## A 2xx answer Proximo cannot read is not handed back

The vendor can answer 2xx with a body Proximo cannot read: nested past Python's JSON reader,
not JSON, empty where JSON was due, or cut short after the status. Proximo does not clip it or
make up an answer in its place: the answer is lost, and only why it could not be read is said.

For a confirmed call the door says the call ran (`ran_answer_unwritable`). The outcome row says
`accepted` with the vendor's status, so the change is not sent again. Read the record that the call
changes to see what it holds now. An `undo` of a judged create answered so is the DELETE at the path
it made, as for a create answered whole. A task the vendor started is not followed, since its id was
in the body: find it in the vendor's task log.

For a read, every door says the vendor answered and its answer could not be
read. Where Python's JSON reader stops depends on the Python version: about 10,000 levels on 3.13,
the version measured; no version reads an answer nested without limit.

---

## A call sent with no status back is not settled for you

When a confirmed call's request was sent and no status came back, Proximo cannot know whether the
vendor took it, and does not try: it says so (`ran_unknown`). Read the record that the call changes
to see its state. Proximo does not read it for you, since that read could itself go unanswered.
Nothing in the ledger settles the call afterwards. `proximo-shell doctor` counts it under
`not_known` and lists it under `not_known_calls` (its intent, published path and path). It does so
for as long as the rows of the call are in the ledger. The call is not counted in flight: it ended,
and only whether the vendor took it is not known.
When its error row could not be written, the sentence says so, and doctor shows the call in
flight instead: its plan row is on the chain with no outcome after it.

---

## A door's log says that a call failed, never what it said

A door's own log is stderr: a stdio client's log of the server, or a network door's journal. It says
that a tool call failed, which tool, and the type of what stopped it. When that is a fault, it also
gives the place it was raised. It never holds the error's text, an argument, the vendor's words or
an exception's message. Those reach only the caller and the ledger.

This is held at any log level on every record from the MCP and A2A libraries, and from httpx and
httpcore. It is also held on the network doors' access log. A value in such a record is withheld
unless it is a number or the name of a tool served here. So an access line keeps its status and not
its client address, method, path, query or HTTP version. One of those libraries can build a line
whole, with no separate values. Such a line keeps its words only below a warning and only when it is
plain words. Otherwise the log says that text was withheld and where it was logged.

A line any other library writes is that library's own. The web server's error log writes a traceback
whole when a request is cut off mid-body on the REST door. No caller's or vendor's text was found in
one. Not held: a line a library builds whole from plain words and a path below a warning, which no
library used here writes today.

---

## A URL's password in the vendor's text: the forms still shown

Proximo withholds a URL's password in these words of the vendor:

- the reason for an error status;
- a task's exit text;
- the vendor's text a ledger row keeps;
- the text beside a number JSON cannot write.

There, it withholds a password in a URL of each of these forms:

- a scheme of any case (`scheme://user:password@host`, JSON-escaped, or percent-encoded);
- a colon or `@` written `%3A` or `%40`, or JSON-escaped as `\u003a` (either case), `\x3a`,
  `\u0040` or `\x40`;
- a backslash before the colon (`user\:password`);
- a plain `@` in the user (an email address, `https://alice@example.com:password@host`);
- an IPv6 host;
- a password holding `/`, `?`, `#`, `"`, `'` or `@`.

A registered secret (a token read by path) is withheld as written and as a JSON body spells it.
Those spellings are `\/`, `\"`, `\\`, and `\uXXXX` for any character or for every one, either case of
the hex. Still shown:

- **A URL with no scheme and a bare host name** (`user:password@host.example`): nothing tells it
  from a mail address in `from:alice@example.com`. A no-scheme URL is withheld only when its host is
  an IPv4 address, a bracketed IPv6 address or `host:port`.
- A password holding a space, a backslash or `<` or `>` (none can stand in a URL). A password
  holding a JSON escape is shown whole (`pa\u003ass`, `p\u00e4ss`) or, when the escape is `\u0040`
  or `\x40`, withheld only up to it: the escape reads as the `@` that ends the password.
- A password holding a raw `/`, `?`, `#` or `"` and ending at an `@` written `%40`, `\u0040` or
  `\x40`: only a plain `@` ends it, so it is shown.
- **Over-withheld, by design:** a plain `@` in the user is read as an email address, so a
  scp-like `git+ssh://git@host:org/repo@ref` loses `org/repo` (shown as `<redacted>`).
- **Over-withheld, by design:** a URL whose password is followed by more text before a later `@` in the same
  authority run (`https://u:password@h.example&x=y@z`) loses the host too (`https://u:<redacted>@z`): the
  password runs to the LAST `@` of the run. An `&` cannot end it, since a raw `&` is legal in userinfo
  (`https://u:pa&ss@h` is withheld whole). Ending at `&` would show the rest of such a password.
- A password holding both a `@` and a `/`, `?`, `#` or `"`: it ends at the first `@`, so what follows
  that `@` is shown. A password that begins with up to five digits and then a `/`, `?`, `#`, a quote
  reads as a port and is shown.
- A password holding an encoded slash (`%2F`) and an encoded `@` (`%40`) and no plain `@`.
- **Fullwidth lookalikes** (`：` for `:`, `＠` for `@`) are not URL syntax and are not
  withheld.
- Other spellings:
  - a slash written `\u002f` or `\x2f`;
  - a scheme separator written with `\u` escapes;
  - a doubly encoded delimiter (`%253A`, `%2540`);
  - an HTML entity (`&#64;`);
  - a user holding a backslash that is no escape of the above;
  - a JSON string inside a JSON string (`\\/`).
- **A registered secret** in one of these forms:
  - only some of its characters written as `\uXXXX` escapes (other than a slash);
  - written percent-encoded, base64 or in any other encoding;
  - split across two fields.

---

## A create's read-back that fails for any other reason than the credential is still read as absence

Before a judged create (a line in `undo.toml`), Proximo reads the path it will make. A failed read
is taken as "not there yet", and the create is sent: PVE and PMG answer a missing record with HTTP
500, not 404, so no status can be told apart. A read the vendor refused the credential (401, 403, or
a refused ticket login) is NOT taken so: the create is refused before it is sent, and a plan says
`exists: null` (not known). Still read as absence: a timeout, a dropped connection, and any other
status. The capture it writes is restored only when the ledger shows this create landed.

**A write-only token is refused on a create.** A token that may create at a path but may not read it
(a write-only ACL) gets a 403 on that read-back. So a judged create is refused before it is sent,
though the create itself would have been allowed. Give the token a read on the path, or make the
create through a credential that has one.

---

## A plan's `allowed: true` does not say the credential is good

`allowed` is the governance verdict (held, arm, consent); it is judged before anything is read and
knows nothing of the credential. The plan's own read of the record is the one place it meets the
vendor. When the vendor refuses the credential there (401, 403, a refused PMG ticket login), the
plan says so in `current.why`, in words. `allowed` stays as it was.

A plan can read nothing: a template path, a read that needs a parameter it was not given, or no
credential on the box. Such a plan has not checked the credential at all, and says only that it did
not read.

---

## What `undo` cannot put back, and says so

`undo` writes back each value that the record had. Three cases where it cannot, found with the sweep of the
lab for 0.60.0:

- **A name that the change adds.** Where the write of Proxmox publishes no delete list, `undo` cannot take
  away a name that the record did not have (a description on a snapshot that had none). The answer of the
  change says so in `undo.cannot_remove`, with each name that the change gives and the record did not have.
  A name can be a flag of the write that never goes into the record (`append`, `handle`, a confirming
  `password`): the table does not say which name is a flag, so the sentence says "if".
- **A record that reads in one shape and is written in another.** A role of PVE reads as a map of its
  privileges and is written as one list, `privs`. `undo` of a change of a role writes nothing, and says why
  for each key. The before-state is on the receipt.
- **A digest beside a list.** Where a read of PBS or PDM answers a list, Proximo does not keep the digest
  that comes beside it. A later write of such a record goes with no digest. No write fails for it.

## A plan is not held against the state of the cluster

Where Proxmox publishes a digest on a write, the change reads the record again and sends the digest of that
read, so a record that changed after the plan is refused by Proxmox. State that is not in the record has no
digest: a quorum that changes, or a migration that does not change the config of the guest. Nothing holds a
plan against it.

## A rollback of a container through PDM needs the node to settle the storage

PDM shows the storage of a remote only by node. The plan of a rollback of a container that does not give
`node` says "storage not settled (unknown)" and takes the safety snapshot. With `node`, the plan settles the
storage.
