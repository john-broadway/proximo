# Known issues

Staging ground for verified defects, in GitHub-issue form. File upstream on John's go.

---

## Two homes for `PROXIMO_*`: the file and the client's `env` block

> **RESOLVED.** Every door (`proximo` over stdio, `proximo-core`, `proximo-http`,
> `proximo-mcp-http`, `proximo-a2a`) sources `~/.config/proximo/proximo.env` (or the file
> `PROXIMO_ENV_FILE` names) before its first env read, under one contract: only `PROXIMO_*`
> keys; only keys the process environment does NOT already hold; a key present in both stores
> with a different value is named as SHADOWED on stderr at start (the key, never the value).
> The 0.44 commands sourced the file and the first core doors did not; the default-command
> swap of 2026-10-17 closed that, and the cut of 2026-10-18 removed the 0.44 path.

**What it was.** `SETUP.md` documents two homes for the same variables: the env file, and
the inline `"env": {…}` block in an MCP client's `mcpServers` config. For a stdio
deployment the server's environment came only from the inline block, so a flag set in the
file silently did nothing. For a security flag like `PROXIMO_ENABLE_EXEC` (it gates near-root
exec on the host) that was worse than cosmetic, and for `PROXIMO_CONSENT_DIR` it failed in
the dangerous direction: an operator who believed the consent gate stood ran without it.

**The honest limit that remains.** The merge is by individual key, not by plane. Removing a
plane's base URL and token from the environment you actually run with does not clear that
plane if the file still carries it; the file's copy fills the gap, by design. Decommission a
plane in both stores.

---

## The arena's held lines move only by a release

`docs/arena.md` lists 20 published mutations refused on purpose, each with a sentence (login
tickets, the node's `execute`, the cluster join). Opening one is a line moved in
`records/tiers.toml`, rebuilt and shipped; there is no switch. That is the design, recorded
here because it reads like a gap when a plan answers `needs: "held"`.

---

## A lone surrogate from the vendor cannot ride an MCP frame

A vendor may send a lone surrogate (a character from U+D800 to U+DFFF with no partner;
`"a\ud800b"` is valid JSON). The shell, REST and A2A doors return it, the same value, with the
character written as its escape (unless the answer also holds NaN or an infinity, which no door
writes: see below). The MCP protocol's library cannot write one in a frame, in
the text block or the structured copy, and every tool declares an output schema, so the
structured copy cannot be left out. Over MCP (stdio and HTTP alike) such an answer is refused
with Proximo's own sentence, which says the vendor's answer holds text the library cannot
write and that the shell, REST and A2A doors return it; nothing of the value is changed or
dropped quietly, and the door goes on. When the answer is a confirmed call's, the call has
run, and the sentence says so first, with the call's `intent` and its undo capture, and
whether its outcome row is in the ledger (when it could not be written, in the words REST
uses: `outcome not recorded`), so the change is not sent again.

---

## A captured lone surrogate cannot be written back

An undo writes the captured record back as a form body, which is UTF-8 and has no bytes for a
lone surrogate. When a captured value holds one, the undo's plan says the capture cannot be
written back, with the names of the fields, and is not allowed; a confirmed undo is refused
with the same sentence before the write is sent or recorded. The read of the record as it is
now, which the plan needs, is receipted like any read. Restore such a field by hand.

---

## NaN and infinities are not JSON numbers

JSON has no NaN and no infinity, but Python's JSON reader takes the bare tokens `NaN`,
`Infinity` and `-Infinity`, and reads a number past the range of a double (`1e400`) as an
infinity. On the wire today: a REST body, an MCP request and an A2A request or
`application/json` part holding one are read without complaint, and a vendor's answer holding
one is read the same way. Proximo does the same thing with it on every door:

- **In a caller's argument**, it is refused before anything is planned, recorded or sent, with
  one sentence naming the argument ("holds NaN or an infinity, a number JSON cannot write").
  The shell sends every `k=v` value as text, so it never holds one.
- **In a vendor's answer**, no door writes the answer: writing `null` or any other number in
  its place would not be the vendor's value. Every door says so instead, with the same
  sentence. When the answer is a confirmed call's, the call has run, and the sentence says so
  first, with whether its outcome is in the ledger, so the change is not sent again.
- **PVE and PMG spell such a number `inf`, `-inf` or `nan`.** Their writer (Perl's JSON::XS)
  puts the bare word where the number goes, as in `{"data":{"v":inf}}`, which is not JSON.
  Such an answer is read: the three words are taken only where a value may stand, never inside
  a string, and no other spelling (`Inf`, `NAN`, `infinity`, `+inf`, `-nan`) is accepted. The
  door says what it says for any such number, and hands the caller the vendor's body text,
  as the vendor sent it, as the fact `text` beside the sentence: nothing is rewritten but a
  registered secret and a URL's password, which are withheld, and no other value is put in a number's place. When that answer holds a value Proximo
  withholds, or repeats a key in one object (the reader keeps the last value, the text holds
  both), `text` is null and the sentence says the text is not shown, and why. On a read, the facts
  are `ran` (true) and `text`, under the same word as for a call that ran. PBS and PDM write
  `null` for such a number, which is the vendor's value and is handed as it is.
- **In the read taken before a write**, such a number cannot go into the undo record the write
  needs first, so the write is not sent: the door says so, at its key path, before anything is
  spent. Where consent is enforced the approval is not spent, and the same grant runs the call
  once the record reads back whole.

A vendor's integer is read exactly, at any size, and every door writes it so (A2A in its
`application/json` part). A number with a fraction or an exponent that has more digits than a
double holds (more than about 17 significant digits) is read as the nearest double, on every
door alike.

---

## SIGTERM ends the stdio door within 6 seconds

On SIGTERM the stdio door (`proximo`) takes no new call, gives the calls already running up to
3 seconds (`SIGTERM_CALLS_SECONDS`) to finish and write their outcome rows, writes its
`session_end` row (the last row it writes: no row of its own calls is written after it, while a
writer outside the door in the same process goes on), gives its output filter
up to 3 seconds (`SIGTERM_DRAIN_SECONDS`) to hand on what it still holds, then exits 143. The
whole is bounded from the first SIGTERM: the door ends within 6 seconds whatever blocks it, a
client that holds its end open and reads nothing, or another process holding the ledger's lock.
A second SIGTERM ends it at once, still writing `session_end` first. What is lost:

- the outcome row of a call still running when the 3 seconds for calls are over, or when a
  second SIGTERM comes (its `executing` row is on the chain, as for a process that dies);
- `session_end` itself, when another process holds the ledger's lock until the end;
- a frame the MCP library was still writing when the signal came (no public name lets the door
  wait for it), and the rest of any frame the client has not read in time: such a frame is cut
  where it stands.

---

## A 2xx answer Proximo cannot read is not handed back

When the vendor answers 2xx with a body Proximo cannot read (nested past Python's JSON reader,
not JSON, empty where JSON was due, or cut short after the status), Proximo does not clip it or
make up an answer in its place: the answer is lost, and only why it could not be read is said. For
a confirmed call the door says the call ran (`ran_answer_unwritable`), and the outcome row says
`accepted` with the vendor's status, so the change is not sent again; read the target to see what
it holds now. An `undo` of a judged create answered so is the DELETE at the path it made, as for a
create answered whole. A task the vendor started is not followed, since its id was in the body: find it in
the vendor's task log. For a read, every door says the vendor answered and its answer could not be
read. Where Python's JSON reader stops depends on the Python version: about 10,000 levels on 3.13,
the version measured; no version reads an answer nested without limit.

---

## A call sent with no status back is not settled for you

When a confirmed call's request was sent and no status came back, Proximo cannot know whether the
vendor took it, and does not try: it says so (`ran_unknown`). Read the target to see its state;
Proximo does not read it for you, since that read could itself go unanswered. Nothing in the
ledger settles the call afterwards: `proximo doctor` counts it under `not_known` and lists it
under `not_known_calls` (its intent, address and target) for as long as its rows are in the
ledger. It is not counted in flight: it ended, and only whether the vendor took it is not known.
When its error row could not be written, the sentence says so, and doctor shows the call in
flight instead: its plan row is on the chain with no outcome after it.

---

## A door's log says that a call failed, never what it said

A door's own log (stderr: a stdio client's log of the server, a network door's journal) says that a
tool call failed, which tool, and the type of what stopped it, with the place it was raised when it
is a fault; it never holds the error's text, an argument, the vendor's words or an exception's
message, which reach only the caller and the ledger. This is held on every record from the MCP and
A2A libraries, from httpx and httpcore, and on the network doors' access log, at any log level: a
value in such a record is withheld unless it is a number or the name of a tool served here, so an
access line keeps its status and not its client address, method, path, query or HTTP version. A line one of those libraries builds whole,
with no separate values, keeps its words only below a warning and only when it is plain words;
otherwise the log says that text was withheld and where it was logged. A line any other library
writes is that library's own: the web server's error log writes a traceback whole when a request is
cut off mid-body on the REST door (no caller's or vendor's text was found in one). Not held: a line
a library builds whole from plain words and a path below a warning, which no library used here
writes today.

---

## A URL's password in the vendor's text: the forms still shown

Where Proximo withholds a URL's password in the vendor's words (the reason for an error status, a
task's exit text, the vendor's text a ledger row keeps, the text beside a number JSON cannot write),
it withholds it written with a scheme of any case (`scheme://user:password@host`, JSON-escaped, or
percent-encoded), a colon or `@` written `%3A` or `%40`, or JSON-escaped as `\u003a` (either case),
`\x3a`, `\u0040` or `\x40`, a backslash before the colon (`user\:password`), a plain `@` in the user
(an email address, `https://alice@example.com:password@host`), IPv6 hosts, and a password holding `/`,
`?`, `#`, `"`, `'` or `@`. A registered secret (a token read by path) is withheld as written and as
a JSON body spells it (`\/`, `\"`, `\\`, `\uXXXX` for any character or for every one, either case of
the hex). Still shown:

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
  password runs to the LAST `@` of the run, and `&` cannot end it, since a raw `&` is legal in userinfo
  (`https://u:pa&ss@h` is withheld whole). Ending at `&` would show the rest of such a password.
- A password holding both a `@` and a `/`, `?`, `#` or `"`: it ends at the first `@`, so what follows
  that `@` is shown. A password that begins with up to five digits and then a `/`, `?`, `#`, a quote
  reads as a port and is shown.
- A password holding an encoded slash (`%2F`) and an encoded `@` (`%40`) and no plain `@`.
- **Fullwidth lookalikes** (`：` for `:`, `＠` for `@`) are not URL syntax and are not
  withheld.
- Other spellings: a slash written `\u002f` or `\x2f`, a scheme separator written with `\u` escapes,
  a doubly encoded delimiter (`%253A`, `%2540`), an HTML entity (`&#64;`), a user holding a
  backslash that is no escape of the above, and a JSON string inside a JSON string (`\\/`).
- **A registered secret** written with only some of its characters as `\uXXXX` escapes (other than
  a slash), written percent-encoded, base64 or in any other encoding, or split across two fields.

---

## A create's read-back that fails for any other reason than the credential is still read as absence

Before a judged create (a line in `undo.toml`), Proximo reads the path it will make. A failed read
is taken as "not there yet", and the create is sent: PVE and PMG answer a missing record with HTTP
500, not 404, so no status can be told apart. A read the vendor refused the credential (401, 403, or
a refused ticket login) is NOT taken so: the create is refused before it is sent, and a plan says
`exists: null` (not known). Still read as absence: a timeout, a dropped connection, and any other
status. The capture it writes is restored only when the ledger shows this create landed.

**A write-only token is refused on a create.** A token that may create at a path but may not read it
(a write-only ACL) gets a 403 on that read-back, so a judged create is refused before it is sent,
though the create itself would have been allowed. Give the token a read on the path, or make the
create through a credential that has one.

---

## A plan's `allowed: true` does not say the credential is good

`allowed` is the governance verdict (tier, arm, consent); it is judged before anything is read and
knows nothing of the credential. The plan's own read of the target is the one place it meets the
vendor: when the vendor refuses the credential there (401, 403, a refused PMG ticket login), the
plan says so in `current.why`, in words, and `allowed` stays as it was. A plan that reads nothing (a
template path, a read that needs a parameter it was not given, no credential on the box) has not
checked the credential at all, and says only that it did not read.
