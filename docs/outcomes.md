# The outcome of a call

This page says what each door gives when a call does not end with a plain answer:

- the call ran, and no door can write its answer;
- the request went out, and no status came back;
- Proxmox answered with an error status.

The setup steps are in [SETUP.md](SETUP.md). The exit codes of the shell door are there also.

## When a call ran and its answer cannot be written

A confirmed call can run and still leave an answer no door can write:

- a vendor's NaN or infinity;
- a lone surrogate on an MCP frame;
- an answer nested deeper than a library reads;
- anything else that fails while the answer is written.

Or the vendor answers 2xx, its word that it took the call, with a body Proximo cannot read. That
body is nested past Python's JSON reader (about 10,000 levels on Python 3.13), not JSON, empty, or
cut short after the status. The outcome row then says `accepted`, with the vendor's status and why
its answer could not be read. The door then says in one sentence that the call ran, with its
`intent` and undo capture. It also says whether the outcome is in the ledger, so the change is not
sent again. A program reads the same facts without parsing the sentence, under one word,
`ran_answer_unwritable`. The same four fields are on every door:

- `ran` (true);
- `intent` (the id its ledger rows carry);
- `undo` (its undo capture as an answer carries it, an object with its `id`, or null);
- `recorded` (whether its outcome rows are in the ledger). Those rows are the call's own and, for a
  guest command waited on, the row of its status read. When false, the sentence says which is
  missing: read the rows by its `intent`.

Each door gives them in its own form:

- **REST:** status 200, since the call is done (a 5xx is what a retrying client sends again). The
  body has `error` (the sentence), `code` (`ran_answer_unwritable`) and the four fields. A
  refusal has no `code` and is never 200.
- **A2A:** the task fails; its status message holds the sentence as a text part, then a data part
  with `code` and the four fields.
- **MCP (stdio and HTTP):** the tool result is an error. Its text has a fixed first line,
  `ran_answer_unwritable` and the four fields as one line of JSON, then the sentence.
- **The shell:** the sentence on stderr, and on stdout, in place of the answer, one line of JSON
  with `code` and the four fields. The exit code is the call's own (0 when it ended in success):
  none of the six says this truthfully. 5 says the call failed, and 6 says its end was not
  seen. Either would send a script down the wrong path.

PVE and PMG spell such a number `inf`, `-inf` or `nan` (their writer's spelling, which
is not JSON). The facts then carry one more field, `text`: the vendor's body text as it sent
it, so the caller has the vendor's own answer. A registered secret and a URL's password are withheld
in it, as in every sentence. It is null when the answer holds a value Proximo
withholds, and the sentence then says the text is not shown. A read answered so gives the same
word with `ran` (true) and `text`. On the shell it exits 0, as a read does whatever it found.

## When it is not known whether a call ran

When a confirmed call's request was sent and no status came back (a reset, a connection closed, a
timeout), the vendor may have taken it. Every door then says in one sentence that it is not known
whether the vendor took the call. The sentence has its `intent` and undo capture, and the read that
shows the target's state. A program reads the same four fields under the word `ran_unknown`, with
`ran` null, in the same places as above: REST status 200, the A2A data part, MCP's fixed first line,
and the shell's line of JSON on stdout. The shell's exit is 6 (not known to have finished). Its ledger
error row says `delivery: unknown`, and `proximo-shell doctor` lists it under `not_known_calls`, not
in flight. A rollback whose safety snapshot was taken first says the same, and names the snapshot in
the sentence and as a fifth field, `snapshot`: it is on the guest either way. A call that failed
before its request went out (a credential file it could not read) is never said to have been sent:
its error row says `delivery: never-sent`, and it is not in flight.
"Unreachable" is said only when nothing was sent. A ticket login the vendor refused (PMG) is said
as that, with the login's status and never its body: the call was not sent, so it did not run.

When the vendor answers an error status, every door says the vendor's own words: its status, its
`message` and each `errors` entry by parameter, or its plain text. A program reads the same
facts under the word `vendor_error`: `ran` false, `status`, `message`, `errors`, and `unread` when
the body could not be read. They are in REST's error body beside `error`, the A2A data part, MCP's
fixed first line, and the shell's line of JSON on stdout. The shell's exit is 4. A rollback the vendor refused after its
safety snapshot was taken gives the same, and names the snapshot in the sentence and as `snapshot`.

A read whose answer cannot be written says why in one sentence, with no `code`: no call changed
anything (REST 502, the shell 2, an error on MCP and A2A). A read whose 2xx body cannot be
read says that the vendor answered and its answer could not be read, and why. That is the same on
every door (REST 502, the shell 4, an error on MCP and A2A).
