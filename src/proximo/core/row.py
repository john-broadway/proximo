"""One published path and what Proximo knows about it (`Row`), and the answer to a question about it (`Verdict`).

This module is below the engine and each module that the engine uses, and it imports none of them.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from proximo.vendor import api_tree

#: (drop, userinfo, rows, text, bearer): `bearer` is the reason of the line if the answer is a credential that
#: the caller must get (a login link). Such an answer is served whole and labeled.
Rule = tuple[frozenset[str], frozenset[str], frozenset[str], bool, str | None]


NO_RULE: Rule = (frozenset(), frozenset(), frozenset(), False, None)


READ, MUTATE = api_tree.READ, api_tree.MUTATE


#: A Row built by hand (a test, a probe) has no rule of the vendor. That is not "the vendor publishes none"
#: (None: root@pam only), and a refusal says no rule for it.
RULE_NOT_CARRIED: Any = object()


@dataclass(frozen=True)
class Row:
    """One published path and all that Proximo knows to govern it: a row of the one JSON file. The build computes
    each column, and the engine asks the row, never which command it is."""

    product: str
    path: str
    method: str
    access: str
    excluded: bool
    gate: str | None
    params: Mapping[str, dict]   # a read-only view, because each door in the process shares the table
    description: str = ""        # what Proxmox says that the call does; the plan shows it
    untrusted: bool = False      # the answer holds bytes that a guest or outside source wrote (taint.toml)
    channel: str | None = None   # the sentence that classifies them; the plan shows it
    wire: str = "http"           # how Proximo makes the call: the API of the vendor, or "ssh" (shell.toml)
    held: str | None = None      # a judged refusal: the sentence of [held], the refusal of the path
    lane: str | None = None      # the opt-in lane that serves a gated row: agent, shell, node or download
    twin: str | None = None      # the GET at this path, for the UNDO capture and the current of the plan
    state: str | None = None     # the /current of the parent, to read the state of an action with no twin
    expect: Mapping[str, Any] | None = None   # the state that a power action aims at ({"status": "running"})
    net: Mapping[str, str] | None = None      # the snapshot and rollback paths of a container command (shell.toml)
    task_status: str | None = None            # where the product reports a task that this change starts
    # what the answer withholds: the line of the path merged with that of the read twin
    secret: Rule = NO_RULE
    arg_secrets: frozenset[str] = frozenset()   # argument names that the ledger fingerprints (secrets that are sent)
    arg_public: frozenset[str] = frozenset()    # names that the name rule hides but are not secrets (secrets.toml)
    creates: bool = False        # a create in undo.toml: no record at the read means absent; the restore is its DELETE
    notes: tuple[Mapping[str, Any], ...] = ()   # what the plan says if the arguments meet a condition (notes.toml)
    permissions: Any = RULE_NOT_CARRIED         # the rule that Proxmox publishes; None = none
    row: tuple[str, ...] | None = None          # the fields that the vendor publishes on each row of this list read

    @property
    def method_and_path(self) -> str:
        return f"{self.method} {self.path}"

    @property
    def key(self) -> str:
        """The record spelling, `product:METHOD /path`, on which held.toml and taint.toml key."""
        return f"{self.product}:{self.method_and_path}"


@dataclass(frozen=True)
class Verdict:
    """Allowed or not, and the reason in words for the operator.

    `needs` names what would change the answer, so a refusal says what to do, not only what failed. It is one of
    these:
    - "arm", "held", "contain", "config", "forbid", "consent", "rate", "taint", "undo", "prove",
      "arguments", "path" or "store"
    - an opt-in lane: "agent", "shell", "node" or "download"

    "held" is a judgement with a sentence: a person opens it by name. `consent_id` is what an operator grants.
    The verdict of a change that passed arm has it, allowed or not. A verdict refused for its arguments
    has none, because that call never runs and the corrected call has a different id.
    """

    allowed: bool
    reason: str
    needs: str | None = None
    consent_id: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)


def row_of(r: Mapping[str, Any]) -> Row:
    """One row of the one JSON file (`proximo.json.gz`) as the engine governs it."""
    x = r["secret"]
    return Row(product=r["product"], path=r["path"], method=r["method"], access=r["access"],
               excluded=r["excluded"], gate=r["gate"], params=MappingProxyType(r["params"]),
               description=r["description"], held=r["held"], untrusted=r["untrusted"],
               channel=r["channel"], wire=r["wire"], lane=r["lane"], twin=r["twin"], state=r["state"],
               expect=MappingProxyType(r["expect"]) if r["expect"] else None,
               net=MappingProxyType(r["net"]) if r["net"] else None, task_status=r["task_status"],
               secret=(frozenset(x["drop"]), frozenset(x["userinfo"]), frozenset(x["rows"]), x["text"], x["bearer"])
               if x else NO_RULE,
               arg_secrets=frozenset(r["arg_secrets"]), arg_public=frozenset(r["arg_public"]),
               creates=r["creates"],
               notes=tuple(MappingProxyType({**n, "given": tuple(n.get("given", ())),
                                             "not_given": tuple(n.get("not_given", ()))})
                           for n in r["notes"]),
               permissions=r["permissions"], row=tuple(r["row"]) if r["row"] is not None else None)
