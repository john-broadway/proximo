"""One call to Proxmox: what goes out, where it runs and the rows that it leaves in the ledger."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, NoReturn

from proximo.core import ledger_row
from proximo.core.row import Row
from proximo.errors import ProximoError
from proximo.vendor import wire


@dataclass(frozen=True)
class Call:
    """`path` is the path that ran, with real values, and `args` are the arguments that go with it. `ledger_config`
    is the configuration of the ledger, never of a remote."""

    row: Row
    path: str
    args: dict[str, Any]
    config: wire.Remote
    ledger_config: Any

    @property
    def ran_on(self) -> ledger_row.RanOn:
        return self.config.site, self.config.name

    def write(self, action: str, outcome: str, detail: dict[str, Any], *, required: bool = False) -> dict | None:
        return ledger_row.write(self.ledger_config, action, self.row, outcome=outcome, detail=detail, called=self.path,
                                required=required, ran_on=self.ran_on)

    def refuse(self, reason: str, needs: str, facts: dict[str, Any] | None = None) -> NoReturn:
        """Write the refusal, then raise it."""
        self.write("refuse", "refused", {"reason": reason, "needs": needs, **(facts or {})})
        raise ProximoError(reason)
