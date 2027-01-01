"""The vmid of a shell path is ASCII digits only (pct reads no other). A read on an unmapped route
marks the session before it refuses: on a read the taint mark comes before the client build, so an
remote with both faults reports `taint`
(test_the_gates_stand_between_the_verdict_and_the_wire,
test_on_a_read_the_taint_refusal_still_speaks_before_the_config_one). The mark only makes Proximo stricter."""

from __future__ import annotations

import pytest

from proximo.vendor import pct


@pytest.mark.parametrize("vmid", ["\u0661\u0660\u0661", "\uff11\uff10\uff11", "1\u0660\u0661"])
def test_a_vmid_in_non_ascii_digits_is_not_a_shell_path(vmid):
    assert pct._match(f"/nodes/pve1/lxc/{vmid}/exec") is None
    assert pct._match("/nodes/pve1/lxc/101/exec") is not None
