"""`default_node` fills only a node of its own remote."""
from __future__ import annotations

import pytest

from proximo.core import engine, planner


@pytest.mark.parametrize("method,path", [("DELETE", "/cluster/config/nodes/{node}"),
                                         ("POST", "/cluster/config/nodes/{node}")])
def test_default_node_does_not_fill_a_node_that_is_not_this_remotes_own(armed_remote, estate, method, path):
    """`{node}` here names the node being ADDED to or REMOVED from the cluster, not the remote's own node."""
    estate.change("pve", default_node="pve1")
    remote = estate.remote("pve")
    assert remote.default_node == "pve1"
    out = planner.plan(engine.resolve("pve", method, path), {}, path, config=remote)
    assert "default_node" not in out and "pve1" not in str(out)
    # the control: the same remote fills the node of a path that is of its own node
    own = "/nodes/{node}/status"
    filled = planner.plan(engine.resolve("pve", "GET", own), {}, own, config=remote)
    assert filled["default_node"] == {"node": "pve1", "from": "default_node", "path": "/nodes/pve1/status"}
