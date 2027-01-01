"""The plan of a rollback reads the config of the snapshot it rolls back to, to judge the storage.

PDM requires `state` on the read of a guest config and turns `active` into the `current` of PVE. PVE refuses
`current` beside `snapshot` (400). With `state=active` each rollback through PDM read "storage not settled (the
snapshot's own config could not be read)". Seen on PDM 1.2 with the sweep of 0.60.0, 2027-01-01; `state=pending`
reads the snapshot.
"""
from proximo.core import governance, safety_net

ROLLBACK = ("pdm", "POST", "/pve/remotes/{remote}/lxc/{vmid}/snapshot/{snapname}/rollback")
CONFIG = {"rootfs": "local-lvm:vm-9004-disk-0,size=1G"}


def _judge(read, monkeypatch):
    def none(*a, **kw):
        raise RuntimeError("no storage list in this test")
    monkeypatch.setattr(safety_net, "_storage_definitions", none)
    view = {"blocked": [], "cannot": [], "unsettled": []}
    safety_net._judge_storage(view, governance.table()[ROLLBACK], read, "/pve/remotes/{remote}/lxc/{vmid}",
                              {"remote": "r", "vmid": "9004", "snapname": "s1"}, None, None, None, None)
    return view


def test_the_read_of_the_snapshot_does_not_ask_the_active_state(monkeypatch):
    asked = []

    def pdm(template, **more):
        asked.append(more)
        if more.get("state") == "active" and "snapshot" in more:      # what PVE says through PDM
            raise RuntimeError("400: cannot use 'snapshot' parameter with 'current'")
        return dict(CONFIG)

    view = _judge(pdm, monkeypatch)
    assert {"state": "pending", "snapshot": "s1"} in asked
    assert "the snapshot's own config could not be read" not in view["unsettled"]


def test_the_control_a_read_that_fails_is_not_settled(monkeypatch):
    def refused(template, **more):
        if "snapshot" in more:
            raise RuntimeError("400")
        return dict(CONFIG)

    assert "the snapshot's own config could not be read" in _judge(refused, monkeypatch)["unsettled"]


def test_the_read_of_the_guest_itself_still_asks_the_active_state(monkeypatch):
    """The snapshot of PVE takes the active section of the config, not the pending one."""
    asked = []

    def pdm(template, **more):
        asked.append(more)
        return dict(CONFIG)

    _judge(pdm, monkeypatch)
    assert {"state": "active", "current": True} in asked
