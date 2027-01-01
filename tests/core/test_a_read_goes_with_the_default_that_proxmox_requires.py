"""A read with a required parameter and a published default goes with that default.

PDM publishes `state` of `GET /pve/remotes/{remote}/{lxc,qemu}/{vmid}/config` as required, with the default
`pending`, and answers 400 to a read without it (PDM 1.2, the sweep of 0.60.0, 2027-01-01).
"""
import pytest

from proximo.core import arguments, engine, governance, tools

CONFIG = "/pve/remotes/r1/qemu/100/config"


class Pdm:
    def __init__(self):
        self.asked = []

    def call(self, method, path, params=None, **kw):
        self.asked.append(dict(params or {}))
        if "state" not in (params or {}):
            raise AssertionError("PDM answers 400 to this read: 'state': parameter is missing")
        return {"name": "web", "memory": 2048}


@pytest.fixture
def pdm(monkeypatch):
    api = Pdm()
    monkeypatch.setattr(engine, "_client", lambda product, c=None: api)
    return api


def test_a_plain_read_sends_the_published_default(estate, pdm):
    out = tools.read(estate.remote("pdm"), CONFIG)
    assert pdm.asked == [{"state": "pending"}] and out["data"]["name"] == "web"


def test_the_value_of_the_caller_stands(estate, pdm):
    tools.read(estate.remote("pdm"), CONFIG, {"state": "active"})
    assert pdm.asked == [{"state": "active"}]


def test_only_a_read_gets_a_default_and_only_where_proxmox_requires_the_name():
    """The rows that the rule reaches today: the two PDM guest configs. A new one in a later tree shows here."""
    reached = sorted(
        (row.key, name) for row in governance.table().values() if row.access == "read"
        for name, spec in row.params.items()
        if name not in arguments.placeholders(row.path) and not spec.get("optional") and "default" in spec)
    assert reached == [("pdm:GET /pve/remotes/{remote}/lxc/{vmid}/config", "state"),
                       ("pdm:GET /pve/remotes/{remote}/qemu/{vmid}/config", "state")]


def test_the_plan_of_the_read_does_not_call_the_name_missing(estate):
    """The plan said `required_missing: ['state']` while the read went through without it (the lens of 86937b3a).
    It shows the name with its default and calls nothing missing."""
    from proximo.core import planner
    row = governance.table()[("pdm", "GET", "/pve/remotes/{remote}/qemu/{vmid}/config")]
    out = planner.plan(row, {}, CONFIG, config=estate.remote("pdm"))
    assert "required_missing" not in out
    assert out["published_parameters"]["state"]["default"] == "pending"


def test_a_change_still_names_each_required_name_as_missing(estate):
    from proximo.core import planner
    row = governance.table()[("pdm", "POST", "/remotes/remote")]
    out = planner.plan(row, {}, "/remotes/remote", config=estate.remote("pdm"))
    assert "type" in out["required_missing"]                  # it has a published default, and a change gets none
