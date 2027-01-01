"""The governed core: what it refuses, and the proof it refuses BEFORE the wire.

Every test here that asserts a refusal also asserts that no backend was constructed. A refusal
that happens after the credential is read and the socket is open is not a refusal. It is a race
the operator cannot see. `test_refusal_never_touches_the_wire` is the control for that whole
class: it makes the backend explode, and every refusing path must still pass.
"""
from __future__ import annotations

import json
import subprocess
import sys
from dataclasses import dataclass

import pytest

from proximo.core import arguments, engine, governance, ledger_row, planner
from proximo.core.row import Row
from proximo.errors import ProximoError
from proximo.vendor import api_tree, arm, wire


@dataclass(frozen=True)
class EstateConfig(wire.Remote):
    """A remote that also carries the two paths of the ledger, so one object serves as both configs."""

    ledger_log_path: str = ""
    ledger_key_path: str | None = None

def _on(product: str = "pve") -> wire.Remote:
    """An Remote of `product` that no call can reach. Each call of the engine names its remote:
    the engine reads no configuration of its own."""
    return wire.Remote(product, f"https://unreachable-{product}.invalid/api2/json", "/dev/null")


# --- the table is the vendor's, whole ---------------------------------------------------------

#: The vendor's published operations per product (records/README.md). The package carries one copy of the
#: trees, so this pin is the guard against a generator that drops paths. A vendor re-fetch moves these
#: numbers on purpose, in the same commit.
VENDOR_OPERATIONS = {"pve": 716, "pbs": 374, "pmg": 425, "pdm": 373}
# The path SET, not just its size: a vendor row swapped for another of the same count keeps every
# pin above and changes this one. Moves only on a re-fetch (records/README.md), by hand, with the diff.
VENDOR_PATHS_SHA256 = "57a113d0073ecc60ac77e785461246b560148536454dcbdba263877d773eee2a"


def test_table_covers_every_published_path():
    for product, count in VENDOR_OPERATIONS.items():
        tree = set(api_tree.raw_tree(product))
        # Authored rows (shell.toml, wire=ssh) are NOT the vendor's;
        # test_a_container_command_is_a_row_like_any_other pins them exactly.
        tab = {(r.path, r.method) for r in governance.table().values() if r.product == product and r.wire == "http"}
        assert tree == tab and len(tab) == count, f"{product}: {len(tab)} published, the pin says {count}"


def test_the_vendor_path_set_is_the_one_the_record_was_judged_against():
    import hashlib
    lines = sorted(f"{p}|{m}|{path}" for p in VENDOR_OPERATIONS for path, m in api_tree.raw_tree(p))
    assert hashlib.sha256("\n".join(lines).encode()).hexdigest() == VENDOR_PATHS_SHA256, \
        "the vendor's address set moved: re-fetch per records/README.md, read the diff, move this pin by hand"


def test_access_is_derived_from_method_for_every_row():
    """The method alone decides the column, so no row can be without it. Total, by construction."""
    for row in governance.table().values():
        assert row.access == ("read" if row.method == "GET" else "mutate"), row.method_and_path


# --- resolution -------------------------------------------------------------------------------

def test_concrete_and_templated_paths_reach_the_same_row():
    assert engine.resolve("pve", "GET", "/nodes/pve1/status") is \
           engine.resolve("pve", "GET", "/nodes/{node}/status")


def test_unpublished_path_is_refused_and_names_where_to_go():
    with pytest.raises(ProximoError) as e:
        engine.resolve("pve", "GET", "/nodes/pve1/not-a-thing")
    assert "publishes no" in str(e.value) and "Nearest published" in str(e.value)


def test_a_wrong_name_under_a_published_path_gets_no_hint_about_a_slash():
    with pytest.raises(ProximoError) as refused:
        engine.resolve("pve", "GET", "/nodes/pve1/qemu/100/statuss")
    assert "Nearest published GET paths: /nodes/{node}/qemu/{vmid}." in str(refused.value)
    assert "%2F" not in str(refused.value)


def test_a_value_with_a_slash_keeps_the_hint():
    with pytest.raises(ProximoError) as refused:
        engine.resolve("pve", "GET", "/cluster/firewall/ipset/web/10.0.0.0/24")
    assert "If the value for {cidr} contains '/'" in str(refused.value) and "%2F" in str(refused.value)


def test_unknown_product_is_refused():
    with pytest.raises(ProximoError, match="unknown product"):
        engine.resolve("aws", "GET", "/nodes")


# --- governance -------------------------------------------------------------------------------

def test_read_is_allowed():
    assert governance.govern(engine.resolve("pve", "GET", "/nodes/{node}/status"), config=_on()).allowed


def test_mutation_without_arm_is_refused_and_says_what_would_fix_it(monkeypatch):
    monkeypatch.setattr(arm, "arm_state",
                        lambda config: arm.ArmGateState(True, False, "disarmed"))
    verdict = governance.govern(engine.resolve("pve", "DELETE", "/nodes/pve1/qemu/101"), config=_on())
    assert not verdict.allowed and verdict.needs == "arm"


def test_excluded_tunnel_is_refused():
    excluded = [r for r in governance.table().values() if r.excluded]
    assert excluded, "no excluded rows: the exclusion data did not make it into the table"
    verdict = governance.govern(excluded[0], config=_on(excluded[0].product))
    assert not verdict.allowed and "not a REST operation" in verdict.reason


def test_a_hard_gated_path_is_refused_and_names_the_gate():
    """The byte streams are the download lane and the agent subtree is its own lane, so no published
    row is hard gated. The engine still refuses such a row, and the control is manufactured from a
    live row the way `_tiered` manufactures a grant."""
    assert not [r for r in governance.table().values() if r.gate and r.lane is None]
    row = engine.resolve("pve", "GET", "/version")
    verdict = governance.govern(Row(**{**row.__dict__, "gate": "a planted hard gate"}), config=_on())
    assert not verdict.allowed and "gated" in verdict.reason


# --- arguments are the VENDOR's, not ours -----------------------------------------------------

def test_undocumented_argument_is_refused_with_the_published_set():
    row = engine.resolve("pve", "DELETE", "/nodes/pve1/qemu/101")
    with pytest.raises(ProximoError, match="does not publish"):
        arguments.check_args(row, {"node": "pve1", "vmid": "101", "rm_rf": "yes"})


# --- THE CONTROL: a refusal must happen before anything is constructed ------------------------

def test_refusal_never_touches_the_wire(monkeypatch):
    """Make the backend explode. Every refusing path must still refuse cleanly.

    If `execute` does not act on the refusal of `govern`, this test fails with the boom below
    instead of the refusal.
    """
    def boom(product):
        raise AssertionError(f"the wire was reached for {product} on a refused call")

    # The remote is one that no call can reach, and the refusal is named below: the backend
    # is the only thing left that can fail, and the arm gate is the only thing that can refuse.
    config = wire.Remote("pve", "https://unreachable.invalid:8006/api2/json", "/dev/null")
    monkeypatch.setattr(engine, "_client", boom)
    monkeypatch.setattr(arm, "arm_state",
                        lambda config: arm.ArmGateState(True, False, "disarmed"))
    row = engine.resolve("pve", "DELETE", "/nodes/pve1/qemu/101")
    with pytest.raises(ProximoError, match="disarmed"):
        engine.execute(row, {"node": "pve1", "vmid": "101"}, config=config)


# --- the core runs without a model, an agent or a protocol ------------------------------------

def test_the_core_does_not_import_mcp():
    """An operator runs Proximo from a shell with no agent.

    If the shell door pulls in the MCP SDK, the engine needs an agent's library to run, and this
    test fails.
    """
    out = subprocess.run(
        [sys.executable, "-c",
         "import proximo.doors.shell, sys; "
         "assert 'mcp' not in sys.modules, sorted(m for m in sys.modules if m.startswith('mcp'))"],
        capture_output=True, text=True,
    )
    assert out.returncode == 0, out.stderr


# --- a published path and its placeholders ---------------------------------------------------

def test_every_row_is_satisfiable_by_its_own_path_plus_optionals():
    """Class-wide: no published path may require something neither its path nor a caller
    can supply. A row that fails this is unreachable through any door."""
    unreachable = []
    for row in governance.table().values():
        required = {n for n, s in row.params.items() if not s["optional"]}
        if required - set(arguments.placeholders(row.path)) - set(row.params):
            unreachable.append(row.method_and_path)
    assert not unreachable, unreachable


def test_bind_maps_concrete_segments_onto_placeholders():
    row = engine.resolve("pve", "DELETE", "/nodes/pve1/qemu/101")
    assert arguments.bind(row, "/nodes/pve1/qemu/101") == {"node": "pve1", "vmid": "101"}


def test_executing_a_template_path_is_refused_rather_than_sent_to_the_wire(monkeypatch):
    """`row.path` still holds `{node}`. Sending it asks Proxmox for a node literally named
    "{node}" -- a 500 from the vendor instead of a refusal from us. Refuse it ourselves."""
    monkeypatch.setattr(engine, "_client",
                        lambda product: pytest.fail("template path reached the wire"))
    config = wire.Remote("pve", "https://unreachable.invalid:8006/api2/json", "/dev/null")
    row = engine.resolve("pve", "GET", "/nodes/{node}/status")
    with pytest.raises(ProximoError, match="needs real values"):
        engine.execute(row, {}, config=config, path="/nodes/{node}/status")


# --- the path that is judged is the path that is sent ------------------------------------------

@pytest.mark.parametrize("product,path", [
    ("pve", "//nodes/pve1/status"),            # httpx collapses -> a DIFFERENT published read
    ("pve", "/nodes/pve1#junk/status"),        # httpx truncates at '#'
    ("pve", "/nodes/pve1/status?smuggled=1"),  # query rides past check_args entirely
    ("pve", "/nodes//pve1/status"),
    ("pve", "/nodes/pve1 /status"),
    ("pve", "/nodes/pve1/../../status"),
    ("pve", "/nodes/pve1\r\nX-Evil: 1/status"),
    ("pve", "/nodes/pve1\x00null/status"),
    ("pbs", "//nodes/backup"),                 # -> /backup, an EXCLUDED protocol tunnel
    ("pbs", "//tape/backup"),
    ("pbs", "//nodes/reader"),
])
def test_a_spelling_that_the_url_layer_would_rewrite_is_refused(product, path):
    """THE CLASS: govern must not judge one string while execute sends another.

    Without the refusal, each of these resolves to an innocuous published read, while the bytes that
    go to the wire name something else. The pbs three do the most harm: `//nodes/backup` governs as
    `GET /nodes/{node}` and reaches `/backup`, one of the wire protocol handshakes that `excluded`
    exists to refuse. One shared checker holds the whole class.
    """
    with pytest.raises(ProximoError, match="malformed path"):
        engine.resolve(product, "GET", path)


def test_the_shared_checker_refuses_each_malformed_path():
    """`path_check.reject_malformed` is the one check of the form of a path. A second copy would drift from it."""
    from proximo.core import path_check
    for bad in ("//a", "/a/../b", "/a b", "/a?x=1", "/a#f"):
        with pytest.raises(ProximoError, match="malformed path"):
            path_check.reject_malformed(bad, allow_placeholders=True)


def test_a_change_is_allowed_only_in_the_armed_case():
    row = engine.resolve("pve", "DELETE", "/nodes/pve1/qemu/101")
    from proximo.vendor import arm as ag
    real = ag.arm_state
    try:
        ag.arm_state = lambda config: ag.ArmGateState(True, False, "disarmed")
        assert governance.govern(row, config=_on()).needs == "arm"
        ag.arm_state = lambda config: ag.ArmGateState(True, True, None)
        assert governance.govern(row, config=_on()).allowed
    finally:
        ag.arm_state = real


def test_the_client_is_built_from_the_CALLERS_config_not_the_environment(monkeypatch):
    """`govern` and the ledger use the passed config. A client built from the environment could send the
    call to a different remote than the one that was judged."""
    seen = {}
    monkeypatch.setattr(wire, "client", lambda product, config: seen.setdefault("config", config))
    mine = wire.Remote("pve", "https://mine.invalid:8006/api2/json", "/dev/null")
    engine._client("pve", mine)
    assert seen["config"] is mine


def test_a_usage_error_does_not_report_as_a_governance_refusal():
    """argparse exits 2 by default, and 2 is EXIT_REFUSED. A typo must not look like a refusal of the
    core: a script that branches on 2 must be reading the verdict, never argv."""
    from proximo.doors import shell as shell
    assert shell.main(["GET", "--remote", "pve"]) == shell.EXIT_USAGE
    assert shell.main(["GET", "/version", "notkv", "--remote", "pve"]) == shell.EXIT_USAGE


# --- the mutate path, driven ------------------------------------------------------------------

class Recorder:
    """A client that records instead of dialling. One verb, like the wire."""

    def __init__(self):
        self.calls = []

    def call(self, method, path, params=None):
        self.calls.append((method, path, params))
        return {"ok": True}


@pytest.fixture
def armed(monkeypatch):
    from proximo.vendor import arm as ag
    monkeypatch.setattr(ag, "arm_state", lambda config: ag.ArmGateState(True, True, None))


@pytest.fixture
def config(tmp_path):
    return EstateConfig("pve", "https://unreachable.invalid:8006/api2/json", "/dev/null",
                     ledger_log_path=str(tmp_path / "audit.log"))


def _tiered(row):
    return row


@pytest.mark.parametrize("method,path", [
    ("DELETE", "/nodes/pve1/qemu/101"),
    ("POST", "/nodes/pve1/qemu/101/status/start"),
    ("PUT", "/nodes/pve1/qemu/101/config"),
])
def test_each_mutating_verb_reaches_the_wire_when_armed(
        method, path, monkeypatch, armed, config):
    rec = Recorder()
    monkeypatch.setattr(engine, "_client", lambda product, c: rec)
    row = _tiered(engine.resolve("pve", method, path))
    engine.execute(row, {}, config=config, ledger_config=config, path=path)
    # The mutation is the LAST call; the only thing allowed before it is UNDO's read-back of
    # the same path, where the vendor publishes one.
    assert rec.calls[-1] == (method, path, {})
    assert all(c[:2] == ("GET", path) for c in rec.calls[:-1]), rec.calls


def test_a_failed_wire_call_leaves_a_receipt(monkeypatch, armed, config):
    class Boom(Recorder):
        def call(self, method, path, params=None):
            if method == "GET":
                return {}                      # the undo read-back succeeds
            raise ProximoError("the wire said no")

    monkeypatch.setattr(engine, "_client", lambda product, c: Boom())
    row = _tiered(engine.resolve("pve", "DELETE", "/nodes/pve1/qemu/101"))
    with pytest.raises(ProximoError):
        engine.execute(row, {}, config=config, ledger_config=config, path="/nodes/pve1/qemu/101")
    rows = [json.loads(line) for line in open(config.ledger_log_path)]
    assert [(r["action"], r["outcome"]) for r in rows] == [
        ("undo_point", "undo_point"), ("execute", "executing"), ("error", "error")]
    assert rows[-1].get("path", "") == "/nodes/pve1/qemu/101"        # what RAN
    assert (rows[-1]["method"], rows[-1]["published_path"]) == (row.method, row.path)    # what GOVERNED it


def test_the_receipt_names_the_path_that_ran_not_the_template(monkeypatch, armed, config):
    """A row that holds only `/nodes/{node}/qemu/{vmid}` does not say which VM the call touched."""
    monkeypatch.setattr(engine, "_client", lambda product, c: Recorder())
    row = _tiered(engine.resolve("pve", "DELETE", "/nodes/pve1/qemu/101"))
    engine.execute(row, {}, config=config, ledger_config=config, path="/nodes/pve1/qemu/101")
    rows = [json.loads(line) for line in open(config.ledger_log_path)]
    assert all(r.get("path", "") == "/nodes/pve1/qemu/101" and r["change"] is True for r in rows), rows


def test_a_placeholder_given_twice_with_two_values_is_refused(monkeypatch, armed, config):
    """node=pve2 alongside /nodes/pve1/... names two nodes. Proximo must not send BOTH, because
    which one Proxmox honours is not ours to guess."""
    monkeypatch.setattr(engine, "_client",
                        lambda product, c: pytest.fail("conflicting values reached the wire"))
    row = _tiered(engine.resolve("pve", "DELETE", "/nodes/pve1/qemu/101"))
    with pytest.raises(ProximoError, match="given twice"):
        engine.execute(row, {"node": "pve2"}, config=config, path="/nodes/pve1/qemu/101")




def test_the_package_holds_no_copy_of_the_record():
    """The package holds no copy of `records/held.toml`. The record is the one source of the held paths."""
    from importlib import resources
    from pathlib import Path
    package = Path(str(resources.files("proximo")))
    assert (package / "core").is_dir() and not list(package.rglob("held*.toml"))     # in no folder


# --- the held lines, driven from real TOML ----------------------------------------------------

@pytest.fixture
def held_file(records):
    """Drive the table from actual TOML bytes, through the real build."""
    return lambda text: records(**{"held.toml": text})


def test_a_held_line_matching_no_path_is_refused_not_silently_inert(held_file):
    """The vendor spells `{node}`, and an author can write `{n}`. A mis-spelled key matches nothing.
    If the build accepts it, the author believes that the line holds a path that Proximo still opens."""
    with pytest.raises(ProximoError, match="match no published path"):
        held_file('[held]\n"pve:DELETE /nodes/{n}/ceph/mon/{mid}" = { why = "a sentence of four words" }\n')


@pytest.mark.parametrize("text", [None, "", "[held]\n"], ids=["absent", "empty", "empty table"])
def test_a_held_record_with_no_line_refuses_the_build(records, text):
    """With no held line, each held path would be open to an armed operator. The build refuses, and
    the table that the package holds stays as it was."""
    with pytest.raises(ProximoError, match="held.toml holds no path"):
        records(**{"held.toml": text})


# --- the ledger keeps its OWN config, estate-wide ---------------------------------------------

def test_a_refusal_is_recorded_on_an_estate_with_no_pve(monkeypatch, tmp_path, estate):
    """An Remote has no field of the ledger. The ledger reads its own config, so a refusal and a
    receipt need no pve remote."""
    # DRIVEN, not grepped: this writes a real receipt on an estate with no PVE configured,
    # which is an estate whose one remote is a pbs.
    log = tmp_path / "ledger.log"
    estate.one("pbs")
    monkeypatch.setenv("PROXIMO_LEDGER_LOG", str(log))
    row = engine.resolve("pbs", "DELETE", "/admin/datastore/tank/snapshots")
    with pytest.raises(ProximoError, match="not armed"):
        engine.execute(row, {"backup-type": "vm", "backup-id": "100", "backup-time": 1700000000},
                       path="/admin/datastore/tank/snapshots", config=estate.remote("pbs"))   # sound arguments
    assert log.exists(), "no receipt on a pbs-only estate"
    rec = json.loads(log.read_text().strip().splitlines()[-1])
    assert rec["action"] == "refuse" and rec["detail"]["needs"] == "arm"
    assert (rec["site"], rec["remote"]) == ("lab", "pbs")
    assert rec.get("path", "") == "/admin/datastore/tank/snapshots"   # aimed-at, not the template


# --- bind() must be total ----------------------------------------------------------------------

def test_bind_refuses_a_path_whose_shape_does_not_match_the_row():
    row = engine.resolve("pve", "DELETE", "/nodes/pve1/qemu/101")
    with pytest.raises(ProximoError, match="segments"):
        arguments.bind(row, "/nodes/pve1/qemu")


# --- the vendor's own spellings and types ------------------------------------------------------

def test_the_numbered_form_of_an_indexed_parameter_is_accepted():
    """The vendor publishes `net[n]`; the wire only ever takes `net0`.

    A verbatim comparison of names would refuse the ONLY spelling Proxmox accepts and accept
    `net[n]`, which means nothing to it.
    """
    row = engine.resolve("pve", "POST", "/nodes/pve1/qemu")
    assert "net[n]" in row.params
    for name in ("net0", "net31"):
        arguments.check_args(row, {"vmid": "101", name: "virtio"})
    # `net[n]` is how the vendor WRITES the parameter, not a spelling Proxmox accepts.
    for name in ("net[n]", "netfoo"):
        with pytest.raises(ProximoError, match="does not publish"):
            arguments.check_args(row, {"vmid": "101", name: "virtio"})


def test_arguments_are_cast_to_the_types_the_vendor_published():
    """A shell has only strings. The pdm client posts JSON, and PDM expects true there, not "1"."""
    row = engine.resolve("pve", "POST", "/nodes/pve1/qemu")
    out = arguments.coerce_args(row, {"acpi": "1", "cores": "4", "name": "vm1"})
    assert out["acpi"] is True
    assert out["cores"] == 4
    assert out["name"] == "vm1"
    assert arguments.coerce_args(row, {"acpi": "false"})["acpi"] is False


def test_the_governance_table_cannot_be_written_through():
    """`@cache` means every in-process door shares one object. In a plain dict, one caller could write
    a tier into the authoritative table and authorize a mutation for the whole process."""
    table = governance.table()
    with pytest.raises(TypeError):
        table[("pve", "GET", "/version")] = None
    row = engine.resolve("pve", "GET", "/version")
    with pytest.raises(TypeError):
        row.params["injected"] = {}


def test_an_unrecognised_boolean_is_sent_as_given_and_never_becomes_false():
    """A mutating path can publish a boolean such as dry-run. If every unknown string became False, an
    unknown word for "yes" would start a live run. Proxmox refuses a word that it does not know."""
    row = engine.resolve("pve", "POST", "/nodes/pve1/qemu")
    assert arguments.coerce_args(row, {"acpi": "y"})["acpi"] is True
    assert arguments.coerce_args(row, {"acpi": "off"})["acpi"] is False
    assert arguments.coerce_args(row, {"acpi": "enabled"})["acpi"] == "enabled"


def test_the_published_index_spelling_is_not_a_wire_spelling():
    """`net[n]` is how the vendor WRITES a repeated parameter, not something Proxmox accepts."""
    row = engine.resolve("pve", "POST", "/nodes/pve1/qemu")
    assert arguments.published_name(row, "net0")
    assert not arguments.published_name(row, "net[n]")


def test_a_validation_failure_after_the_verdict_still_leaves_a_receipt(monkeypatch, armed, tmp_path):
    """A call that passes govern and then fails argument validation leaves a receipt. Without it, the
    ledger would hold nothing about the refused calls that got furthest."""
    config = EstateConfig("pve", "https://unreachable.invalid:8006/api2/json", "/dev/null",
                    ledger_log_path=str(tmp_path / "a.log"))
    monkeypatch.setattr(engine, "_client",
                        lambda product, c: pytest.fail("the wire was reached"))
    row = Row(**{**engine.resolve("pve", "DELETE", "/nodes/pve1/qemu/101").__dict__})
    with pytest.raises(ProximoError, match="does not publish"):
        engine.execute(row, {"nonsense": "1"}, config=config, ledger_config=config,
                       path="/nodes/pve1/qemu/101")
    rec = json.loads((tmp_path / "a.log").read_text().strip().splitlines()[-1])
    assert rec["action"] == "refuse" and rec["detail"]["needs"] == "arguments"


# --- the receipt goes through the keyed policy, so both doors write ONE chain ------------------

def test_a_shell_door_receipt_does_not_rotate_the_mcp_doors_keyed_chain(tmp_path):
    """One MCP-door row (keyed, the default), one core receipt, then the MCP door opens the ledger
    again: one chain of two keyed rows. If the core wrote an UNKEYED row, `open_ledger` could read the
    file as unkeyed. It would then seal the keyed chain into an archive and start a new chain.
    """
    from proximo.core.ledger import LedgerConfig
    from proximo.core.ledger_open import open_ledger
    config = LedgerConfig(ledger_log_path=str(tmp_path / "audit.log"))
    open_ledger(config).record("mcp.row", path="/x", change=False, outcome="ok", detail={})
    row = engine.resolve("pve", "GET", "/nodes/x/status")
    ledger_row.write(config, "execute", row, outcome="ok", detail={}, called="/nodes/x/status")
    again = open_ledger(config)
    verdict = again.verify()
    assert verdict.ok and verdict.entries == 2, verdict
    assert not list(tmp_path.glob("audit.log.unkeyed-*")), "the chain was sealed and rotated"
    assert all('"alg":"hmac-sha256"' in line for line in (tmp_path / "audit.log").read_text().splitlines())


def test_plan_prints_json_a_script_can_parse(capsys):
    """The params view is a read-only MappingProxyType, which is not JSON. This drives main() through
    --plan and reads what it prints."""
    from proximo.doors import shell as shell
    assert shell.main(["GET", "/nodes/x/status", "--plan", "--remote", "pve"]) == shell.EXIT_OK
    out = json.loads(capsys.readouterr().out)
    assert out["access"] == "read" and out["allowed"] is True
    assert shell.main(["DELETE", "/nodes/x/qemu/1", "--plan", "--remote", "pve"]) == shell.EXIT_REFUSED
    out = json.loads(capsys.readouterr().out)
    assert out["allowed"] is False and out["needs"] == "arm"
    assert isinstance(out["published_parameters"], dict) and out["parameters_more"] >= 1
    assert "purge" not in out["published_parameters"] and "--fields" in out["next"]     # the shell's spelling
    assert shell.main(["DELETE", "/nodes/x/qemu/1", "--plan", "--fields", "purge", "--remote", "pve"]) \
        == shell.EXIT_REFUSED
    out = json.loads(capsys.readouterr().out)
    assert "purge" in out["published_parameters"] and "description" in out["published_parameters"]["purge"]


# --- a remote of one product does not answer for another product -----------------------

def test_a_config_for_another_product_is_refused_at_govern_and_at_the_wire(monkeypatch, tmp_path):
    """An armed pve Remote is given to a tiered pbs mutation. Without the refusal, govern() would
    ask the pve remote whether it is armed. execute() would then send the call to the PVE host
    with the PVE token, while the envelope and the receipt say pbs."""
    served, source = tmp_path / "served", tmp_path / "arm-source"
    served.write_text("armed\n")
    source.write_text("armed\n")      # two files, same bytes: the pve remote IS armed
    source.chmod(0o600)               # the arm source is the write token at rest: private, or it does not arm
    pve = wire.Remote("pve", "https://pve.invalid:8006/api2/json", str(served), arm_source=str(source))
    row = Row(**{**engine.resolve("pbs", "POST", "/admin/datastore/tank/gc").__dict__})
    verdict = governance.govern(row, config=pve)
    assert not verdict.allowed and "the remote given is pve" in verdict.reason
    # and the wire refuses on its own, so a caller that skips govern cannot cross products either
    with pytest.raises(ProximoError, match="the path is of pbs, and the remote is pve"):
        wire.client("pbs", pve)
    # the control: the SAME config on its own product is allowed
    mine = Row(**{**engine.resolve("pve", "POST", "/nodes/x/qemu/1/status/start").__dict__})
    assert governance.govern(mine, config=pve).allowed


# --- a set cap cuts no read, and a credential is withheld from the whole answer ---------------

class _Body(Recorder):
    def __init__(self, body):
        super().__init__()
        self.body = body

    def call(self, method, path, params=None):
        self.calls.append((method, path, params))
        return self.body


def test_a_long_read_is_served_whole(monkeypatch, config):
    """A read larger than PROXIMO_RAW_MAX_BYTES is served whole: Proximo does not read that variable, and
    PVE's syslog declares no default limit."""
    monkeypatch.setenv("PROXIMO_RAW_MAX_BYTES", "4096")
    # distinct lines, as a log's are: the rows are the answer, and each one arrives
    big = [{"n": i, "t": f"line {i:04d} " + "x" * 30} for i in range(500)]
    monkeypatch.setattr(engine, "_client", lambda product, c: _Body(big))
    out = engine.execute(engine.resolve("pve", "GET", "/nodes/{node}/syslog"), {}, config=config, ledger_config=config,
                         path="/nodes/pve1/syslog")
    assert out["data"] == big and out["total"] == 500 and "truncated" not in out and "head" not in out
    monkeypatch.setattr(engine, "_client", lambda product, c: _Body(big[:3]))   # the control: a short answer
    out = engine.execute(engine.resolve("pve", "GET", "/nodes/{node}/syslog"), {}, config=config, ledger_config=config,
                         path="/nodes/pve1/syslog")
    assert out["data"] == big[:3] and out["total"] == 3 and "truncated" not in out     # the vendor's rows


def test_a_long_read_is_served_whole_without_its_withheld_fields(monkeypatch, config):
    monkeypatch.setenv("PROXIMO_RAW_MAX_BYTES", "1024")
    rows = [{"id": f"f{i}", "server": "mail.example", "pass": "HUNTER2"} for i in range(200)]
    monkeypatch.setattr(engine, "_client", lambda product, c: _Body(rows))
    pmg = EstateConfig("pmg", "https://unreachable.invalid:8006/api2/json", "/dev/null",
                    ledger_log_path=config.ledger_log_path)
    out = engine.execute(engine.resolve("pmg", "GET", "/config/fetchmail"), {}, config=pmg, ledger_config=pmg,
                         path="/config/fetchmail")
    # the rows whole, built from the WITHHELD rows; the credential is still named, never served
    assert out["data"] == [{k: v for k, v in r.items() if k != "pass"} for r in rows]
    assert "HUNTER2" not in json.dumps(out) and out["withheld"] == ["pass"]
    out = engine.execute(engine.resolve("pmg", "GET", "/config/fetchmail"), {}, config=pmg, ledger_config=pmg,
                         path="/config/fetchmail", fields="all")         # rows by name: the same rows
    assert out["data"] == [{k: v for k, v in r.items() if k != "pass"} for r in rows]
    assert "HUNTER2" not in json.dumps(out) and out["withheld"] == ["pass"]


# --- a placeholder value that carries a slash: the vendor's `{cidr}` is ONE segment ------------
# The value `192.0.2.0/24` written raw is two segments where the
# vendor publishes one `{cidr}` segment. Proximo follows RFC 3986: the slash inside a value
# is `%2F`. The path is matched and sent on the encoded spelling. The VALUE the vendor sees is
# the decoded one.

_CIDR_ENCODED = "/cluster/firewall/ipset/sentinelset/192.0.2.0%2F24"


def test_an_encoded_slash_is_one_segment_and_binds_the_vendors_value():
    row = engine.resolve("pve", "DELETE", _CIDR_ENCODED)
    assert row.method_and_path == "DELETE /cluster/firewall/ipset/{name}/{cidr}"
    assert arguments.bind(row, _CIDR_ENCODED) == {"name": "sentinelset", "cidr": "192.0.2.0/24"}


def test_the_decoded_value_beside_the_encoded_path_is_not_a_conflict(monkeypatch, armed, config):
    """The vendor's value is `192.0.2.0/24`. A caller who names it beside the encoded path names
    the SAME thing once. The wire sees the encoded path with nothing repeated in the query."""
    rec = Recorder()
    monkeypatch.setattr(engine, "_client", lambda product, c: rec)
    row = _tiered(engine.resolve("pve", "DELETE", _CIDR_ENCODED))
    engine.execute(row, {"cidr": "192.0.2.0/24"}, config=config, ledger_config=config, path=_CIDR_ENCODED)
    assert rec.calls[-1] == ("DELETE", _CIDR_ENCODED, {})


def test_a_raw_slash_in_a_value_is_refused_and_the_refusal_names_the_encoding():
    """Nothing decodes before the segments are matched (the control), and the refusal is not a
    bare no: it says how the value goes."""
    with pytest.raises(ProximoError, match=r"%2F") as e:
        engine.resolve("pve", "DELETE", "/cluster/firewall/ipset/sentinelset/192.0.2.0/24")
    assert "/cluster/firewall/ipset/{name}/{cidr}" in str(e.value)


@pytest.mark.parametrize("path", [
    "/cluster/firewall/nosuchthing",                    # fewer segments than the nearest path
    "/nodes/pve1/qemu/101/config/extra/segment",        # three past /nodes/{node}/qemu/{vmid} (a typo)
    "/cluster/sdn/vnets/myvnet/ips/extra",              # one past a LITERAL tail (/cluster/sdn/vnets/{vnet}/ips)
    "/access/users/root@pam/tfa/oops/extra/segment",    # three past /access/users/{userid}/tfa
    "/cluster/acme/nosuch/x/extra",                     # one past /cluster/acme/account/{name}, prefix off
])
def test_a_plain_wrong_path_is_not_told_to_encode(path):
    """The hint is for a value that split: the path matches a published path up to its last
    placeholder and runs past it. A typo past a literal tail, or a short path, is not that."""
    with pytest.raises(ProximoError) as e:
        engine.resolve("pve", "DELETE", path)
    assert "%2F" not in str(e.value), str(e.value)


def test_forbid_sees_the_decoded_value_that_rode_the_path_encoded():
    """An operator's forbid entry is written the way the vendor spells the value. A value the
    caller sent as `%2F` must not slip past it on spelling alone."""
    from proximo.core import gates
    assert gates.forbid_refusal("pve", "DELETE", _CIDR_ENCODED, {}, extra=("192.0.2.0/24",)) is not None
    assert gates.forbid_refusal("pve", "DELETE", _CIDR_ENCODED, {}, extra=("198.51.100.0/24",)) is None


def test_an_encoded_separator_inside_a_value_never_reaches_forbid():
    """`%0A` decodes to the newline that separates the parts of the text that forbid searches. The
    spelling gate refuses it before any path is matched, so forbid never sees a split value."""
    with pytest.raises(ProximoError, match="malformed"):
        engine.resolve("pve", "DELETE", "/cluster/firewall/ipset/sentinelset/192.0.2.0%0A%2F24")


# --- the spelling gate stands in front of EVERY verdict, not only in front of the wire ---------
#
# `plan` and `execute` can be given a path that nobody resolved. Each one checks the spelling itself
# before forbid and consent judge the path, and `execute` writes a receipt of the refusal.

_CIDR_SPLIT = "/cluster/firewall/ipset/sentinelset/192.0.2.0%0A%2F24"


def test_plan_refuses_a_malformed_path_before_any_verdict(armed, config):
    row = _tiered(engine.resolve("pve", "DELETE", _CIDR_ENCODED))
    with pytest.raises(ProximoError, match="malformed"):
        planner.plan(row, {}, _CIDR_SPLIT, config=config, ledger_config=config)


def test_execute_receipts_a_malformed_path_and_never_dials(monkeypatch, armed, config):
    monkeypatch.setattr(engine, "_client",
                        lambda product, c: pytest.fail("a malformed path reached the wire"))
    row = _tiered(engine.resolve("pve", "DELETE", _CIDR_ENCODED))
    with pytest.raises(ProximoError, match="malformed"):
        engine.execute(row, {}, config=config, ledger_config=config, path=_CIDR_SPLIT)
    rows = [json.loads(line) for line in open(config.ledger_log_path)]
    assert rows and rows[-1]["action"] == "refuse", rows
    assert rows[-1]["detail"]["needs"] == "path"


def test_plan_refuses_a_malformed_read_path_before_any_verdict(config):
    """The plan of a READ looks at the path before the verdict. Else the plan says that the read is
    allowed, and execute then refuses it."""
    row = engine.resolve("pve", "GET", "/nodes/pve1/status")
    with pytest.raises(ProximoError, match="malformed"):
        planner.plan(row, {}, "/nodes/pve1%0A/status", config=config, ledger_config=config)




def test_the_argument_rule_never_carries_the_answers_bearer():
    """A token mint's line labels its ANSWER the credential; its arguments
    are receipted by name like any other. So the bearer slot of the argument rule is None."""
    row = governance.table()[("pbs", "POST", "/access/users/{userid}/token/{token-name}")]
    assert isinstance(row.secret[4], str)
    assert ledger_row.arg_rule(row)[4] is None
    assert ledger_row.arg_rule(row)[0] >= row.secret[0]
