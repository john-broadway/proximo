"""Every runtime dependency must bound its MAJOR version.

A requirement with no upper bound admits the next major of the dependency. If that major removes a
module that Proximo imports, each new `pip install proximo-proxmox` has a door that cannot start. The
`uvx` line of the README fails in the same way.

Nothing in this repository sees that failure: `uv.lock` and the hash-pinned `requirements/*.txt` hold
each dependency at one version, so CI, the container and each local run pass. Those pins do NOT
enter the wheel: an adopter who installs from PyPI resolves the dependencies again.
A lockfile protects the build. Only a bound in the metadata protects an adopter.

This test reads the metadata that an adopter resolves against. It fails on each runtime
requirement that leaves the next major version open.
"""
from __future__ import annotations

import re
import tomllib
from pathlib import Path

PYPROJECT = Path(__file__).resolve().parent.parent.parent / "pyproject.toml"

# A bound that closes the CURRENT major: `<2`, `<2.0`, `<2.0.0`, or `~=1.2` / `==1.*`.
_BOUNDED = re.compile(r"<\s*\d|~=|==\s*\d+\.\*")


# `dev` is exempt: nobody installs it from PyPI to USE proximo. `uv sync --extra dev` resolves
# it against the committed uv.lock, which pins exact versions with hashes. Thus a breaking
# major of a dependency cannot reach a contributor in the way that it reaches an adopter.
# The test checks each extra that an ADOPTER can type (`[a2a]`, `[rest]`, `[mcp-stdio]`,
# `[mcp-http]`).
_LOCK_PROTECTED = {"dev"}


def _requirements() -> list[tuple[str, str]]:
    data = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    out: list[tuple[str, str]] = [("dependencies", r) for r in data["project"]["dependencies"]]
    for extra, reqs in (data["project"].get("optional-dependencies") or {}).items():
        if extra in _LOCK_PROTECTED:
            continue
        out += [(f"optional-dependencies.{extra}", r) for r in reqs]
    return out


def test_every_runtime_requirement_bounds_its_major():
    unbounded = [f"{where}: {req}" for where, req in _requirements()
                 if not _BOUNDED.search(req)]
    assert not unbounded, (
        "these requirements leave the next major version open, so a breaking release by an "
        "upstream project silently breaks every new install off PyPI — bound the major "
        "(e.g. 'mcp>=2.3.0,<3'):\n  " + "\n  ".join(unbounded)
    )


def test_the_cryptography_floor_excludes_the_bleichenbacher_range():
    """The floor of `cryptography` is above the range that GHSA-g6cj-pr64-35w5 affects.

    GHSA-g6cj-pr64-35w5 (HIGH) affects `cryptography>=44.0.0,<50.0.0`. A requirement such as
    `cryptography>=49.0.0,<50` holds each install of an extra INSIDE the affected range, with no
    resolution path to the patched 50.0.0.

    `test_every_runtime_requirement_bounds_its_major` cannot catch that: it asks only whether
    SOME upper bound closes the next major. A floor of `>=49.0.0` or of `>=44.0.0` leaves that
    test green. The ceiling stops a breaking major of the dependency. The floor excludes a
    range that is known to be vulnerable. Each has its own test.

    The floor is a version literal and not a live advisory lookup: this test must fail offline
    and in CI, with no network service. Raise the floor here when a new advisory requires it.
    Do not lower it to make a resolution problem go away.
    """
    floor = (50, 0, 0)
    offenders: list[str] = []
    for where, req in _requirements():
        name, _, spec = req.partition(">=")
        if name.strip().split("[")[0] != "cryptography":
            continue
        got = tuple(int(p) for p in spec.split(",")[0].strip().split(".") if p.isdigit())
        if got < floor:
            offenders.append(f"{where}: {req}")
    assert not offenders, (
        "these extras admit a cryptography version inside GHSA-g6cj-pr64-35w5's affected range "
        f"(>=44.0.0,<50.0.0) — the floor must stay at or above {'.'.join(map(str, floor))}:\n  "
        + "\n  ".join(offenders)
    )


# The one mcp major that this build runs: 2.x only (Proximo supports only the latest major). The
# full suite proves it on the locked release. A new major joins this set only with its port, never
# because the resolver found it.
SUPPORTED_MAJORS = {"mcp": {2}}
# The floor is the release the lock pins and the suite runs on. The suite runs on no lower 2.x.
MCP_FLOOR = "2.3.0"


def test_the_mcp_bounds_admit_exactly_the_supported_majors():
    """Not a substring check: a check such as `"<2" in req` passes `<2.5`, which admits a
    release of the major 2. A substring does not say what a range admits. `packaging` evaluates
    the real specifier. The test holds three properties:
    - the range admits the supported major
    - the floor stays at the locked release (the range admits nothing below it, and no 1.x)
    - the range excludes the next major, on which the suite does not run, and its prereleases"""
    from packaging.requirements import Requirement

    declared = {where: Requirement(r) for where, r in _requirements() if Requirement(r).name == "mcp"}
    # each MCP door is an extra with the name of its door, and no other install brings the SDK
    assert set(declared) == {"optional-dependencies.mcp-stdio", "optional-dependencies.mcp-http"}
    assert len({str(req.specifier) for req in declared.values()}) == 1, declared
    spec = declared["optional-dependencies.mcp-stdio"].specifier

    for major in sorted(SUPPORTED_MAJORS["mcp"]):
        assert spec.contains(f"{major}.99.0"), (
            f"mcp major {major} is suite-proven supported but the declared range {spec} "
            f"excludes it")
    assert spec.contains(MCP_FLOOR), (
        f"the range {spec} excludes the floor {MCP_FLOOR} itself, the release the lock pins "
        "and the suite runs on")
    assert not spec.contains("2.2.9"), (
        f"the range {spec} admits releases below the floor {MCP_FLOOR}, which no suite ran on")
    assert not spec.contains("1.99.0"), (
        f"the range {spec} admits mcp 1.x, which Proximo does not support")
    next_major = max(SUPPORTED_MAJORS["mcp"]) + 1
    assert not spec.contains(f"{next_major}.0.0"), (
        f"the unproven mcp {next_major}.x is admitted by {spec}: a new major can remove what Proximo imports")
    assert not spec.contains(f"{next_major}.0.0rc1", prereleases=True), (
        f"a prerelease of mcp {next_major}.x slips through {spec}")


def test_the_install_with_no_extra_needs_the_client_of_the_proxmox_api_and_nothing_more():
    """The engine and the shell door run on `httpx`. Each door that serves is an extra with the name
    of its door (`docs/NAMES.md`)."""
    from packaging.requirements import Requirement

    data = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]
    assert [Requirement(r).name for r in data["dependencies"]] == ["httpx"]
    assert set(data["optional-dependencies"]) == {"a2a", "rest", "mcp-stdio", "mcp-http", "dev"}


def test_the_a2a_extra_asks_the_a2a_sdk_for_its_http_server():
    """The JSON-RPC routes of the A2A SDK need `sse-starlette`, and the SDK brings it only with its extra
    `http-server`. An install that also has the MCP library gets `sse-starlette` from that library, and
    then nothing shows that the A2A door needs it. With `[a2a]` alone and no `http-server`, the door
    does not start."""
    from packaging.requirements import Requirement

    data = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))["project"]["optional-dependencies"]
    for extra in ("a2a", "dev"):
        (sdk,) = [Requirement(r) for r in data[extra] if Requirement(r).name == "a2a-sdk"]
        assert sdk.extras == {"http-server"}, (extra, sdk.extras)
