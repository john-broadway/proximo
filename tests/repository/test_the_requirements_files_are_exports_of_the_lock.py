"""requirements/{runtime,dev,fuzz}.txt are exports of uv.lock, and this test fails when they drift.

CI and the Dockerfile install with `pip --require-hashes` against these files. A stale
export silently pins a dependency set that is not the set of the lock. This test re-exports from
uv.lock and compares the requirement lines (header comments carry the generating command/path, so
only non-comment content is compared). Skips where uv isn't installed (the pip-installed
CI env); the dev environment and the release gate both run it with uv present.
"""
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import _requirements_stamp  # noqa: E402  — stdlib-only input-hash stamp for build.txt/sbom.txt

# Scoped per-test, NOT module-level. A module-level skipif here would also disable the
# tracked-lockfile guard below, which needs git and not uv. That guard is the one that
# has to run in an environment with no uv.
_needs_uv = pytest.mark.skipif(shutil.which("uv") is None, reason="uv not installed")
_needs_git = pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")

_EXPORTS = {
    "runtime.txt": ["--no-dev", "--extra", "mcp-stdio", "--no-emit-workspace"],
    "dev.txt": ["--extra", "dev", "--no-emit-workspace"],
    "fuzz.txt": ["--only-group", "fuzz", "--no-emit-workspace"],
}


def _content_lines(text: str) -> list[str]:
    return [ln for ln in text.splitlines() if ln and not ln.lstrip().startswith("#")]


@_needs_uv
@pytest.mark.parametrize("name", sorted(_EXPORTS))
def test_requirements_export_matches_uv_lock(name, tmp_path):
    committed = REPO_ROOT / "requirements" / name
    assert committed.exists(), f"requirements/{name} missing — run scripts/generate_requirements.sh"

    out = tmp_path / name
    # --frozen: export from the lock AS COMMITTED. Without it a stale lock is silently
    # re-resolved first, and the test then compares the export against a lock that nobody
    # reviewed: it would pass while the pins move.
    subprocess.run(  # noqa: S603 — fixed argv
        ["uv", "export", "--frozen", *_EXPORTS[name],  # noqa: S607
         "--format", "requirements-txt", "-o", str(out)],
        cwd=REPO_ROOT, check=True, capture_output=True,
    )
    assert _content_lines(committed.read_text()) == _content_lines(out.read_text()), (
        f"requirements/{name} has drifted from uv.lock — run scripts/generate_requirements.sh "
        f"and commit the result."
    )


@_needs_git
def test_uv_lock_is_tracked_by_git():
    """The lock is the first link in the chain that ships the container.

    uv.lock -> generate_requirements.sh -> hash-pinned requirements/*.txt -> `pip
    --require-hashes` -> image + SBOM. If the lock is untracked it exists on exactly one
    machine, and every other clone regenerates those pins from a fresh resolution. That
    resolution can move packages, the shipped runtime included, and nobody can reproduce the
    committed exports.

    Being a library and committing a lock are not in tension. The lock never enters the
    wheel, so no `pip install proximo-proxmox` consumer is constrained by it.
    """
    tracked = subprocess.run(  # noqa: S603 — fixed argv
        ["git", "ls-files", "--error-unmatch", "uv.lock"],  # noqa: S607
        cwd=REPO_ROOT, capture_output=True,
    )
    assert tracked.returncode == 0, (
        "uv.lock is not tracked by git. requirements/*.txt are exports of it, so an "
        "untracked lock makes every committed pin unreproducible off this one machine. "
        "Remove the uv.lock line from .gitignore and commit the lock."
    )


def test_compiled_requirements_input_stamps_match():
    """build.txt and sbom.txt are `uv pip compile` outputs, NOT uv exports. The re-export guard
    above does not cover them. Without this test, an edit to build.in or its constraint can ship a
    stale compiled pin (build.txt builds the published wheel and the container). Each carries a hash of
    its inputs; this test fails when the inputs change without a recompile. Pure stdlib + file reads, so
    unlike the export guard it runs in the pip-only `test` job too: no uv, no network, no skip.
    """
    problems = _requirements_stamp.check()
    assert not problems, "compiled-requirements input drift:\n  " + "\n  ".join(problems)


def test_the_input_stamp_actually_catches_drift(tmp_path):
    """Prove the guard bites: a copy of requirements/ with build.in mutated but NOT re-stamped must
    be reported as drift. Without this, a stamp that never fails would pass the guard above blind.
    """
    import shutil as _sh
    req = tmp_path / "requirements"
    _sh.copytree(REPO_ROOT / "requirements", req)
    (req / "build.in").write_text((req / "build.in").read_text() + "\nsomething-new\n")
    assert _requirements_stamp.check(req_dir=req), "stamp check did not notice a changed build.in"
