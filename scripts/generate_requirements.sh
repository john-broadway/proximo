#!/usr/bin/env bash
# Regenerate the hash-pinned lockfiles in requirements/: the files CI, the release
# workflows, and the Dockerfile install with `pip --require-hashes`.
#
#     runtime.txt  <- uv.lock (base deps and the mcp-stdio extra; the image + the wheel-SBOM env)
#     dev.txt      <- uv.lock (base + dev extra; CI test env)
#     fuzz.txt     <- uv.lock (the fuzz dependency group only: atheris; the fuzz workflow installs it)
#     build.txt    <- build.in  (build backend: build/hatchling/editables), pinned
#                     consistently with dev.txt so the two files co-install
#     sbom.txt     <- sbom.in   (cyclonedx-bom), pinned consistently with runtime.txt
#
# Run after ANY dependency change (pyproject, uv lock), and COMMIT uv.lock alongside these
# files: the lock is tracked. A lock that moves without its exports is the
# drift this guards against. CI and the image then install a version that the lock does not name.
# tests/repository/test_the_requirements_files_are_exports_of_the_lock.py fails when an export drifts from uv.lock
# and when the lock is untracked. The ci.yml `requirements-drift` job runs that guard in an
# environment that has uv, because the `test` job installs with pip and skips it.
# release.sh regenerates each file in its gate and refuses a diff.
set -euo pipefail
cd "$(dirname "$0")/.."

# --frozen: export from uv.lock AS COMMITTED. Without it a stale lock is silently re-resolved
# first, so the exports would track a lock nobody reviewed. Matches
# tests/repository/test_the_requirements_files_are_exports_of_the_lock.py.
# runtime.txt is what the container image installs. The image runs the MCP door on standard input
# and output, so the export has that extra.
uv export --frozen --no-dev --extra mcp-stdio --no-emit-workspace --format requirements-txt -o requirements/runtime.txt
uv export --frozen --extra dev --no-emit-workspace --format requirements-txt -o requirements/dev.txt
uv export --frozen --only-group fuzz --no-emit-workspace --format requirements-txt -o requirements/fuzz.txt
uv pip compile --generate-hashes --universal -c requirements/dev.txt requirements/build.in -o requirements/build.txt
uv pip compile --generate-hashes --universal -c requirements/runtime.txt requirements/sbom.in -o requirements/sbom.txt
# Stamp build.txt/sbom.txt with a hash of their inputs (.in + constraint). Then the offline drift
# guard in tests/repository/test_the_requirements_files_are_exports_of_the_lock.py fails if an input
# changes and nobody compiles again. (uv export files are guarded by re-export; the stamp is the guard of these `uv pip compile` outputs.)
python3 scripts/_requirements_stamp.py stamp
