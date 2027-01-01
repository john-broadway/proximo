#!/usr/bin/env bash
# proximo release tool: make the MECHANICAL parts of a release deterministic.
#
# Sets the version in each place that version_tools.py writes (pyproject, __init__, server.json, the man page),
# then runs the local gate (each check below). Writes NO prose:
# the CHANGELOG entry stays yours. NEVER pushes: it stops at "ready".
#
# Usage: scripts/release.sh X.Y.Z     e.g.  scripts/release.sh 0.7.0
set -uo pipefail

V="${1:-}"
[ -n "$V" ] || { printf 'usage: release.sh X.Y.Z\n' >&2; exit 2; }

# The version must LOOK like a version before anything else: version_tools writes what it
# gets into each version file, a plain word too. Shape first:
printf '%s' "$V" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+([a-z0-9.-]*)?$' \
  || { printf 'release: refusing "%s" — not an X.Y.Z version.\n' "$V" >&2; exit 1; }
# Honest semver: pre-1.0 stays 0.x; a major>=1 must be intentional.
case "$V" in
  0.*) : ;;
  *)
    if [ "${PROXIMO_RELEASE_FORCE_MAJOR:-}" != "1" ]; then
      printf 'release: refusing "%s" — pre-1.0 discipline keeps it 0.x; set PROXIMO_RELEASE_FORCE_MAJOR=1 to override.\n' "$V" >&2
      exit 1
    fi ;;
esac

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT" || { printf 'release: cannot cd to repo root\n' >&2; exit 1; }

printf '== release: setting version %s ==\n' "$V"
uv run python scripts/version_tools.py set "$V" || { printf 'release: version set failed\n' >&2; exit 1; }

if ! grep -q "## \[$V\]" CHANGELOG.md; then
  printf 'release: NOTE — CHANGELOG.md has no "## [%s]" entry yet. Write it (your words) before tagging.\n' "$V"
fi

printf '\n== gate ==\n'
RC=0
uv run python scripts/version_tools.py check || RC=1
# Hash-pinned lockfiles must match uv.lock: CI/Docker install them with --require-hashes.
./scripts/generate_requirements.sh >/dev/null 2>&1 || { printf 'release: generate_requirements.sh failed\n' >&2; RC=1; }
# Diff uv.lock too: a lock rewritten so its EXPORTS coincide (same pins, different lock metadata)
# would otherwise pass unreviewed, since --frozen exports from whatever lock is committed.
git diff --exit-code --stat requirements/ uv.lock || { printf 'release: requirements/ or uv.lock drifted — commit the regenerated files.\n' >&2; RC=1; }
# docs/door-contract.json is the six tools as the door gives them. This step builds the contract from
# the door and refuses if the committed file differs. It writes a file only if none is there, and the diff below finds that.
uv run python scripts/generate_door_contract.py >/dev/null 2>&1 || { printf 'release: docs/door-contract.json is not the door: run scripts/generate_door_contract.py and read what it says.\n' >&2; RC=1; }
# TOOLS.md is generated from that file and the version: regenerate and fail on drift.
uv run python scripts/generate_tools_page.py >/dev/null 2>&1 || { printf 'release: generate_tools_page.py failed\n' >&2; RC=1; }
git diff --exit-code --stat docs/TOOLS.md docs/door-contract.json || { printf 'release: docs/TOOLS.md or docs/door-contract.json drifted — commit the regenerated file.\n' >&2; RC=1; }
uv run ruff check . || RC=1   # full repo — match CI's `ruff check .` (src+tests+scripts), not a subset
# pyright over src ([tool.pyright]), against the lock's mcp major. README says "pyright clean",
# so a release checks it.
uv run pyright || RC=1
# Bare `pytest`, not `python -m pytest`: the latter puts the repo root on sys.path, so a
# `from tests.foo import ...` passes here and fails on CI, which runs bare.
uv run pytest tests/repository/test_the_version_is_the_same_in_each_place.py -q || RC=1
# THE NO-PROJECT JOB. Public CI's requirements-drift job runs this tree's tests with
# `uv run --no-project --with pytest` (no proximo installed). From THIS dir the command lies:
# the project .venv is bound anyway. So a conftest that imports proximo passes here and errors
# every test there. The required checks then refuse the publish.
# Run it the way CI meets it: a fresh clone, a fresh env.
NPTMP="$(mktemp -d)"
if git clone -q "$ROOT" "$NPTMP/tree" 2>/dev/null; then
  ( cd "$NPTMP/tree" && UV_PROJECT_ENVIRONMENT="$NPTMP/env" uv run --no-project --with pytest \
      pytest tests/repository/test_the_requirements_files_are_exports_of_the_lock.py -q -p no:cacheprovider ) \
    || { printf 'release: the no-project drift job (public CI shape) is RED on a clean clone of HEAD.\n' >&2; RC=1; }
else
  printf 'release: could not clone HEAD for the no-project check\n' >&2; RC=1
fi
rm -rf "$NPTMP"
# SAY WHAT THE NEXT GATE IS LOOKING AT. release_leak_audit reads git HEAD (git ls-tree /
# git show <ref>:<path>), never the working tree. This script's FIRST action rewrites the
# version files, so on the first pass the tree is always dirty. The audit below then always
# judges a tree that predates the release: the entry you just wrote, and any fix you just
# made, are invisible to it until committed. It cannot refuse on dirt (it made the dirt), so
# it says so instead. A clean verdict over the wrong subject proves nothing.
if [ -n "$(git status --porcelain 2>/dev/null)" ]; then
  printf 'release: NOTE — the leak audit below reads git HEAD; this tree has %s uncommitted path(s),\n' \
    "$(git status --porcelain | wc -l | tr -d ' ')" >&2
  printf 'release:        which it CANNOT see. Commit, then re-run this gate before believing it.\n' >&2
fi
uv run python scripts/release_leak_audit.py audit || RC=1   # model the public tree; refuse internal-infra leaks
# Public CI also runs gitleaks (entropy rules our leak-audit doesn't model: a mixed-case test
# sentinel can fail there). Run the same scan over the modeled public tree when available.
if command -v gitleaks >/dev/null 2>&1; then
  GLTMP="$(mktemp -d)"
  if T="$(uv run python scripts/release_leak_audit.py build-tree 2>/dev/null | tail -1)" \
     && git archive "$T" | tar -x -C "$GLTMP"; then
    gitleaks detect --no-git --source "$GLTMP" --exit-code=2 || RC=1
  else
    printf 'release: could not model the public tree for gitleaks\n' >&2; RC=1
  fi
  rm -rf "$GLTMP"
else
  printf 'release: WARNING — gitleaks not installed; public CI runs it and WILL fail on entropy hits this gate never saw.\n' >&2
fi

printf '\n----------------------------------------\n'
if [ "$RC" -eq 0 ]; then
  cat <<EOF
release: v$V set, gate GREEN.
NEXT (a push to a public remote needs the owner's go):
  1. write the CHANGELOG [$V] entry (human prose)
  2. commit, then: git tag v$V
       internal gitea:  git push origin main && git push origin v$V
       NEVER --tags. It pushes every local tag. One old tag that differs rejects the push
       each time, also after main has landed.
  3. build the curated public commit (strips .gitea/, refuses leaks):
       git fetch github            # the commit is parented on github/main; a STALE local ref
                                   # mints a commit git will simply refuse to FF at step 6,
                                   # and then the mint must run again.
       T=\$(uv run python scripts/release_leak_audit.py build-tree) || exit 1
       M=\$(uv run python scripts/public_commit_message.py $V) || exit 1   # the CHANGELOG entry IS the reason
       C=\$(printf '%s' "\$M" | git commit-tree "\$T" -p github/main -F -)
  4. THE STAGING LANE:
     required status checks STAY on public main. Never lift the protection: there is
     no admin lane, and this lane is the only way. The curated commit is minted fresh,
     so the required checks have never seen its sha; a PR carries them onto that exact sha, then main fast-forwards on
     their strength:
       git push github "\$C:refs/heads/staging-v$V"
       gh pr create -R john-broadway/proximo --base main --head staging-v$V \\
         --title "release lane: green v$V on its own sha" \\
         --body "Staging PR: greens the curated sha; main FFs onto it; never merged via the button."
     Read the LIVE required set (gh api repos/john-broadway/proximo/branches/main/protection/required_status_checks)
     and wait until every context concludes success on \$C. A \`skipped\` conclusion also
     satisfies a direct FF. On duplicate check-runs the LATEST started is the verdict. A red here is the finding: fix on
     gitea, mint again, start over. The tree is the identity: never force anything.
  5. record the proven tree (the box pre-push guard, stage 0b guard.requireProvenTree,
     refuses public main without it):
       echo "\$(git rev-parse "\$C^{tree}")  <PR url>" >> "\$(git rev-parse --git-dir)/proven-trees"
  6. git push github "\$C:main"          # direct FF on the sha's own green checks, NEVER --force
     If the FF is refused naming a context that never RAN (absent, not skipped):
       gh workflow run ci.yml -R john-broadway/proximo --ref staging-v$V   # makes it run on this sha
     Read the FF back before believing it (ask the API, not a local ref):
       gh api repos/john-broadway/proximo/git/ref/heads/main --jq .object.sha   # must answer \$C
     then DELETE the staging ref (off-main-ref law; the PR auto-closes as merged):
       git push github ":refs/heads/staging-v$V"
  7. tag the PUBLIC line: the curated commit, never the local tag:
       git push github "\$C:refs/tags/v$V"
       The local tag points at the INTERNAL line; pushing it publishes every internal
       commit, the whole history.
  8. gh release create v$V --target "\$C" --title "v$V: <the one-line reason>" --notes-file <notes>
       # fires the signed GHCR build (trivy scans on the push to main, and has no
       # pull_request trigger, by design). A bare version number is not a title: say the reason,
       # and never write --title "\$TAG" in a script.
       # End the notes with a "## Where to read more" block.
  9. approve the gated PyPI publish job     (the owner's click; tokenless OIDC)
release.sh never pushes.
EOF
else
  printf 'release: GATE NOT GREEN — fix findings above before tagging.\n'
fi
exit "$RC"
