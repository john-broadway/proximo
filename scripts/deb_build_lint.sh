#!/bin/bash
# The one place the .deb is built, linted and asserted. It builds from a fresh `git archive HEAD`
# export, lints the result and checks the package without installing it: the Depends line, the
# venv's python link and pyvenv.cfg, the bundled mcp, and that no build path leaked.
#
# For a shared host (the gitea runner) it never installs, purges or runs apt. So it needs the
# build tools already present: debhelper, dh-virtualenv, lintian, python3-all, python3-venv,
# pybuild-plugin-pyproject, python3-hatchling, git. scripts/deb_check.sh (a throwaway container)
# installs those tools, calls this script, then installs the .deb, smoke-tests and purges it.
#
# usage: scripts/deb_build_lint.sh [OUTDIR]     run from the repository root
# The built proximo_*.deb and proximo_*.changes are copied to OUTDIR (default ./deb-out) and
# stay there for the caller. dpkg-buildpackage writes to the PARENT of the source tree. So the
# export sits one level down in a temp dir under the current directory, never in the checkout
# itself. The temp dir is removed on exit (not on SIGKILL: a killed run leaves a .deb-build.*
# dir, git-ignored, for a person to delete).
set -eu -o pipefail

[ -f debian/control ] || { echo "deb_build_lint: run from the repository root" >&2; exit 2; }
for tool in dpkg-buildpackage lintian dpkg-deb py3versions git; do
    command -v "$tool" >/dev/null \
        || { echo "deb_build_lint: $tool is not on this host" >&2; exit 2; }
done

out="${1:-$PWD/deb-out}"
mkdir -p -- "$out"
out="$(cd -- "$out" && pwd)"

work="$(mktemp -d "$PWD/.deb-build.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT
src="$work/src"
mkdir "$src"
git archive HEAD | tar -x -C "$src"

(cd "$src" && dpkg-buildpackage -us -uc -b)
deb="$(ls "$work"/proximo_*_*.deb)"
[ "$(echo "$deb" | wc -l)" -eq 1 ] || { echo "deb_build_lint: expected one proximo .deb, got: $deb" >&2; exit 1; }

# Errors and warnings both fail: the package is held at zero tags.
lintian --pedantic --fail-on error,warning "$work"/proximo_*.changes

# The interpreter the package must name: this host's default python3, exactly (python3.13 on
# Debian 13). The Depends line, the venv's python link and pyvenv.cfg must all say it.
pyver="$(py3versions -d)"
case "$pyver" in python3.[0-9]*) ;; *) echo "deb_build_lint: py3versions -d gave '$pyver'" >&2; exit 1 ;; esac
depends="$(dpkg-deb -f "$deb" Depends)"
echo "Depends: $depends"
for want in "$pyver" openssh-client; do
    echo "$depends" | tr ',' '\n' | sed 's/^ *//; s/ *$//' | grep -x -- "$want" >/dev/null \
        || { echo "deb_build_lint: Depends does not name exactly '$want': $depends" >&2; exit 1; }
done
if echo "$depends" | tr ',' '\n' | sed 's/^ *//' | grep -E '^python3( |$)' >/dev/null; then
    echo "deb_build_lint: Depends names the unversioned python3: $depends" >&2
    exit 1
fi

# What ships, unpacked beside the build (nothing is installed).
payload="$work/payload"
mkdir "$payload"
dpkg-deb -x "$deb" "$payload"
venv="$payload/opt/venvs/proximo"
# bin/python3 is a chain of relative links (python3 -> python3.13 -> /usr/bin/python3.13); follow
# it to the first absolute target, which must be the system interpreter.
link="$venv/bin/python3"
for _ in 1 2 3 4 5; do
    target="$(readlink "$link")" || break
    case "$target" in /*) link="$target"; break ;; *) link="$venv/bin/$target" ;; esac
done
[ "$link" = "/usr/bin/$pyver" ] \
    || { echo "deb_build_lint: the venv's python3 does not link to /usr/bin/$pyver (ends at $link)" >&2; exit 1; }
grep -qx "executable = /usr/bin/$pyver" "$venv/pyvenv.cfg" \
    || { echo "deb_build_lint: pyvenv.cfg does not name /usr/bin/$pyver" >&2; exit 1; }
# The bundled mcp must be 2.x. Read from its dist-info METADATA: the package is built from
# input a pull request controls, so nothing in the payload is executed here, python included.
meta=("$venv"/lib/python3*/site-packages/mcp-*.dist-info/METADATA)
[ "${#meta[@]}" -eq 1 ] && [ -f "${meta[0]}" ] \
    || { echo "deb_build_lint: expected one mcp dist-info METADATA in the venv, got: ${meta[*]}" >&2; exit 1; }
mcp_version="$(sed -n '/^Version: /{s///p;q;}' "${meta[0]}")"
case "$mcp_version" in
    2.*) echo "bundled mcp $mcp_version" ;;
    *) echo "deb_build_lint: bundled mcp '$mcp_version' is not 2.x" >&2; exit 1 ;;
esac

# The build tree's path must not have leaked into what ships. grep takes a fixed string, because
# the path holds dots. It takes -a so that it searches a binary too: .pyc and .so files carry
# paths, and -I would skip them. grep: 0 = found a leak, 1 = clean, 2 = it could not look (which is not clean).
leak_rc=0
grep -rlaF -- "$src" "$payload" || leak_rc=$?
case "$leak_rc" in
    0) echo "deb_build_lint: the build path $src leaked into the package" >&2; exit 1 ;;
    1) ;;
    *) echo "deb_build_lint: the leak check could not run (grep exit $leak_rc)" >&2; exit 1 ;;
esac

# A second run must never leave two builds side by side in the output dir.
rm -f -- "$out"/proximo_*.deb "$out"/proximo_*.changes
cp -- "$deb" "$work"/proximo_*.changes "$out"/
echo "deb_build_lint: built, linted, Depends, venv and leak checked: $(basename "$deb") -> $out"
