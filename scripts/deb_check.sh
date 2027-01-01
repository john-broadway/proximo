#!/bin/bash
# Build the .deb from this tree, lint it, install it, run its smoke test, purge it, and prove
# the purge left nothing. Meant for a clean Debian 13 (trixie) container as root, which is how
# CI and the release run it: `docker run --rm -v "$PWD":/w -w /w debian:13 bash scripts/deb_check.sh`.
# It installs and purges a real package, so never run it on a workstation.
#
# The build, the lint and every check of the package itself live in scripts/deb_build_lint.sh and
# only there. Those checks are: Depends, the venv's python, the bundled mcp, the build-path leak. This script
# adds what needs a real install: the build dependencies, the install, the smoke test, the purge.
#
# usage: scripts/deb_check.sh [OUTDIR]     the built .deb is copied to OUTDIR (default ./deb-out)
set -eu -o pipefail

OUT="${1:-$PWD/deb-out}"
SRC="$PWD"
export DEBIAN_FRONTEND=noninteractive

[ "$(id -u)" -eq 0 ] || { echo "deb_check: run as root, in a throwaway Debian 13 container" >&2; exit 2; }
[ -f debian/control ] || { echo "deb_check: run from the repository root" >&2; exit 2; }

apt-get update -qq
apt-get install -y -qq --no-install-recommends \
    build-essential devscripts equivs lintian autopkgtest ca-certificates git

# The mounted checkout is owned by another user than this container's root, and git refuses to
# read it without being told.
git config --global --add safe.directory "$SRC"

# The build dependencies, straight from debian/control (mk-build-deps writes its meta-package
# into the current directory, so it runs in a scratch one).
scratch="$(mktemp -d)"
(cd "$scratch" && mk-build-deps --install --remove \
    --tool 'apt-get -y -qq --no-install-recommends' "$SRC/debian/control")
rm -rf "$scratch"

bash scripts/deb_build_lint.sh "$OUT"
deb="$(ls "$OUT"/proximo_*_*.deb)"
[ "$(echo "$deb" | wc -l)" -eq 1 ] || { echo "deb_check: expected one proximo .deb in $OUT, got: $deb" >&2; exit 1; }

apt-get install -y -qq "$deb"

for c in proximo-mcp-stdio proximo-mcp-http proximo-rest proximo-a2a proximo-shell proximo; do
    [ -x "/usr/bin/$c" ] || { echo "deb_check: /usr/bin/$c is not there after install" >&2; exit 1; }
done
# Capture first, so a non-zero exit from the command itself fails here (and no grep -q closes a
# pipe early under pipefail).
help_out="$(proximo-mcp-stdio --help)"
printf '%s\n' "$help_out" | grep 'serve the MCP door on standard input and output' >/dev/null \
    || { echo "deb_check: proximo-mcp-stdio --help does not describe the MCP door" >&2; exit 1; }

# The package's own smoke test, the one autopkgtest runs.
sh debian/tests/smoke

apt-get purge -y -qq proximo
for p in /opt/venvs/proximo /usr/bin/proximo-mcp-stdio /usr/bin/proximo-mcp-http /usr/bin/proximo-rest \
         /usr/bin/proximo-a2a /usr/bin/proximo-shell /usr/bin/proximo; do
    if [ -e "$p" ] || [ -L "$p" ]; then
        echo "deb_check: $p is still there after purge" >&2
        exit 1
    fi
done
echo "deb_check: built, linted, installed, smoke-tested, purged clean: $(basename "$deb")"
