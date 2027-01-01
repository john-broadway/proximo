# Proximo: self-contained, sovereign, on-demand.
# The MCP client launches it per session: `docker run -i --rm ... proximo-mcp-stdio` (stdio).
# Base pinned by digest for reproducible builds; the readable tag stays for humans.
# Dependabot's `docker` ecosystem bumps the digest weekly. Trivy scans the base again
# on every push to main, and weekly. The build layer also applies Debian's current security
# patches (apt-get upgrade below). So fixes land at build time, not only on the digest bump.
# That last sentence holds ONLY while every build site passes APT_SECURITY_EPOCH: see the
# note above that RUN.
#
# NOTE for whoever reviews the next digest-bump PR: trivy.yml has no `pull_request` trigger
# (by design, fork PRs cannot hold `security-events: write`), so a base-image bump PR showing
# all-green has NOT been image-scanned. That green speaks for the tests, never for the gate
# that governs this line. Dispatch the scan yourself (gh workflow run trivy.yml
# --ref <the PR branch>) before you believe it.
#
# Two stages, so that the WHOLE dependency chain is hash-pinned (requirements/*.txt, exported
# from uv.lock). The final image carries neither the build tooling nor the source tree.
# Two stages remove only the SOURCE tree: the runtime stage installs with pip. The strip at the
# end of the runtime RUN removes pip too.

FROM python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0 AS build

WORKDIR /app
# Allow-list copy: only what the wheel build needs. The working tree is never copied
# wholesale, so a local `docker build` can't bake stray secrets (.env, keys, tokens)
# into the published image.
COPY pyproject.toml README.md LICENSE ./
COPY LICENSES/ ./LICENSES/
COPY requirements/build.txt ./requirements/build.txt
COPY src/ ./src/
# Hash-pinned build backend, then build the wheel with NO isolated env — the isolated
# env would pip-install hatchling unpinned behind our back.
# One wheel: proximo-proxmox, the governed core (src/proximo/core), the vendor client (src/proximo/vendor) and the doors (src/proximo/doors).
RUN pip install --no-cache-dir --require-hashes -r requirements/build.txt \
 && python -m build --wheel --no-isolation --outdir dist .

FROM python:3.14-slim@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0

# openssh-client powers the in-container exec edge (ssh -> pct). Everything else is bundled by pip,
# so the image is self-contained and the host stays untouched.
# `apt-get upgrade` applies Debian's current security patches at build time. So the next build
# fixes a newly-disclosed base CVE that already has a fix.
# The fix does not wait for the weekly Dependabot digest bump to carry it.
#
# The layer cache can defeat that. Every build site passes `cache-from: type=gha`, and the text of
# this RUN line never changes. So BuildKit would replay the layer until the pinned digest above
# moves or the GHA cache entry ages out. A published security fix would never rebuild it. An image
# would then ship old Debian packages while the archive has the fixes.
#
# APT_SECURITY_EPOCH prevents that. CI passes the run id, so the value differs per
# run and this layer is rebuilt. The RUN REFERENCES it and does not only declare it,
# because Docker documents the cache miss on an ARG's first USE. THIS stage declares it
# because ARG scope is per-stage: from the build stage or above the first FROM it would expand
# empty here and cache forever. CI passes run_attempt with run_id, so a "re-run all jobs" on a
# failed release gets a fresh epoch too. It does not replay the epoch that failed.
# The `=0` default is deliberate: a plain local `docker build` with no --build-arg caches this
# layer with no signal. CI is the path that ships, and CI always passes a value.
# Cost: the apt step itself. The hash-pinned pip install below is
# downstream, but it rebuilds on every release anyway, because the wheel changes each time.
# tests/repository/test_the_dockerfile_pins_one_base_digest.py holds BOTH halves: the ARG here and the build-arg at every call
# site. The call sites include a raw `docker build` and a .yaml workflow. So a new image build
# cannot quietly ship stale packages.
#
# A known limit, on purpose: trivy.yml and release.yml build with different epochs, so
# the scanned apt layer is not the byte-identical one the release ships. The gate does not
# speak for the exact bytes.
ARG APT_SECURITY_EPOCH=0
RUN echo "apt security epoch: ${APT_SECURITY_EPOCH}" \
 && apt-get update \
 && apt-get upgrade -y \
 && apt-get install -y --no-install-recommends openssh-client \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
# Runtime deps hash-pinned from the lockfile; the wheel itself installed --no-deps so
# nothing can ride in unpinned beside it.
COPY requirements/runtime.txt ./requirements/runtime.txt
COPY --from=build /app/dist/ /tmp/dist/
# ...then REMOVE the installer itself. pip carries its own vendored tree
# (`pip/_vendor/vendor.txt`), and a CVE there is a finding against this image, although none of
# it is a Proximo dependency.
# The runtime never installs anything, so pip is pure attack surface and pure CVE surface here.
# `pip uninstall -y` exits 0 on an absent package, so this holds whatever the base ships.
# pip goes LAST, because the earlier uninstalls need it.
RUN pip install --no-cache-dir --require-hashes -r requirements/runtime.txt \
 && pip install --no-cache-dir --no-deps /tmp/dist/*.whl \
 && rm -rf /tmp/dist \
 && pip uninstall -y setuptools wheel \
 && pip uninstall -y pip

# MCP stdio server — no daemon, no open port. Launched on demand by the client.
# The MCP registry checks this label against the `name` of server.json before it lists the image.
LABEL io.modelcontextprotocol.server.name="io.github.john-broadway/proximo-proxmox"
ENTRYPOINT ["proximo-mcp-stdio"]
