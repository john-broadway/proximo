"""The Debian package builds, and a package that stops building fails here.

Proxmox runs on Debian, and proximo ships a .deb. A package that nothing builds can keep a current
changelog and be broken. These are the static checks. The real proof (build, lintian, install, smoke test,
purge) is `scripts/deb_check.sh`, which runs in a Debian 13 container. The `deb` job in the GitHub
ci.yml and the release workflow run it. It calls `scripts/deb_build_lint.sh`, the one copy of the
build, lint and package assertions, which the gitea CI also runs on its host. Here we hold
that the package's declarations agree with the project's and that the jobs exist, run that script, and are pinned.

Every check reads the DIRECTIVES of a file, never its comments: a comment that says
"--require-hashes" or "continue-on-error" must not satisfy or trip a check.
"""
from __future__ import annotations

import re
import shlex
import tomllib
from pathlib import Path

import pytest

from proximo.doors import shell as shell

ROOT = Path(__file__).resolve().parent.parent.parent
_GITHUB_CI = ROOT / ".github" / "workflows" / "ci.yml"
_GITEA_CI = ROOT / ".gitea" / "workflows" / "ci.yml"
_RELEASE = ROOT / ".github" / "workflows" / "release-pypi.yml"
# The public mirror strips `.gitea/` (scripts/release_leak_audit.py). So a test of the internal CI
# file runs on the internal tree and says why it does not on the public one. The whole folder is the
# sign, not the file: an internal tree whose ci.yml went missing still fails, loudly.
_INTERNAL_CI = pytest.mark.skipif(not (ROOT / ".gitea").is_dir(),
                                  reason="the public tree carries no .gitea/; the internal tree tests it")
_DIGEST = re.compile(r"debian:13@sha256:[0-9a-f]{64}")


def _text(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


def _directives(text: str) -> str:
    """The text with comments gone: whole-line comments and a trailing ` # ...` on a line."""
    out = []
    for ln in text.splitlines():
        if ln.lstrip().startswith("#"):
            continue
        out.append(re.sub(r"\s+#.*$", "", ln))
    return "\n".join(out)


def _logical(text: str) -> list[str]:
    """Directive lines with backslash continuations joined, whitespace squeezed."""
    joined = re.sub(r"\\\n\s*", " ", _directives(text))
    return [re.sub(r"\s+", " ", ln).strip() for ln in joined.splitlines() if ln.strip()]


def _head(workflow: Path) -> str:
    """A workflow's directives before `jobs:` (triggers and workflow-level permissions)."""
    return _directives(workflow.read_text(encoding="utf-8").split("\njobs:\n", 1)[0])


def _job(workflow: Path, name: str) -> str:
    """One job's own directives: from its two-space key to the next one, comments dropped."""
    body = _directives(workflow.read_text(encoding="utf-8").split("\njobs:\n", 1)[1])
    out: list[str] = []
    inside = False
    for ln in body.splitlines():
        head = re.fullmatch(r"  ([A-Za-z0-9_-]+):\s*", ln)
        if head:
            inside = head.group(1) == name
        elif inside:
            out.append(ln)
    assert out, f"{workflow.name} has no job {name!r}"
    return "\n".join(out)


def _pyproject() -> dict:
    return tomllib.loads(_text("pyproject.toml"))


def _floor() -> str:
    floor = re.fullmatch(r">=\s*(\d+\.\d+)", _pyproject()["project"]["requires-python"])
    assert floor, "requires-python is no longer a plain '>=X.Y' floor: teach this test the new shape"
    return floor.group(1)


def _depends() -> str:
    dep = re.search(r"(?ms)^Depends:(.*?)(?=^\S)", _directives(_text("debian/control")))
    assert dep, "debian/control has no Depends line"
    return dep.group(1)


def _recipes(text: str) -> dict[str, list[str]]:
    """A makefile's targets mapped to their recipe lines (tab-indented, continuations joined,
    comments dropped). A recipe line is only ever counted under the target it sits in."""
    joined = re.sub(r"\\\n\s*", " ", _directives(text))
    out: dict[str, list[str]] = {}
    cur = None
    for ln in joined.splitlines():
        if ln.startswith("\t"):
            if cur is not None:
                out[cur].append(re.sub(r"\s+", " ", ln).strip())
        elif m := re.match(r"([\w%.-]+):(?!=)", ln):
            cur = m.group(1)
            out.setdefault(cur, [])
        elif ln.strip():
            cur = None
    return out


def _tok(line: str) -> list[str]:
    lex = shlex.shlex(line, posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    return list(lex)


def _script(rel: str) -> list[list[str]]:
    """Every command of a shell script as tokens (quote-aware, comments dropped)."""
    return [_tok(c) for c in _command_lines(_text(rel))]


# Commands whose failure is the check. No `||` may ever sit on the same command as one of these.
_GUARDED = {"lintian", "dpkg-buildpackage", "dpkg-deb", "apt-get", "proximo", "py3versions",
            "mk-build-deps", "smoke"}


def _no_fallbacks(cmds: list[list[str]], where: str) -> None:
    for t in cmds:
        assert not (t[:2] == ["set", "+e"] or t[:2] == ["set", "+o"]), f"{where}: {t}"
        if "||" not in t:
            continue
        left = " ".join(t[: t.index("||")])
        hit = [g for g in _GUARDED if re.search(rf"(?<![\w/-]){re.escape(g)}(?![\w/-])", left)]
        assert not hit, f"{where}: `||` on a guarded command {hit}: {' '.join(t)}"
        right = t[t.index("||") + 1:]
        if t[0] == "if":  # `if [ -e a ] || [ -L a ]; then ... exit`: a test, not a fallback
            continue
        assert "exit" in right or right == ["break"] or right == ["leak_rc=$?"], \
            f"{where}: a `||` fallback that does not stop the script: {' '.join(t)}"


def test_the_package_depends_on_the_exact_python_the_venv_links_to() -> None:
    """A venv whose bin/python3 points at the unversioned /usr/bin/python3 under
    `Depends: python3 (>= 3.13)` breaks when the default python3 of Debian moves past 3.13."""
    depends = [d.strip() for d in _depends().replace("\n", " ").split(",") if d.strip()]
    assert "${proximo:Python}" in depends, "Depends must carry the build-time versioned python"
    assert not [d for d in depends if re.match(r"python3(\s|\(|$)", d)], depends
    rules = _logical(_text("debian/rules"))
    assert any(re.fullmatch(r"PYVER := \$\(shell py3versions -d\)", ln) for ln in rules), \
        "the python is not derived from the build host's default (py3versions -d)"
    assert "PYTHON := /usr/bin/$(PYVER)" in rules
    targets = _recipes(_text("debian/rules"))
    assert "override_dh_gencontrol" in targets, "the override_dh_gencontrol target is gone"
    assert targets["override_dh_gencontrol"] == ["dh_gencontrol -- -Vproximo:Python=$(PYVER)"], \
        "the substvar the Depends line needs is not set by override_dh_gencontrol"
    assert "override_dh_virtualenv" in targets
    venv = [ln for ln in targets["override_dh_virtualenv"] if ln.startswith("dh_virtualenv ")]
    assert len(venv) == 1 and "--python=$(PYTHON)" in venv[0].split(), venv
    code = "\n".join(rules)
    assert not re.search(r"/usr/bin/python3(?![\w.])", code), "an unversioned /usr/bin/python3 in rules"
    assert not re.search(r"python3\.\d+", code), "a hardcoded python3.X in rules"


def test_the_build_refuses_an_interpreter_below_the_projects_floor() -> None:
    """The floor check is the FIRST command of the target that builds the venv, and it is exactly
    `$(PYTHON) -c 'import sys; sys.exit(sys.version_info < (MAJOR, MINOR))'`: weakened with
    `and 0`, moved to another target or reordered after the build, it fails here."""
    major, minor = _floor().split(".")
    recipe = _recipes(_text("debian/rules")).get("override_dh_virtualenv")
    assert recipe, "debian/rules has no override_dh_virtualenv target"
    assert shlex.split(recipe[0]) == [
        "$(PYTHON)", "-c", f"import sys; sys.exit(sys.version_info < ({major}, {minor}))"], recipe[0]
    assert recipe[1].startswith("dh_virtualenv "), "the floor check must run before the venv is built"
    elsewhere = [t for t, r in _recipes(_text("debian/rules")).items()
                 if t != "override_dh_virtualenv" and any("sys.version_info" in ln for ln in r)]
    assert elsewhere == [], f"a second floor check in {elsewhere}"


def test_the_changelog_tops_at_the_projects_version() -> None:
    top = re.match(r"proximo \(([^-)]+)-\d+\) ", _text("debian/changelog"))
    assert top, "debian/changelog does not open with a proximo entry"
    assert top.group(1) == _pyproject()["project"]["version"]


def test_every_changelog_entry_has_its_trailer() -> None:
    """lintian's syntax-error-in-debian-changelog: an entry with no ` -- name  date` line."""
    entries = re.split(r"(?m)^(?=proximo \()", _text("debian/changelog"))[1:]
    bare = [e.splitlines()[0] for e in entries if not re.search(r"(?m)^ -- .+>  \w{3}, ", e)]
    assert bare == []


def test_the_smoke_test_expects_the_shell_doors_status_for_an_unreachable_product() -> None:
    assert shell.EXIT_VENDOR == 4
    assert "-eq 4" in _directives(_text("debian/tests/smoke"))


def test_the_venv_installs_from_the_hash_pinned_lock() -> None:
    """The real dh_virtualenv command, not a comment about it."""
    cmds = [ln for ln in _logical(_text("debian/rules")) if ln.startswith("dh_virtualenv ")]
    assert len(cmds) == 1, cmds
    assert "--requirements=requirements/runtime.txt" in cmds[0]
    assert "--extra-pip-arg=--require-hashes" in cmds[0]
    assert "--extra-pip-arg=--no-deps" in cmds[0]
    assert (ROOT / "requirements" / "runtime.txt").is_file()
    assert "dh-virtualenv" in _directives(_text("debian/control"))


def test_the_readme_states_what_the_two_ci_lanes_really_do() -> None:
    """README.Debian's two claims are checked against the workflows they describe: the gitea CI
    builds and lints the .deb as `ci`; the GitHub deb job installs, smokes and purges it."""
    readme = re.sub(r"\s+", " ", _text("debian/README.Debian"))
    top = re.match(r"proximo \(([^-)]+)-\d+\) ", _text("debian/changelog"))
    assert top and f"{top.group(1)}-1 tree" in readme, "README.Debian's STATUS names another version"
    assert "gitea CI builds and lints the .deb on every run, as the unprivileged `ci` user" in readme
    assert "GitHub CI installs, smoke-tests and purges it" in readme
    assert "neither has run yet" in readme
    if (ROOT / ".gitea").is_dir():   # the public tree strips .gitea/; the internal tree checks the claim
        gitea = [c for _, r in _steps(_GITEA_CI) for c in _commands(r)]
        assert any(c[:5] == _CI_PREFIX and c[-2:] == ["bash", "scripts/deb_build_lint.sh"] for c in gitea), \
            "README says gitea builds the .deb as ci, and ci.yml does not"
    assert any(c[:2] == ["bash", "scripts/deb_check.sh"] for _, r in _steps(_GITHUB_CI) for c in _commands(r)), \
        "README says GitHub CI installs and purges it, and ci.yml does not run deb_check.sh"
    assert "scripts/deb_check.sh" in _text("debian/README.Debian")
    assert (ROOT / "scripts" / "deb_check.sh").is_file() and (ROOT / "scripts" / "deb_build_lint.sh").is_file()


def test_the_deb_script_installs_smokes_and_purges_and_builds_nothing_itself() -> None:
    """deb_check.sh holds only what needs a real install; the build and every check of the
    package live in deb_build_lint.sh, once. Each guarded command is matched as tokens."""
    cmds = _script("scripts/deb_check.sh")
    code = "\n".join(" ".join(c) for c in cmds)
    assert ["set", "-eu", "-o", "pipefail"] in cmds, "the script must fail on a failing stage of a pipeline"
    assert ["bash", "scripts/deb_build_lint.sh", "$OUT"] in cmds
    assert any("mk-build-deps" in c for c in cmds)
    assert ["sh", "debian/tests/smoke"] in cmds
    assert ["apt-get", "install", "-y", "-qq", "$deb"] in cmds
    # The purge removes exactly the package under test, nothing else.
    purges = [c for c in cmds if c[:2] == ["apt-get", "purge"]]
    assert purges == [["apt-get", "purge", "-y", "-qq", "proximo"]], purges
    # The install is checked: each command must exist in /usr/bin and be executable, or the
    # script exits.
    commands = ["proximo-mcp-stdio", "proximo-mcp-http", "proximo-rest", "proximo-a2a", "proximo-shell", "proximo"]
    each = [c for c in cmds if c[:2] == ["for", "c"]]
    assert each and each[0][3:9] == commands and each[0][9:10] == [";"], each
    assert any(c[:5] == ["[", "-x", "/usr/bin/$c", "]", "||"] and "exit" in c for c in cmds), \
        "the check that each command is in /usr/bin after install is gone"
    # And each path is checked absent after the purge.
    loop = [c for c in cmds if c[:2] == ["for", "p"]]
    assert loop and [t for t in loop[0][3:] if t != "\\"][:7] == [
        "/opt/venvs/proximo", *(f"/usr/bin/{c}" for c in commands)], loop
    assert ["help_out=$(proximo-mcp-stdio --help)"] in cmds, "--help must run on its own, so its exit counts"
    assert not [c for c in cmds if c[:2] == ["proximo-mcp-stdio", "--help"]], "--help must not run bare in a pipe"
    links = next((ROOT / "debian").glob("*.links")).read_text().splitlines()   # the one links file
    assert links[:6] == [f"opt/venvs/proximo/bin/{c} usr/bin/{c}" for c in commands], links
    for dup in ("dpkg-buildpackage", "lintian --", "py3versions", "dpkg-deb", "openssh-client",
                "pyvenv.cfg", "readlink", "m.version", "leak_rc", "grep -rlaF", "git archive"):
        assert dup not in code, f"{dup!r} is build/lint logic: it belongs in deb_build_lint.sh only"
    _no_fallbacks(cmds, "deb_check.sh")


def test_lintian_is_not_allowed_to_fail_quietly() -> None:
    cmds = _script("scripts/deb_build_lint.sh")
    lint = [c for c in cmds if c[:1] == ["lintian"]]
    # Exactly this command: any added flag (--suppress-tags, --tag-display-limit, a changed
    # severity) or another glob is a different, weaker check.
    assert lint == [["lintian", "--pedantic", "--fail-on", "error,warning", "$work/proximo_*.changes"]], lint
    _no_fallbacks(cmds, "deb_build_lint.sh")
    assert "leak_rc=0" in [c[0] for c in cmds if len(c) == 1], "the leak check must tell grep's 2 from its 1"


def test_the_leak_check_treats_a_grep_error_as_a_failure() -> None:
    text = _directives(_text("scripts/deb_build_lint.sh"))
    case = re.search(r"case \"\$leak_rc\" in(.*?)esac", text, re.S)
    assert case, "the leak check no longer inspects grep's exit status"
    arms = dict(re.findall(r"^\s*(\d|\*)\)(.*?);;", case.group(1), re.M))
    assert "exit 1" in arms["0"] and "exit 1" in arms["*"] and "exit" not in arms["1"]
    # The search itself: the build path as a FIXED string (it holds dots), binaries included
    # (-a: .pyc and .so carry paths), over the unpacked payload. Any other pattern or target
    # means the check looks at the wrong thing.
    greps = [c for c in _script("scripts/deb_build_lint.sh") if c[:1] == ["grep"] and "$src" in c]
    assert greps == [["grep", "-rlaF", "--", "$src", "$payload", "||", "leak_rc=$?"]], greps


def _pinned(job: str) -> None:
    for ref in re.findall(r"uses:\s*(\S+)", job):
        assert re.fullmatch(r"[\w./-]+@[0-9a-f]{40}", ref), f"{ref} is not pinned by full commit SHA"


def _quiet_failures(job: str, where: str) -> None:
    assert "continue-on-error" not in job, f"{where}: continue-on-error would let a red build pass"
    assert not re.search(r"\|\|\s*(true|:)\b", job), f"{where}: `|| true` swallows a failure"


def test_ci_builds_the_deb_in_a_pinned_debian_13_container_every_run() -> None:
    job = _job(_GITHUB_CI, "deb")
    assert re.search(rf"(?m)^    container: {_DIGEST.pattern}\s*$", job), \
        "the deb container is not pinned by digest"
    ci_pin = _DIGEST.search(job).group(0)
    rel_pin = _DIGEST.search(_job(_RELEASE, "deb"))
    assert rel_pin and rel_pin.group(0) == ci_pin, \
        "ci.yml and release-pypi.yml pin different containers: the release must ship what CI proved"
    assert "scripts/deb_check.sh" in job
    assert "upload-artifact" in job
    _pinned(job)
    _quiet_failures(job, "ci.yml deb")
    head = _head(_GITHUB_CI)
    assert "pull_request:" in head and "push:" in head, "the deb job must run on push and PR"
    assert not re.search(r"(?m)^    (needs|if):", job), "the deb job must run every time, ungated"


@_INTERNAL_CI
def test_the_gitea_ci_runs_the_suite_on_each_supported_python_by_name() -> None:
    """The internal canonical CI: the floor and the newest, each named, never one unnamed pick.
    It also builds and lints the .deb on the host (never installing anything there)."""
    ci = _directives(_GITEA_CI.read_text(encoding="utf-8"))
    assert "for py in 3.13 3.14" in ci
    assert 'uv sync --python "$py"' in ci
    assert 'uv run --python "$py" pytest' in ci
    assert "bash scripts/deb_build_lint.sh" in ci, "the gitea CI must build and lint the .deb"
    assert not re.search(r"apt(-get)?\s|dpkg -i|mk-build-deps", ci), "the shared runner is never installed to"
    matrix = re.search(r'python-version:\s*\[([^\]]*)\]', _directives(_GITHUB_CI.read_text("utf-8")))
    assert matrix, "the GitHub test matrix moved"
    assert re.findall(r'"([\d.]+)"', matrix.group(1)) == ["3.13", "3.14"]
    assert _floor() == "3.13"


def test_the_one_build_script_builds_lints_and_asserts_and_installs_nothing() -> None:
    """scripts/deb_build_lint.sh is the single copy: the gitea CI runs it on the host, and
    deb_check.sh calls it inside the container."""
    cmds = _script("scripts/deb_build_lint.sh")
    flat = [" ".join(c) for c in cmds]
    code = "\n".join(flat)
    assert cmds.count(["set", "-eu", "-o", "pipefail"]) == 1, "`set -eu -o pipefail` was weakened"
    assert ["git", "archive", "HEAD", "|", "tar", "-x", "-C", "$src"] in cmds
    assert any(c[:3] == ["(", "cd", "$src"] and c[3:] == ["&&", "dpkg-buildpackage", "-us", "-uc", "-b", ")"]
               for c in cmds), "the build command changed"
    assert "py3versions -d" in code
    assert "openssh-client" in code and "dpkg-deb -f $deb Depends" in code
    assert "grep -E ^python3( |$)" in code, "the bare-python3 Depends check is gone"
    assert 'pyvenv.cfg' in code and "executable = /usr/bin/$pyver" in code
    assert "readlink $link" in code
    assert "$link = /usr/bin/$pyver" in code, "the venv's python3 link target is no longer asserted"
    # The mcp version is READ from the payload's METADATA, never by running the payload's python.
    assert "mcp-*.dist-info/METADATA" in code and "sed -n '/^Version: /{s///p;q;}'" in code
    assert not [c for c in cmds if c and c[0].startswith("$venv/bin/")], "the payload's own python is executed"
    assert 'case "$mcp_version"' in _directives(_text("scripts/deb_build_lint.sh"))
    assert ["trap", "rm -rf -- \"$work\"", "EXIT"] in cmds or ["trap", "rm -rf -- $work", "EXIT"] in cmds
    assert re.search(r"cp -- \$deb \$work/proximo_\*\.changes \$out/", code), "the .deb is not left for the caller"
    # A second run replaces the first: old proximo_* files are cleared before the copy.
    rm = flat.index("rm -f -- $out/proximo_*.deb $out/proximo_*.changes")
    assert rm < next(i for i, c in enumerate(flat) if c.startswith("cp -- $deb")), "the old build is not cleared first"
    assert not re.search(r"apt-get|apt |dpkg -i|mk-build-deps", code)
    _no_fallbacks(cmds, "deb_build_lint.sh")


def test_the_release_builds_and_attaches_the_deb() -> None:
    build, attach = _job(_RELEASE, "deb"), _job(_RELEASE, "attach-deb")
    assert re.search(rf"(?m)^    container: {_DIGEST.pattern}\s*$", build), \
        "the release deb container is not pinned by digest"
    assert "scripts/deb_check.sh" in build
    assert "gh release upload" in attach and "deb-out/*.deb" in attach
    cond = re.findall(r"(?m)^    if: (.+?)\s*$", attach)
    assert cond == ["github.event_name == 'release'"], f"attach-deb's `if:` was widened: {cond}"
    _pinned(build)
    _pinned(attach)
    _quiet_failures(build, "release deb")
    _quiet_failures(attach, "release attach-deb")


def test_the_deb_is_attached_only_when_the_release_itself_went_through() -> None:
    attach = _job(_RELEASE, "attach-deb")
    needs = re.search(r"(?m)^    needs:\s*\[([^\]]*)\]", attach)
    assert needs, "attach-deb has no needs list"
    have = {n.strip() for n in needs.group(1).split(",")}
    assert {"deb", "test", "build", "publish-pypi"} <= have, have


def test_a_red_deb_stops_the_immutable_pypi_upload() -> None:
    """PyPI takes a version once and never again: a .deb that did not build must stop it before it is sent."""
    needs = re.search(r"(?m)^    needs:\s*\[([^\]]*)\]", _job(_RELEASE, "publish-pypi"))
    assert needs, "publish-pypi has no needs list"
    have = {n.strip() for n in needs.group(1).split(",")}
    assert {"build", "test", "deb"} <= have, have


def test_the_release_workflow_holds_write_permission_only_where_it_is_used() -> None:
    head = _head(_RELEASE)
    perms = re.search(r"(?ms)^permissions:\s*\n((?:[ \t]+.*\n?)*)", head + "\n")
    assert perms, "the release workflow lost its workflow-level permissions block"
    granted = dict(re.findall(r"([\w-]+):\s*(\S+)", perms.group(1)))
    assert granted == {"contents": "read"}, f"workflow-level permissions widened: {granted}"
    assert "write" not in head
    assert "permissions" not in _job(_RELEASE, "deb"), "the build job must take the read-only floor"
    attach = _job(_RELEASE, "attach-deb")
    assert re.search(r"(?m)^    permissions:", attach), "attach-deb names its own permissions"


def _steps(workflow: Path) -> list[tuple[str, str]]:
    """(name, run-text) for every step of a workflow that has a `run:`; comments dropped."""
    text = workflow.read_text(encoding="utf-8")
    out: list[tuple[str, str]] = []
    for chunk in re.split(r"(?m)^      - name: ", text)[1:]:
        name = chunk.splitlines()[0]
        m = re.search(r"(?m)^        run: (\|\n(?P<block>(?:(?:          .*)?\n)+)|(?P<one>.+)\n)", chunk + "\n")
        if m:
            body = m.group("block") if m.group("block") is not None else m.group("one")
            out.append((name, _directives(body)))
    assert out, f"{workflow.name} has no run steps"
    return out


def _commands(run: str) -> list[list[str]]:
    """The shell commands of a run block, as token lists."""
    return [shlex.split(c) for c in _command_lines(run)]


def _command_lines(run: str) -> list[str]:
    """The shell commands of a block of shell, one string each, comments dropped. A newline ends
    a command unless it is escaped or inside quotes, so a multi-line `sh -c '...'` stays one."""
    run = _directives(run)
    cmds: list[str] = []
    cur: list[str] = []
    quote = ""
    i = 0
    while i < len(run):
        ch = run[i]
        if quote:
            if ch == quote:
                quote = ""
            elif ch == "\\" and quote == '"':
                cur.append(ch)
                i += 1
                ch = run[i]
            cur.append(ch)
        elif ch == "\\" and run[i + 1:i + 2] == "\n":
            cur.append(" ")
            i += 1
        elif ch in "'\"":
            quote = ch
            cur.append(ch)
        elif ch == "\n":
            cmds.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
        i += 1
    cmds.append("".join(cur))
    return [c.strip() for c in cmds if c.strip()]


_CI_PREFIX = ["runuser", "-u", "ci", "--", "env"]
_CI_ENV = ("HOME=/home/ci", "PATH=", "UV_PYTHON_INSTALL_DIR=/var/lib/ci-uv/python",
           "UV_CACHE_DIR=/var/lib/ci-uv/cache")


def _segments(command_line: str) -> list[list[str]]:
    """One command line split at its top-level `;`, `&&`, `||`, `|` and `&` into simple commands.
    So `runuser ... true && bash scripts/x.sh` is two commands, the second of them root's."""
    segs: list[list[str]] = [[]]
    for t in _tok(command_line):
        if t in {";", "&&", "||", "|", "&", "(", ")"} or re.fullmatch(r"[;&|()]+", t):
            segs.append([])
        else:
            segs[-1].append(t)
    return [s for s in segs if s]


# What a root step may run: no repo code at all. The checkout plumbing, the secret scanner (it
# reads history, runs nothing from the tree), the handoff chown, and shell builtins.
_ROOT_OK = {"set", "git", "test", "gitleaks", "chown", "echo", "exit", "true", "[", "export"}


@_INTERNAL_CI
def test_every_gitea_step_that_runs_repo_code_runs_it_as_the_ci_user() -> None:
    """The shared runner is root in host mode, and a pull request controls the scripts,
    debian/rules, the requirements and the code under test. A command line is split into its
    simple commands. A root command must be on a short allowlist (git, gitleaks, chown, builtins,
    a VAR=value assignment). Everything else is `runuser -u ci -- env ...` with the ci home, an
    explicit PATH and ci's uv dirs. Nothing may follow it on the same line outside the runuser
    (`runuser ... true && bash scripts/x.sh` would be root running the script)."""
    steps = _steps(_GITEA_CI)
    seen_ci = 0
    for name, run in steps:
        for line in _command_lines(run):
            segs = _segments(line)
            for seg in segs:
                if seg[:5] == _CI_PREFIX:
                    seen_ci += 1
                    for want in _CI_ENV:
                        assert any(t.startswith(want) for t in seg[5:11]), f"{name}: ci env lacks {want}"
                    continue
                head = next((t for t in seg if not re.fullmatch(r"\w+=.*", t)), None)
                assert head is None or head in _ROOT_OK, \
                    f"{name}: `{' '.join(seg)}` runs outside `runuser -u ci` and is not on the root allowlist"
            ci_at = [i for i, sg in enumerate(segs) if sg[:5] == _CI_PREFIX]
            assert not ci_at or len(segs) == 1, f"{name}: something shares a line with the runuser: {line}"
    names = [n for n, _ in steps]
    for must in ("Version consistency", "Install + test", "Type check", "Dependency audit", "Build and lint"):
        assert any(n.startswith(must) for n in names), f"gitea ci.yml lost its {must!r} step"
    assert seen_ci >= 5, "fewer than five steps run as ci"


@_INTERNAL_CI
def test_the_workspace_is_handed_to_ci_before_any_step_runs_as_ci() -> None:
    steps = _steps(_GITEA_CI)
    first_ci = next(i for i, (_, r) in enumerate(steps) if any(c[:4] == _CI_PREFIX[:4] for c in _commands(r)))
    chowns = [i for i, (_, r) in enumerate(steps) if ["chown", "-R", "ci:ci", "."] in _commands(r)]
    assert chowns and chowns[0] < first_ci, "the chown to ci must come before the first step run as ci"
    assert "safe.directory" not in _directives(_GITEA_CI.read_text(encoding="utf-8")), \
        "do not widen git's ownership check: chown the tree instead"
