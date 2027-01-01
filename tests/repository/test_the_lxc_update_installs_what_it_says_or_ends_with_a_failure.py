"""The update of an LXC container (packaging/lxc): it installs the build that it names, or it ends with a failure.

The tests run `update_script` of ct/proximo.sh, cut out of the file, under the options of the
community-scripts engine. Each command that changes a machine is a shell function here. Each path of
the container is a path under the folder of the test.
"""
from __future__ import annotations

import pathlib
import shutil
import subprocess

import pytest

_LXC = pathlib.Path(__file__).resolve().parents[2] / "packaging" / "lxc"
_HOST = (_LXC / "ct" / "proximo.sh").read_text()
_INSTALL = (_LXC / "install" / "proximo-install.sh").read_text()
_WHEELS = "https://wheels.example.com/build"

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="needs bash")

# `silent` leaves `set -u` on, as the one of the engine does. `check_for_gh_release` ends as RELEASE_CHECK says.
_ENGINE = """
set -Eeo pipefail
trap 'rc=$?; echo "ERR $rc"; exit "$rc"' ERR
trap 'echo "the end of the engine: $?"' EXIT
trap 'exit 130' INT
trap 'exit 129' HUP
STD=silent APP=Proximo
silent() { local rc=0; set +Ee; "$@"; rc=$?; set -Eeuo pipefail; return "$rc"; }
msg_error() { echo "error: $*"; }; msg_info() { :; }; msg_ok() { echo "ok: $*"; }
header_info() { :; }; check_container_storage() { :; }; check_container_resources() { :; }
check_for_gh_release() { echo "release check" >>"$CALLS"; CHECK_UPDATE_RELEASE=v0.60.0; return "${RELEASE_CHECK:-0}"; }
get_latest_github_release() { echo "latest release" >>"$CALLS"; [[ -n "${LATEST:-}" ]] || return 22; echo "$LATEST"; }
systemctl() {
  if [[ "$1" == is-active ]]; then
    LOOKS=$((${LOOKS:-0} + 1)); [[ "$3" != "${DEAD_DOOR:-}" || "$LOOKS" -lt "${DEAD_AT:-1}" ]]; return
  fi
  echo "systemctl $*" >>"$CALLS"; [[ "$*" != "start ${BROKEN_DOOR:-}" && "$*" != "stop ${BROKEN_STOP:-}" ]]
}
sleep() { :; }
journalctl() { printf '%s\\n' "Started $2." "$2: PROXIMO_AUDIT_LOG is set" "$2.service: Main process exited"; }
uv() { echo "uv $*" >>"$CALLS"; [[ -z "${SIGNAL:-}" ]] || kill -s "$SIGNAL" $$; return "${PIP:-0}"; }
"""


def _update(tmp_path: pathlib.Path, record: str | None = "products=pve\ndoors=mcp-http rest\n",
            **env: str) -> tuple[subprocess.CompletedProcess[str], list[str], str]:
    """(how the update ended, the commands it ran in order, what ~/.proximo holds after it)."""
    (tmp_path / "opt").mkdir()
    if record is not None:
        (tmp_path / "install").write_text(record)
    (tmp_path / ".proximo").write_text("0.59.0\n")
    start = _HOST.index("function update_script()")
    cut = _HOST[start:_HOST.index("\n}\n", start) + 3]
    cut = cut.replace("/etc/proximo/install", str(tmp_path / "install"))
    cut = cut.replace("-d /opt/proximo ", f"-d {tmp_path / 'opt'} ")
    calls = tmp_path / "calls"
    calls.touch()
    # A suite that starts under `nohup` passes an ignored hangup to bash, and bash cannot trap a signal that it got so.
    bash = ["env", "--default-signal=HUP,INT", "bash", "-c"]
    done = subprocess.run([*bash, _ENGINE + cut + "update_script\n"], capture_output=True, text=True,  # noqa: S603
                          env={"PATH": "/usr/bin:/bin", "HOME": str(tmp_path), "CALLS": str(calls), **env},
                          stdin=subprocess.DEVNULL, check=False)
    return done, calls.read_text().splitlines(), (tmp_path / ".proximo").read_text().strip()


_STOP = ["systemctl stop proximo-mcp-http", "systemctl stop proximo-rest"]
_START = ["systemctl start proximo-mcp-http", "systemctl start proximo-rest"]
_PIP = "uv pip install --python /opt/proximo/bin/python "


def test_with_nothing_set_the_update_takes_the_newer_release(tmp_path):
    done, calls, version = _update(tmp_path)
    assert done.returncode == 0, done
    assert calls == ["release check", *_STOP, _PIP + "proximo-pve[mcp-http,rest]==0.60.0", *_START]
    assert version == "0.60.0"


def test_with_nothing_set_and_no_newer_release_the_update_changes_nothing_and_ends_well(tmp_path):
    done, calls, version = _update(tmp_path, RELEASE_CHECK="1")
    assert (done.returncode, calls, version) == (0, ["release check"], "0.59.0"), done


@pytest.mark.parametrize("code", ["6", "22", "250"])
def test_a_release_check_that_failed_is_not_an_update_that_was_not_needed(tmp_path, code):
    done, calls, version = _update(tmp_path, RELEASE_CHECK=code)
    assert (done.returncode, calls, version) == (int(code), ["release check"], "0.59.0"), done


@pytest.mark.parametrize(("record", "requirement", "wheel"), [
    ("products=pve\ndoors=\n", "proximo-pve", "proximo_pve"),
    ("products=pbs\ndoors=rest\n", "proximo-pbs[rest]", "proximo_pbs"),
    ("products=pbs pve\ndoors=mcp-http rest\n", "proximo-proxmox[mcp-http,rest]", "proximo_proxmox"),
    (None, "proximo-proxmox[mcp-http]", "proximo_proxmox"),
])
def test_wheels_are_taken_as_the_install_takes_them(tmp_path, record, requirement, wheel):
    """The specification of the install, for the package and the doors on record, and no release check: a
    container with no way to GitHub can take a build. The package is installed again when its version is the
    same: uv keeps an installed package of the same version and URL, and a build can be made twice."""
    done, calls, version = _update(tmp_path, record, var_proximo_wheels=_WHEELS + "/", var_proximo_version="0.61.0")
    assert done.returncode == 0, done
    package = requirement.partition("[")[0]
    expected = f"{requirement} @ {_WHEELS}/{wheel}-0.61.0-py3-none-any.whl"
    assert [c for c in calls if not c.startswith("systemctl")] == [
        f"{_PIP}--reinstall-package {package} {expected}"]
    assert version == "0.61.0"


def test_the_install_makes_the_same_specification_from_the_same_wheels():
    """The rule of the install, run: the test above holds the update to the same text."""
    cut = _INSTALL[_INSTALL.index('PRODUCTS="${var_proximo_products'):_INSTALL.index('msg_info "Installing')]
    done = subprocess.run(["bash", "-c", _ENGINE + cut + 'echo "$PACKAGE_SPEC"'], capture_output=True, text=True,  # noqa: S603, S607
                          env={"PATH": "/usr/bin:/bin", "var_proximo_products": "pbs pve", "var_proximo_doors": "rest",
                               "var_proximo_wheels": _WHEELS + "/", "var_proximo_version": "0.61.0"}, check=False)
    assert done.stdout.splitlines()[0] == f"proximo-proxmox[rest] @ {_WHEELS}/proximo_proxmox-0.61.0-py3-none-any.whl"


def test_wheels_with_no_version_are_of_the_latest_release(tmp_path):
    done, calls, version = _update(tmp_path, var_proximo_wheels=_WHEELS, LATEST="0.60.0")
    assert done.returncode == 0 and version == "0.60.0", done
    assert calls[0] == "latest release" and calls[3].endswith("/proximo_pve-0.60.0-py3-none-any.whl"), calls


def test_wheels_with_no_version_and_no_answer_for_the_latest_stop_no_door(tmp_path):
    done, calls, version = _update(tmp_path, var_proximo_wheels=_WHEELS)
    assert done.returncode == 22 and calls == ["latest release"] and version == "0.59.0", done


def test_a_version_with_no_wheels_pins_a_release(tmp_path):
    done, calls, version = _update(tmp_path, "products=pve\ndoors=\n", var_proximo_version="0.58.0")
    assert done.returncode == 0 and version == "0.58.0", done
    assert calls == [_PIP + "--reinstall-package proximo-pve proximo-pve==0.58.0"]


@pytest.mark.parametrize("env", [{}, {"var_proximo_wheels": _WHEELS, "var_proximo_version": "0.61.0"}])
def test_a_failed_pip_starts_the_doors_again_and_ends_with_its_failure(tmp_path, env):
    done, calls, version = _update(tmp_path, PIP="2", **env)
    assert done.returncode == 2 and "error: " in done.stdout and "ok: " not in done.stdout, done
    pip = next(i for i, c in enumerate(calls) if c.startswith("uv "))
    assert calls[pip + 1:] == _START, calls
    assert version == "0.59.0"


def test_a_door_that_does_not_start_after_a_failed_pip_does_not_keep_the_next_one_off(tmp_path):
    done, calls, _ = _update(tmp_path, PIP="2", BROKEN_DOOR="proximo-mcp-http")
    assert done.returncode == 2 and calls[-2:] == _START, done
    assert "journalctl -u proximo-mcp-http" in done.stdout, done.stdout


@pytest.mark.parametrize("dead_at", ["1", "9"])
def test_a_door_that_does_not_stay_up_with_the_new_version_is_a_failure_in_its_own_words(tmp_path, dead_at):
    """The settings of an old version can be refused by a new one: systemd starts the door, and the door ends."""
    done, calls, version = _update(tmp_path, DEAD_DOOR="proximo-rest", DEAD_AT=dead_at)
    assert done.returncode == 1 and "Updated successfully" not in done.stdout, done
    assert "The rest door does not run with 0.60.0" in done.stdout and "mcp-http door" not in done.stdout, done
    assert "\nproximo-rest: PROXIMO_AUDIT_LOG is set\n" in done.stdout, done.stdout
    assert "systemctl restart proximo-rest\n" in done.stdout, done.stdout
    assert calls[-2:] == _START and version == "0.60.0"         # the new version is what the container has


@pytest.mark.parametrize(("signal", "code"), [("INT", 130), ("HUP", 129)])
def test_an_update_that_is_interrupted_starts_the_doors_again(tmp_path, signal, code):
    """A lost session of `pct exec` is a hangup. The end of the engine still runs, with the same code."""
    done, calls, version = _update(tmp_path, SIGNAL=signal)
    assert done.returncode == code and f"the end of the engine: {code}" in done.stdout, done
    assert calls[-2:] == _START and version == "0.59.0", calls


def test_a_door_that_cannot_be_stopped_leaves_no_other_door_stopped(tmp_path):
    done, calls, version = _update(tmp_path, BROKEN_STOP="proximo-rest")
    assert done.returncode == 1 and "the end of the engine: 1" in done.stdout, done
    assert calls == ["release check", *_STOP, *_START] and version == "0.59.0"


def test_a_door_that_does_not_start_does_not_keep_the_next_one_off(tmp_path):
    done, calls, _ = _update(tmp_path, BROKEN_DOOR="proximo-mcp-http", DEAD_DOOR="proximo-mcp-http")
    assert done.returncode == 1 and calls[-2:] == _START and "The mcp-http door does not run" in done.stdout, done


# --- the command `update` of the container ------------------------------------------------------------------
#
# The end of /usr/bin/update as the pinned engine writes it (core/core.func, write_update_entrypoint).
_ENTRYPOINT = '''#!/usr/bin/env bash
export UPDATE_SCRIPT_NAME="proximo"
export COMMUNITY_SCRIPTS_URL="https://scripts.example.com"
export COMMUNITY_SCRIPTS_CORE_URL="https://core.example.com"
_cs_helper="$(curl -fsSL --connect-timeout 10 "${COMMUNITY_SCRIPTS_CORE_URL}/misc/update.sh" 2>/dev/null)"
if [[ -n "$_cs_helper" ]]; then
  bash -c "$_cs_helper"
else
  echo "Update helper unavailable - falling back to direct update."
  bash -c "$(curl -fsSL "${COMMUNITY_SCRIPTS_URL}/ct/${UPDATE_SCRIPT_NAME}.sh")"
fi
'''


def _run_update(tmp_path: pathlib.Path, curl: str) -> subprocess.CompletedProcess[str]:
    folder = tmp_path / "bin"
    folder.mkdir(exist_ok=True)
    (folder / "curl").write_text("#!/bin/sh\n" + curl)
    (folder / "curl").chmod(0o755)
    return subprocess.run([str(tmp_path / "update")], capture_output=True, text=True, check=False,  # noqa: S603
                          env={"PATH": f"{folder}:/usr/bin:/bin", "var_proximo_version": "0.61.0"})


def _after_the_install(tmp_path: pathlib.Path, text: str) -> subprocess.CompletedProcess[str]:
    """The step of the install that follows `customize`, on a file that holds `text`."""
    (tmp_path / "update").write_text(text)
    (tmp_path / "update").chmod(0o755)
    cut = _INSTALL[_INSTALL.index("\ncustomize\n") + len("\ncustomize\n"):_INSTALL.index("\ncleanup_lxc")]
    cut = cut.replace("/usr/bin/update", str(tmp_path / "update"))
    return subprocess.run(["bash", "-c", _ENGINE + 'msg_warn() { echo "warn: $*"; }\n' + cut], capture_output=True,  # noqa: S603, S607
                          text=True, env={"PATH": "/usr/bin:/bin"}, check=False)


def test_the_command_update_ends_with_a_failure_when_nothing_can_be_fetched(tmp_path):
    """The engine's own fallback runs an empty script when the fetch fails, and ends 0: the control shows it."""
    (tmp_path / "update").write_text(_ENTRYPOINT)
    (tmp_path / "update").chmod(0o755)
    assert _run_update(tmp_path, "exit 6\n").returncode == 0            # the control: the file of the engine
    done = _after_the_install(tmp_path, _ENTRYPOINT)
    assert done.returncode == 0 and "warn" not in done.stdout, done
    failed = _run_update(tmp_path, "exit 6\n")
    assert failed.returncode == 1 and "Nothing is changed" in failed.stderr, failed


def test_the_command_update_still_runs_the_script_that_it_fetched(tmp_path):
    """With no helper, the script of the container runs, sees the variables of the operator, and its end is
    the end of `update`."""
    assert _after_the_install(tmp_path, _ENTRYPOINT).returncode == 0
    done = _run_update(tmp_path, 'case "$*" in *misc/update.sh*) exit 22 ;; esac\n'
                                 "echo 'echo \"ran $var_proximo_version\"; exit 7'\n")
    assert done.returncode == 7 and "ran 0.61.0" in done.stdout, done


def test_an_update_command_of_another_form_is_left_as_it_is_and_the_install_says_so(tmp_path):
    done = _after_the_install(tmp_path, "#!/bin/sh\necho another\n")
    assert done.returncode == 0 and "warn: " in done.stdout, done
    assert (tmp_path / "update").read_text() == "#!/bin/sh\necho another\n"
