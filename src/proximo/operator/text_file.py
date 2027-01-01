"""One reader for a text file of the operator: the instructions file and each runbook file.

Every byte that this module reads goes to a caller and on to its model. So the read refuses on doubt.
Both kinds of file use one function, so their rules stay the same:

- Open the path without blocking, then check that the opened descriptor is a regular file. A named
  pipe never blocks a door. Decide nothing on a name, which can change after a check (open, then
  fstat; never stat, then open).
- Read at most `cap + 1` bytes, so a device or a huge file costs a limited read.
- The text is UTF-8. Drop a byte-order mark and never serve it. A file of only whitespace is empty.
- Never serve a file on a kernel filesystem (`/proc`, `/sys`, `/dev`). For `fstat`,
  `/proc/self/environ` is a regular file, and it holds every secret in the environment.
- Never serve a file with more than one hard link. A words file has one name. A second name can
  reach a credential from outside its folder.
- Never serve a file that Proximo holds. Compare by file identity, because a symlink to a credential
  is the same file.
- Serve nothing when the list of held files cannot be read (a sites file that is set and unreadable).
  A guard that cannot look refuses.

`held_files.held_files` gives the list at the time of the read. It reads the environment and the sites
file, and it takes the default paths from `settings` and `download`. A relative path resolves as the
core resolves it. The list holds:

- each file that another `PROXIMO_*` variable names, and each file inside a folder that one names;
- each file that the sites file names;
- each default file: the ledger, its key and archives, the memory file and the env file;
- the store and restore folders.

A refusal carries a kind. For a collision, it also carries the name of the other variable. It never
carries a path or a byte of the file. The caller turns the kind into a sentence.
"""
from __future__ import annotations

import fcntl
import os
import stat

from proximo.operator import held_files, settings

#: The variables that name the words themselves. They are not secrets, and the file of one can be inside
#: the folder of the other.
OWN = frozenset({"PROXIMO_INSTRUCTIONS", "PROXIMO_RUNBOOKS_DIR"})
#: Kernel filesystems: nothing under them is an operator's words.
_KERNEL = ("/proc", "/sys", "/dev")
#: A variable that the core never reads. It names no credential of Proximo, so a words file that it also
#: names is still the operator's words.
_NEVER_READ = frozenset({"PROXIMO_MCP_INSTRUCTIONS"})

UNREADABLE, NOT_REGULAR, SECRET, UNPROVEN, LINKED, OVER, NOT_UTF8, EMPTY = (
    "unreadable", "not-regular", "secret", "unproven", "linked", "over", "not-utf8", "empty")


def held() -> dict[str, list[str | None]]:
    """The paths of the operator's instructions and runbooks, as one kind for doctor's same-user check."""
    return {"the operator's words": [os.environ.get(name) for name in sorted(OWN)]}


class Refused(Exception):
    """Proximo does not serve the words file. `kind` is one of the eight kinds.
    For `SECRET`, `collides` names the variable or the config that names the file. For `UNPROVEN`, it
    names what could not be read."""

    def __init__(self, kind: str, collides: str | None = None) -> None:
        super().__init__(kind)
        self.kind, self.collides = kind, collides


def collides(opened: os.stat_result, real: str) -> str | None:
    """The name under which this file is already configured, or None.
    Match a file by identity, so a symlink is caught. Match a folder by the real path of the opened
    file (`real`, from its descriptor). Read `held_files.held_files` one entry at a time, so a match
    can come before a sites file that cannot be read."""
    me = (opened.st_dev, opened.st_ino)
    try:
        for value, name in held_files.held_files():
            if name in OWN | _NEVER_READ:                        # the words themselves: one may hold the other
                continue
            candidate = os.path.abspath(os.path.expanduser(value))   # the core resolves a relative path against the cwd
            if os.path.realpath(candidate) == os.sep:            # the root folder does not count
                continue
            try:
                st = os.stat(candidate)
            except (OSError, ValueError):
                continue                                         # a port, a flag, a URL, an absent file: names nothing
            if stat.S_ISREG(st.st_mode):
                if (st.st_dev, st.st_ino) == me:
                    return name
            elif stat.S_ISDIR(st.st_mode):
                inside = os.path.realpath(candidate)
                if real == inside or real.startswith(inside.rstrip(os.sep) + os.sep):
                    return name
    except settings.Unproven as exc:
        raise Refused(UNPROVEN, exc.name) from None
    return None


def _where(fd: int) -> str:
    """The real path of the opened file, from the descriptor and never from the name.
    A name can change between the open and a second look. A platform that cannot give the path refuses."""
    if os.path.isdir("/proc/self/fd"):
        return os.path.realpath(f"/proc/self/fd/{fd}")
    getpath = getattr(fcntl, "F_GETPATH", None)                  # macOS
    if getpath is not None:
        try:
            return os.path.realpath(fcntl.fcntl(fd, getpath, bytes(1024)).rstrip(b"\0").decode())
        except (OSError, ValueError):
            pass
    raise Refused(UNPROVEN, "this platform")


def read(path: str, cap: int) -> str:
    """The text of the words file at `path`, or raise `Refused`. The module docstring gives the rules."""
    path = os.path.expanduser(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except (OSError, ValueError):
        raise Refused(UNREADABLE) from None                      # an OSError carries the path: never chained
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Refused(NOT_REGULAR)
        real = _where(fd)
        if any(real == k or real.startswith(k + os.sep) for k in _KERNEL):
            raise Refused(NOT_REGULAR)
        if (name := collides(st, real)) is not None:
            raise Refused(SECRET, name)
        if st.st_nlink != 1:
            raise Refused(LINKED)
        raw = b""
        while len(raw) <= cap:
            try:
                chunk = os.read(fd, cap + 1 - len(raw))
            except OSError:
                raise Refused(UNREADABLE) from None
            if not chunk:
                break
            raw += chunk
    finally:
        os.close(fd)
    if len(raw) > cap:
        raise Refused(OVER)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise Refused(NOT_UTF8) from None
    if not text.strip():
        raise Refused(EMPTY)
    return text
