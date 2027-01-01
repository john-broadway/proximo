"""The doors to the governed core. A door carries requests and decides nothing."""

# The banner. `packaging/lxc/ct/proximo.sh` holds the same bytes in a heredoc, because bash cannot import them, and
# tests/doors/test_the_banner_has_one_copy.py checks that the two copies match. The string is raw: rows end in a
# backslash, which a plain string reads as a line continuation.
BANNER = r""" ____                _
|  _ \ _ __ _____  _(_)_ __ ___   ___
| |_) | '__/ _ \ \/ / | '_ ` _ \ / _ \
|  __/| | | (_) >  <| | | | | | | (_) |
|_|   |_|  \___/_/\_\_|_| |_| |_|\___/
    Win the crowd, Win your freedom
"""


def version_line(prog: str) -> str:
    """The line that `--version` prints on each console script: the program and the installed version.

    It is `proximo.__version__`, which `doctor` also prints. No second copy of the string exists."""
    from proximo import __version__  # noqa: PLC0415 -- read it on request, not at import
    return f"{prog} {__version__}"
