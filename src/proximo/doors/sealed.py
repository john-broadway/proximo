"""The escape of what a door's command line prints: one line printer and one argparse parser.

The shell (`shell.py`) and the network doors (`start.py`) share them. The stdio command has no parser: it
shows the one argument that it does not know with `echo.said`."""
from __future__ import annotations

import argparse
import sys
from typing import Any

from proximo import echo


def say(line: str) -> None:
    """Print one line to stderr. Each refusal, error and usage line of the shell goes out here, and the refusal of
    a network door at its start.

    It shows as an escape each character that a person cannot see (`echo.plain`), as `dispatch.DispatchError` does
    for the other doors. It does not cut the line: the vendor's error text passes whole. The sentence that quotes
    the caller's own text limits that text (`echo.said`, `echo.said_names`)."""
    print(echo.plain(line), file=sys.stderr)


class SealedParser(argparse.ArgumentParser):
    """argparse, with its own messages printed through `say`.

    argparse quotes only the operator's own argv in them, never the vendor's words. `error` shows an argument over
    the input limit by its length and fingerprint (`echo.said`). `parse` shows the unrecognised arguments as one
    list with a total limit (`echo.said_names`). The exit stays `SystemExit(2)` of argparse, and each
    verb maps it to 3."""

    #: the argv that is parsed now, on the class, so that a subparser of `add_subparsers` also reads it
    _argv: tuple[str, ...] = ()
    color: bool

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # Python 3.14 colours its usage on a terminal with ANSI escapes, and `say` prints them as text. So turn
        # the colour off here. Python 3.13 does not read this attribute.
        self.color = False

    def parse(self, argv: list[str] | None) -> argparse.Namespace:
        """Run `parse_args(argv)`, and show the unrecognised arguments as one limited list."""
        argv = sys.argv[1:] if argv is None else argv
        type(self)._argv = tuple(str(a) for a in argv)
        ns, extra = self.parse_known_args(argv)
        if extra:
            self.error("unrecognized arguments: " + " ".join(echo.said_names(extra)))
        return ns

    def error(self, message: str) -> Any:
        # argparse quotes an argument as it is or as its repr, whole or only the part after its `=`
        long = {part for arg in self._argv for part in (arg, arg.partition("=")[2])
                if len(part) > echo.MAX_INPUT["value"]}
        for part in sorted(long, key=len, reverse=True):
            for spelled in (part, repr(part)[1:-1]):
                message = message.replace(spelled, echo.said(part))
        say(self.format_usage().rstrip("\n"))
        say(f"{self.prog}: error: {message}")
        raise SystemExit(2)
