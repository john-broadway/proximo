"""The seal on what a door's command line prints: one line printer and one argparse parser, shared by the
shell (`cli`) and the network doors (`network`), so neither prints a caller's argv raw."""
from __future__ import annotations

import argparse
import sys
from typing import Any

from proximo.core.engine import rawdoor


def say(line: str) -> None:
    """THE SHELL'S EXIT SEAL: every refusal, error and usage line this door prints goes out here, with every
    character a person cannot see shown as its escape (`rawdoor.plain`), as the tool doors seal theirs
    (`mcpcompat._bounded`, `dispatch.DispatchError`). It escapes and never bounds: the vendor's error text
    passes through whole, and a caller's own bytes are bounded where the sentence says them
    (`rawdoor.said`, `rawdoor.said_names`)."""
    print(rawdoor.plain(line), file=sys.stderr)


class SealedParser(argparse.ArgumentParser):
    """argparse, with its own messages through the seal. What argparse quotes in them is the operator's
    own argv, never the vendor's words: an argument past the input bound is said by its length and
    fingerprint (`rawdoor.said`), and the unrecognised ones as one list bounded in total
    (`rawdoor.said_names`). The exit stays argparse's: SystemExit(2), which each verb maps as before."""

    #: the argv being parsed, on the class: a subparser (`add_subparsers` makes it of this class) reads it too
    _argv: tuple[str, ...] = ()
    color: bool

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        # Python 3.14 colours its usage on a terminal with ANSI escapes, which the seal would print as
        # their escapes; off here (an attribute 3.12 and 3.13 never read)
        self.color = False

    def parse(self, argv: list[str] | None) -> argparse.Namespace:
        """`parse_args(argv)`, with the unrecognised arguments said as one bounded list."""
        argv = sys.argv[1:] if argv is None else argv
        type(self)._argv = tuple(str(a) for a in argv)
        ns, extra = self.parse_known_args(argv)
        if extra:
            self.error("unrecognized arguments: " + " ".join(rawdoor.said_names(extra)))
        return ns

    def error(self, message: str) -> Any:
        # argparse quotes an argument bare or by its repr, the whole of it or what follows its `=`
        long = {part for arg in self._argv for part in (arg, arg.partition("=")[2])
                if len(part) > rawdoor.MAX_INPUT["value"]}
        for part in sorted(long, key=len, reverse=True):
            for spelled in (part, repr(part)[1:-1]):
                message = message.replace(spelled, rawdoor.said(part))
        say(self.format_usage().rstrip("\n"))
        say(f"{self.prog}: error: {message}")
        raise SystemExit(2)
