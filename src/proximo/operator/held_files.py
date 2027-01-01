"""Each file and folder that this process holds. `text_file.py` serves none of them as the words of the operator."""
from __future__ import annotations

import os
from collections.abc import Iterator
from typing import Any

from proximo.operator import settings, sites
from proximo.vendor import download


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from _strings(v)
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from _strings(v)


def held_files() -> Iterator[tuple[str, str]]:
    """Yield (path, configured name) for each file and folder that this process holds or places by default.
    The list has:
    - the value of each `PROXIMO_*` variable that is set, and the env file;
    - the ledger, its key and the archives beside it;
    - the memory file, and the store and restore folders;
    - each string of the sites file.
    A value that is not a path is in the list also, and the reader finds that it names nothing.
    A sites file that is set and cannot be read raises `settings.Unproven`."""
    for name, value in sorted(os.environ.items()):
        if name.startswith("PROXIMO_") and value.strip():
            yield value.strip(), name
    yield settings.DEFAULT_PATH, settings.PATH_ENV
    log = os.path.expanduser(os.environ.get("PROXIMO_LEDGER_LOG", "").strip() or settings.LEDGER_DEFAULT)
    yield log, "PROXIMO_LEDGER_LOG"
    yield os.path.join(os.path.dirname(log), "audit.key"), "PROXIMO_LEDGER_KEY_PATH"
    folder, base = os.path.dirname(log) or ".", os.path.basename(log)
    try:
        beside = sorted(n for n in os.listdir(folder) if n.startswith(base + "."))
    except OSError:
        beside = []
    for name in beside:                                  # the sealed and rotated archives beside it
        yield os.path.join(folder, name), "PROXIMO_LEDGER_LOG"
    held = settings.memory_path(log)
    for suffix in ("", "-wal", "-shm", "-journal"):
        yield held + suffix, "PROXIMO_MEMORY_PATH"
    yield settings.store_directory(log), "PROXIMO_STORE_DIR"
    yield download.DEFAULT_DIR, download.DIR_ENV
    try:
        found = sites.load()
    except Exception:  # noqa: BLE001 -- whatever the reason, the list could not be read
        raise settings.Unproven(sites.ENV) from None
    for value in _strings(found):
        yield value, "the sites file"
