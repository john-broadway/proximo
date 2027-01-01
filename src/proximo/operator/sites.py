"""The sites file: the sites of the estate, and the remotes at each site.

`PROXIMO_SITES` names a TOML file. The file has one table for each remote:

    [sites.home.main]
    product    = "pve"
    base_url   = "https://pve.example.lan:8006/api2/json"
    token_path = "/etc/proximo/home-main.token"

`home` is the site. `main` is the remote. A site holds any number of remotes, of any
product. `product` is `pve`, `pbs`, `pmg` or `pdm`.

A call names a site and a remote. `pick` finds the remote that a call means:

- If the estate has one site, a call can leave out the site.
- If the site has one remote, a call can leave out the remote.
- In each other case, a name that is left out is a refusal. `pick` never chooses for the caller.

An error from this module does not name the path of the file or of a secret.
An error for an unknown name does not say which names exist.
A network caller can read these errors.
"""
from __future__ import annotations

import os
import re
import tomllib
from functools import lru_cache
from typing import Any

from proximo import echo
from proximo.errors import ProximoError
from proximo.operator import settings
from proximo.vendor import api_tree, wire

ENV = "PROXIMO_SITES"
PRODUCTS = api_tree.PRODUCTS      # the installed products
#: A name of a site or of a remote. It goes into a tool's schema and into each ledger row.
_NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}")

Sites = dict[str, dict[str, dict[str, Any]]]
#: The names of the estate and nothing else: `{site: {remote: product}}`.
Estate = dict[str, dict[str, str]]


@lru_cache(maxsize=16)
def _parse(path: str, mtime: float) -> Sites:
    """Read and check one sites file.
    The cache keys the result on the path and time of change, so a changed file is read again.
    It does not keep an error: a bad file gives its error on each call."""
    try:
        with open(path, "rb") as f:
            data = tomllib.load(f)
    except tomllib.TOMLDecodeError as e:
        raise ProximoError(f"{ENV} is not valid TOML: {e}") from e
    except (OSError, UnicodeDecodeError) as e:
        raise ProximoError(f"{ENV} could not be read as a sites file ({type(e).__name__})") from e
    sites = data.get("sites")
    if not isinstance(sites, dict) or not sites:
        raise ProximoError(f"{ENV}: the file needs one table for each remote: [sites.<site>.<remote>]")
    for site, remotes in sites.items():
        _check_name("site", site)
        if not isinstance(remotes, dict) or not remotes:
            raise ProximoError(f"{ENV}: site {site!r} needs one table for each remote: "
                               f"[sites.{site}.<remote>]")
        for name, fields in remotes.items():
            _check_name("remote", name)
            if not isinstance(fields, dict):
                raise ProximoError(f"{ENV}: remote {site}/{name} must be a table")
            if fields.get("product") in api_tree.ALL_PRODUCTS and fields["product"] not in PRODUCTS:
                raise ProximoError(f"{ENV}: remote {site}/{name}: {api_tree.not_installed(fields['product'])}")
            if fields.get("product") not in PRODUCTS:
                raise ProximoError(f"{ENV}: remote {site}/{name} needs `product`: one of "
                                   f"{', '.join(PRODUCTS)}")
            wire.check_field_names(site, name, fields)
    return sites


def _check_name(what: str, name: str) -> None:
    if not _NAME.fullmatch(name):
        raise ProximoError(f"{ENV}: the name of a {what} is 1 to 63 characters: a lower-case letter or a "
                           f"digit, then lower-case letters, digits, `-` or `_`. This name is not: "
                           f"{echo.said(name)}")


def load() -> Sites:
    """The sites of the estate: `{site: {remote: fields}}`. Empty when `PROXIMO_SITES` is not set.
    A file that is set and cannot be read is an error."""
    path = os.environ.get(ENV)
    if not path:
        return {}
    try:
        mtime = os.path.getmtime(path)
    except OSError as e:
        raise ProximoError(f"{ENV} names a file that this process cannot read") from e
    return _parse(path, mtime)


def estate() -> Estate:
    """The names of the estate: `{site: {remote: product}}`. A door builds the arguments of its
    tools from this."""
    return {site: {name: fields["product"] for name, fields in remotes.items()}
            for site, remotes in load().items()}


def at_start() -> Estate:
    """The estate, for a door that starts. A door does not start without a sites file that it can read:
    each of its calls needs a remote."""
    found = estate()
    if not found:
        raise ProximoError(f"this Proximo has no sites file: set {ENV} to a file with one table for each "
                           "remote, [sites.<site>.<remote>]")
    return found


def pick(site: str | None, remote: str | None) -> tuple[str, str, dict[str, Any]]:
    """The remote that a call means, as `(site, remote, fields)`.

    `pick` fills a name that the caller leaves out only when one value is possible. Each other case is
    a refusal: `pick` never chooses a site or a remote for the caller."""
    sites = load()
    if not sites:
        raise ProximoError(f"this Proximo has no sites file (set {ENV})")
    for what, value in (("site", site), ("remote", remote)):
        if value is not None and (not isinstance(value, str) or not value.strip()):
            raise ProximoError(f"{what} must be the name of a {what}")
    if site is None:
        if len(sites) != 1:
            raise ProximoError("this Proximo has more than one site: give `site`")
        site = next(iter(sites))
    elif site not in sites:
        raise ProximoError(f"unknown site {echo.said(site)}")
    remotes = sites[site]
    if remote is None:
        if len(remotes) != 1:
            raise ProximoError(f"site {site} has more than one remote: give `remote`")
        remote = next(iter(remotes))
    elif remote not in remotes:
        raise ProximoError(f"unknown remote {echo.said(remote)} at site {site}")
    return site, remote, remotes[remote]


def named(site: str | None, remote: str | None) -> list[tuple[str, str]]:
    """The remotes that the names give, as `(site, remote)`, in the order of the file.

    No name gives each remote of the estate. A site alone gives each remote of that site.
    A remote name gives one remote, as `pick` gives it. A wrong name is refused as `pick`
    refuses it. An answer for each of them chooses nothing for the caller."""
    if remote is not None:
        s, n, _ = pick(site, remote)
        return [(s, n)]
    sites = load()
    if not sites:
        raise ProximoError(f"this Proximo has no sites file (set {ENV})")
    if site is None:
        return [(s, n) for s, remotes in sites.items() for n in remotes]
    if not isinstance(site, str) or not site.strip():
        raise ProximoError("site must be the name of a site")
    if site not in sites:
        raise ProximoError(f"unknown site {echo.said(site)}")
    return [(site, n) for n in sites[site]]


def remote(site: str | None, name: str | None) -> wire.Remote:
    """The Remote that a call means (`pick`), with the rate limit of its URL (`rate`)."""
    site, name, fields = pick(site, name)
    rate_max, rate_window = rate(normalize_base_url(fields.get("base_url")))
    return _built(site, name, {**fields, "rate_max": rate_max, "rate_window": rate_window})


def every() -> list[wire.Remote]:
    """Each remote of the estate that Proximo can build, in the order of the file.
    It leaves out one that Proximo cannot build. `problems` gives the reason."""
    return [built for built, _ in _each() if built is not None]


def problems() -> list[str]:
    """One sentence for each remote that cannot be built."""
    return [said for _, said in _each() if said is not None]


def _each() -> list[tuple[wire.Remote | None, str | None]]:
    out: list[tuple[wire.Remote | None, str | None]] = []
    for site, remotes in load().items():
        for name in remotes:
            try:
                out.append((remote(site, name), None))
            except ProximoError as e:
                out.append((None, str(e)))
    return out


def _built(site: str, name: str, fields: dict[str, Any]) -> wire.Remote:
    try:
        return wire.remote(site, name, fields)
    except ProximoError:
        raise
    except RuntimeError as e:
        # The one RuntimeError here comes from the check of the secret file: other users can read the
        # file. The error text names the path, and a network caller can read this answer. Say the fix,
        # not the path.
        raise ProximoError(f"remote {site}/{name} is not usable: other users on this machine can "
                           "read the file of its secret (chmod 600 it)") from e


def normalize_base_url(value: object) -> str | None:
    """The URL of a remote, which is its identity for a rate limit, without outer space or an end
    slash. None when the value is not a string or is empty."""
    if not isinstance(value, str) or not value:
        return None
    return value.strip().rstrip("/")


def rate_candidate(max_raw: object, window_raw: object) -> tuple[int | None, int, bool]:
    """Read one pair of `rate_max` and `rate_window` as (max, window or the default, garbled).
    A window of 0 or less is garbled: each slot then reads as expired, and the limit never applies."""
    rmax, mg = settings.parse_int(max_raw)
    rwin, wg = settings.parse_int(window_raw)
    garbled = mg or wg or (rwin is not None and rwin <= 0)
    return rmax, (rwin if rwin is not None else settings.RATE_WINDOW_DEFAULT), garbled


def rate(base_url: str | None) -> tuple[int | None, int]:
    """The tightest (rate_max, rate_window) that the sites file gives for the URL `base_url`.

    Two remotes at one URL are one machine, so they share one limit: a second name does not
    give a second limit. A garbled pair on one of them makes the limit 0, which refuses each change.
    If the file gives any remote a limit, the limit is also 0 when `base_url` is None.
    `gates.tightest` then compares this limit with `PROXIMO_RATE_MAX`, which applies to each
    remote."""
    default = settings.RATE_WINDOW_DEFAULT
    candidates: list[tuple[int, int]] = []
    garbled = any_declared = False
    for remotes in load().values():
        for fields in remotes.values():
            if "rate_max" not in fields and "rate_window" not in fields:
                continue
            any_declared = True
            if base_url is None or normalize_base_url(fields.get("base_url")) != base_url:
                continue
            rmax, rwin, bad = rate_candidate(fields.get("rate_max"), fields.get("rate_window"))
            garbled = garbled or bad
            if not bad and rmax is not None:
                candidates.append((rmax, rwin))
    if garbled:
        return 0, default
    if base_url is None:
        return (0, default) if any_declared else (None, default)
    if not candidates:
        return None, default
    # The tightest limit allows the lowest rate over time (max / window). On a tie, take the longer
    # window. A limit of 10 each second must not win over a limit of 500 each day at the same URL.
    return min(candidates, key=lambda c: (c[0] / c[1], -c[1]))
