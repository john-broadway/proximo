"""`redact` reads any text in linear time, for every pass it runs and every adversarial filler.

A text is built from parts. The timing test measures CPU time as the least of three runs, at N and 4N characters:
linear work grows about 4 times, quadratic about 16 times. A quadratic pass would let one long text of a vendor or
a caller hold the process for many seconds.
"""
from __future__ import annotations

import time

import pytest

from proximo import secret_file
from proximo.secret_file import redact

# Each test here reads the clock: it runs in the serial pass, never beside other workers (pyproject.toml).
pytestmark = pytest.mark.timing

# --- linear time --------------------------------------------------------------------------------------------------
SCHEMES = {"plain": "https://", "json-escaped": "https:\\/\\/", "encoded": "https%3A%2F%2F", "none": ""}
FILLERS = ["%3A", "a%3A", "%40", "a:", "@", "a@", "\\/", "%2F", ":", "a", "%3a", "\\u003a", "\\u0040", "\\:",
           "a\\u0040", "/", "?"]
SMALL = 20_000
CEILING = 0.5          # seconds of CPU at the larger size; a linear pass takes a few milliseconds
LIMIT = 6              # the large text is 4 times the small one: linear work gives about 4, quadratic about 16


def _cpu_pair(fn, small: str, large: str) -> tuple[float, float]:
    """The two times of `_one_pair`, measured again, at most three times, while the ratio is over the limit.

    A linear pass costs more for each character when the text no longer fits in the cache of the processor. So
    on a loaded machine one measurement in some hundreds goes over the limit. A quadratic pass goes over it
    each time."""
    for _ in range(3):
        t_small, t_large = _one_pair(fn, small, large)
        if t_large / t_small < LIMIT:
            break
    return t_small, t_large


def _one_pair(fn, small: str, large: str) -> tuple[float, float]:
    """The least CPU time of three runs at each size, the sizes taken in turn (small, large, small, ...).

    In turn, not three of one then three of the other: a slow spell on a loaded machine then lands on both
    sizes instead of on one block of runs. On one block, it can push the ratio of linear work over the limit."""
    best_small = best_large = float("inf")
    for _ in range(3):
        for text, is_small in ((small, True), (large, False)):
            started = time.process_time()
            fn(text)
            spent = time.process_time() - started
            if is_small:
                best_small = min(best_small, spent)
                if spent >= CEILING:     # a quadratic pass fails on the small text, not after minutes on the large
                    return best_small, float("inf")
            else:
                best_large = min(best_large, spent)
    return max(best_small, 0.002), best_large


def _passes():
    """Every pass `redact` runs over a text (a compiled pattern, or a function of the text)."""
    return [(i, s if callable(s) else (lambda t, s=s: s.sub("", t))) for i, s in enumerate(secret_file._SHAPES)]


@pytest.mark.parametrize("scheme", list(SCHEMES), ids=list(SCHEMES))
@pytest.mark.parametrize("filler", FILLERS, ids=[f.replace("\\", "BS") for f in FILLERS])
def test_every_shape_reads_an_adversarial_text_in_linear_time(scheme, filler):
    head = SCHEMES[scheme]
    small = head + filler * (SMALL // len(filler))
    large = head + filler * (4 * SMALL // len(filler))
    for idx, shape in _passes():
        t_small, t_large = _cpu_pair(shape, small, large)
        assert t_small < CEILING, (idx, scheme, filler, t_small)
        assert t_large < CEILING, (idx, scheme, filler, t_large)
        assert t_large / t_small < LIMIT, (idx, scheme, filler, t_small, t_large)


@pytest.mark.parametrize("tail", ["", "/", "/x", "@", "x@h"])
@pytest.mark.parametrize("filler", ["a%3A", "%3A", "a%40", "a:", "a@"])
def test_a_userinfo_run_with_a_tail_is_read_in_linear_time(filler, tail):
    small = "https://" + filler * (SMALL // len(filler)) + tail
    large = "https://" + filler * (4 * SMALL // len(filler)) + tail
    t_small, t_large = _cpu_pair(redact, small, large)
    assert t_large < CEILING and t_large / t_small < LIMIT, (t_small, t_large)
