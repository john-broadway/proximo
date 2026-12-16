"""`redact` reads any text in linear time, for every pass it runs and every adversarial filler.

A text is built from parts. The timing test measures CPU time as the least of three runs, at N and 4N characters:
linear work grows about 4 times, quadratic about 16 times. (A `%3A` repeated after `https://` took 1.3 s at 7,500
characters and 20 s at 30,000 before the scanner replaced the pattern.)
"""
from __future__ import annotations

import time

import pytest

from proximo.core.engine import secretfile
from proximo.core.engine.secretfile import redact

# --- linear time --------------------------------------------------------------------------------------------------
SCHEMES = {"plain": "https://", "json-escaped": "https:\\/\\/", "encoded": "https%3A%2F%2F", "none": ""}
FILLERS = ["%3A", "a%3A", "%40", "a:", "@", "a@", "\\/", "%2F", ":", "a", "%3a", "\\u003a", "\\u0040", "\\:",
           "a\\u0040", "/", "?"]
SMALL = 20_000
CEILING = 0.5          # seconds of CPU at the larger size; a linear pass takes a few milliseconds


def _cpu(fn, text: str) -> float:
    best = float("inf")
    for _ in range(3):
        started = time.process_time()
        fn(text)
        best = min(best, time.process_time() - started)
    return best


def _passes():
    """Every pass `redact` runs over a text (a compiled pattern, or a function of the text)."""
    return [(i, s if callable(s) else (lambda t, s=s: s.sub("", t))) for i, s in enumerate(secretfile._SHAPES)]


@pytest.mark.parametrize("scheme", list(SCHEMES), ids=list(SCHEMES))
@pytest.mark.parametrize("filler", FILLERS, ids=[f.replace("\\", "BS") for f in FILLERS])
def test_every_shape_reads_an_adversarial_text_in_linear_time(scheme, filler):
    head = SCHEMES[scheme]
    small = head + filler * (SMALL // len(filler))
    large = head + filler * (4 * SMALL // len(filler))
    for idx, shape in _passes():
        t_small = max(_cpu(shape, small), 0.002)
        assert t_small < CEILING, (idx, scheme, filler, t_small)     # a quadratic pass fails here, not after minutes
        t_large = _cpu(shape, large)
        assert t_large < CEILING, (idx, scheme, filler, t_large)
        assert t_large / t_small < 6, (idx, scheme, filler, t_small, t_large)


@pytest.mark.parametrize("tail", ["", "/", "/x", "@", "x@h"])
@pytest.mark.parametrize("filler", ["a%3A", "%3A", "a%40", "a:", "a@"])
def test_a_userinfo_run_with_a_tail_is_read_in_linear_time(filler, tail):
    small = "https://" + filler * (SMALL // len(filler)) + tail
    large = "https://" + filler * (4 * SMALL // len(filler)) + tail
    t_small, t_large = max(_cpu(redact, small), 0.002), _cpu(redact, large)
    assert t_large < CEILING and t_large / t_small < 6, (t_small, t_large)
