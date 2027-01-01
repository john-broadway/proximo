"""Replay every committed fuzz seed through its oracle, with NO Atheris.

fuzz/ holds the Atheris harnesses (fuzz_*.py) and, per target, a corpus of synthetic seeds: damaged answers, hostile
paths, overlapping secrets, torn ledger rows. The harnesses need Atheris (a Linux x86_64 wheel, the `fuzz` group). The
oracles they share (fuzz/fuzz_oracles.py) do not. So a seed from a fuzzer or a seed written by hand can fail
this suite on any machine. A crash the fuzzer finds is minimized into fuzz/corpus/<target>/, and each run replays it.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

FUZZ = Path(__file__).resolve().parent.parent.parent / "fuzz"


def _oracles():
    spec = importlib.util.spec_from_file_location("fuzz_oracles", FUZZ / "fuzz_oracles.py")
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules.setdefault("fuzz_oracles", module)
    spec.loader.exec_module(module)
    return module


oracles = _oracles()


def _seeds(target: str) -> list[Path]:
    return sorted(p for p in (FUZZ / "corpus" / target).iterdir() if p.is_file())


@pytest.mark.parametrize("target", oracles.TARGETS)
def test_every_seed_of_a_target_passes_its_oracle(target):
    seeds = _seeds(target)
    assert len(seeds) > 0, f"fuzz/corpus/{target}/ holds no seeds: the replay would prove nothing"
    oracle = oracles.ORACLES[target]
    for seed in seeds:
        try:
            oracle(seed.read_bytes())
        except Exception as exc:
            raise AssertionError(f"fuzz/corpus/{target}/{seed.name}: {type(exc).__name__}: {exc}") from exc


def test_every_harness_has_its_oracle_and_its_corpus():
    harnesses = sorted(p.stem.removeprefix("fuzz_") for p in FUZZ.glob("fuzz_*.py") if p.stem != "fuzz_oracles")
    assert harnesses == sorted(oracles.TARGETS) == sorted(oracles.ORACLES)
    for name in harnesses:
        assert (FUZZ / "corpus" / name).is_dir()


def test_every_harness_opens_with_the_import_the_scorecard_reads():
    # OpenSSF Scorecard's Fuzzing check matches a line `import atheris` in a tracked .py file; `from atheris import`
    # does not count. Each harness also puts the code under test inside atheris.instrument_imports(): without it the
    # fuzzer gets no coverage of that code to steer by.
    for harness in FUZZ.glob("fuzz_*.py"):
        if harness.name == "fuzz_oracles.py":
            continue
        text = harness.read_text(encoding="utf-8")
        assert text.splitlines()[0].startswith("import atheris"), harness.name
        assert "with atheris.instrument_imports():" in text, harness.name


def test_no_hand_written_seed_holds_a_nul():
    # scripts/release_leak_audit.py reads a NUL in a file's first 8 KiB as a binary and refuses an unlisted one. So a
    # seed with a NUL would stop the public tree from being built. The seeds spell their separators in printable bytes.
    for seed in (FUZZ / "corpus").rglob("*"):
        if seed.is_file():
            assert b"\0" not in seed.read_bytes()[:8192], str(seed.relative_to(FUZZ))
