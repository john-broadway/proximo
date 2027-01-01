import atheris  # noqa: I001  (first line, spelled so: OpenSSF Scorecard looks for it)
import sys

# Coverage-guided fuzzing of one parser. The oracle (what the code may do, and what is a finding) is in
# fuzz_oracles.py, shared with the corpus replay in tests/repository/test_every_fuzz_seed_passes_its_oracle.py. Run:
#     uv sync --group fuzz
#     (libFuzzer writes what it finds into the FIRST directory: an empty one, so the committed seeds stay as they are)
#     uv run python fuzz/fuzz_ledger_verify.py "$(mktemp -d)" fuzz/corpus/ledger_verify \
#         -max_total_time=120 -max_len=32768
# The product imports go inside instrument_imports(), or the run is blind to the code it should steer by.
with atheris.instrument_imports():
    from fuzz_oracles import ledger_verify as oracle


def one_input(data: bytes) -> None:
    oracle(data)


if __name__ == "__main__":
    atheris.Setup(sys.argv, one_input)
    atheris.Fuzz()
