# Contributing to `bpath-isis`

1. **C99 & Formatting**: All core engine code under `include/` and `src/` targets strict ISO C99 (`-std=c99 -Wall -Wextra -Wpedantic -Wconversion -Wsign-conversion -Werror`) with LF line endings.
2. **Sanitizers & Oracles**: Run both Release and `ASan+UBSan` builds of `test_bpath_isis`, plus `pytest -v`, before opening a pull request.
3. **Formal Verification**: Any change to protocol invariants in `lean/Isis.lean` must pass `cd lean && lake build && lake env lean Check.lean` with zero `sorry` and standard Lean axioms (`propext`, `Classical.choice`, `Quot.sound`) only.
4. **Benchmarks**: Performance measurements must run on bare-metal hardware (never inside virtualized or WSL2 guests) and emit raw provenance JSON under `results/`.
