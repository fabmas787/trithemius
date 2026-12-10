# workstation/cli

## Overview
Command-line interface argument parser and subcommand dispatcher for the Trithemius workstation. Translates shell invocations into `TerminalWorkstation` method calls, enforces strict flag validation, and wraps cryptanalytic subcommands in experiment journal recording.

## Interface
- `build_parser() -> argparse.ArgumentParser` (`parser.py`): Builds the root CLI parser with global flags (`--low-spec`, `--json`, `--tui`/`--no-tui`) and subcommands (`help`, `gematria`, `atbash`, `vigenere`, `totient-stream`/`totient`, `solve`, `crack`, `crack-batch`, `triage`, `period`, `crib`, `opsec`, `layout`, `organize`, `page`, `bench`, `status`, `running-key`, `running-key-scan`, `key-sweep`/`keysweep`, `lexicon`, `hardware`/`gpu`/`metal`/`ane`, `ledger`, `profile`, `explain`/`trace`, `hill`, `sbox`, `stego-dct`, `nist-f29`, `oracle`).
- `cli_dispatch(parsed_args, ws, parser=None, cli_argv=None)` (`parser.py`): Dispatches parsed arguments to `TerminalWorkstation` and records `_CRYPTANALYSIS_COMMANDS` runs via `agents.experiment_journal.record_experiment_run`.
- `main(args=None)` (`parser.py`): Entry point that parses CLI arguments, instantiates `TerminalWorkstation` with `ConsoleRenderer` or `JsonRenderer`, and invokes `cli_dispatch`.
- Constants (`parser.py`): `CORPUS_DIR`, `DB_DIR`, `_CRYPTANALYSIS_COMMANDS`.

## Invariants
- Numeric and index flags are validated strictly (`_positive_int`, `_positive_float`, `_non_negative_int`, `_validate_skip_indices`, `_parse_skip_indices`), raising `argparse.ArgumentTypeError`, `parser.error`, or `ValueError` on invalid inputs.
- `crack --auto` and P3 opt-in flag (`--algebraic`, `--rsa-audit`, `--ecc-stream`, `--interrupter-mode`, resource bounds) validation is enforced via `validate_crack_auto_conflicts` and `validate_crack_p3_options` before solver execution.
- `running-key` requires both target page and reference text; `running-key-scan` requires a target page.
- `TerminalWorkstation` is imported lazily inside `main()` to preserve fast CLI startup.

## Side Effects
- Writes warnings to `sys.stderr` when `--tui` is combined with a direct subcommand or `--json`.
- Persists experiment journal entries via `agents.experiment_journal.record_experiment_run` for subcommands in `_CRYPTANALYSIS_COMMANDS`.
- Writes formatted CLI or JSON output to `sys.stdout`, or launches the interactive REPL/TUI when no subcommand is given without `--json`.

## Verification
- Run: `./venv/bin/python -m pytest`
