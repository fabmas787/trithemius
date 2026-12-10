# workstation

## Overview
Top-level package for the Trithemius Liber Primus Cryptanalytic Workstation. Defines lazy package exports, declarative command specifications, runtime configuration settings, and composes the CLI, core orchestrator, domain services, and UI/TUI subpackages.

## Interface
- Package lazy exports (`__init__.py`): `TerminalWorkstation`, `ConsoleRenderer`, `Settings`, `main`, `JsonRenderer`, `TypedResult` via PEP 562 `__getattr__`.
- Command metadata & validation (`commands.py`): `AUTO_TIER_CONTROLLED_FLAGS`, `validate_crack_auto_conflicts()`, `validate_crack_p3_options()`, `parse_ecc_curve_spec()`, `Arg`, `Option`, `CommandSpec`, `COMMAND_SPECS`, `COMMAND_REGISTRY`, `get_command()`, `CommandDoc`, `build_command_docs()`.
- Runtime settings (`settings.py`): `Settings`, `Settings.from_env_and_args()`, `current()`, `set_current()`.
- Subpackages:
  - [`workstation/cli`](./cli/README.md): CLI argument parsing (`build_parser`, `cli_dispatch`, `main`) and experiment journal wrapping.
  - [`workstation/core`](./core/README.md): `TerminalWorkstation` orchestrator and `TypedResult` domain result classes.
  - [`workstation/services`](./services/README.md): `CipherService`, `CorpusService`, `SystemService`, and `BatchCrackRunner` adaptive/batch solver.
  - [`workstation/ui`](./ui/README.md): `ConsoleRenderer`, `JsonRenderer`, interactive REPL, and `TrithemiusApp` Textual TUI.

## Invariants
- `__init__.py` uses PEP 562 `__getattr__` to avoid eager imports of heavy cipher or UI modules at package import time.
- `commands.py` serves as the single declarative source of truth for command names, aliases, help docs (`build_command_docs()`), and `--auto` conflict validation (`validate_crack_auto_conflicts()`).
- `Settings.from_env_and_args()` reads `TRITHEMIUS_LOW_SPEC` (`true`/`1`/`yes`) when `low_spec` is not explicitly provided.

## Side Effects
- `settings.current()` and `settings.set_current()` read and mutate the module-level `_CURRENT_SETTINGS` singleton and inspect `os.environ["TRITHEMIUS_LOW_SPEC"]`.
- Importing or invoking subpackages triggers CLI/REPL/TUI I/O, filesystem reads/writes, SQLite ledger access, and subprocess execution as documented in each subpackage contract.

## Verification
- Run: `./venv/bin/python -m pytest`
