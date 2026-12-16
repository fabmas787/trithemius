# workstation

## Overview
Top-level package for the Trithemius Liber Primus Cryptanalytic Workstation. Defines lazy package exports, declarative command specifications, runtime configuration settings, and composes the CLI, core orchestrator, domain services, and UI/TUI subpackages.

## Interface
- Package lazy exports (`__init__.py`): `TerminalWorkstation`, `ConsoleRenderer`, `Settings`, `main`, `JsonRenderer`, `TypedResult` via PEP 562 `__getattr__`.
- Command metadata & validation (`commands.py`): `CRACK_PRESETS`, `VALID_CRACK_STAGES`, `resolve_crack_preset_and_stages()`, `AUTO_TIER_CONTROLLED_FLAGS`, `validate_crack_auto_conflicts()`, `validate_crack_p3_options()`, `validate_algebraic_options()`, `validate_rsa_audit_options()`, `validate_ecc_stream_options()`, `validate_exact_cpsat_options()`, `validate_prng_budget()`, `parse_ecc_curve_spec()`, `Arg`, `Option`, `CommandSpec`, `COMMAND_SPECS`, `COMMAND_REGISTRY`, `get_command()`, `CommandDoc`, `build_command_docs()`.
  - Supports `--stage` extensions (`quagmire`, `gromark`, `prng`, `homophonic`), `--prng-budget`, `/triage --falsify`, `/crib --fuzzy --max-skips N`, `/running-key-scan --depth --max-drift N`, and optional `/exact-cpsat` (`pip install -e '.[exact]'`).
- Runtime settings (`settings.py`): `Settings`, `Settings.from_env_and_args()`, `current()`, `set_current()` (supports `TRITHEMIUS_*` env vars and optional `trithemius.toml` / `~/.config/trithemius/config.toml`).
- Subpackages:
  - [`workstation/cli`](./cli/README.md): CLI argument parsing (`build_parser`, `cli_dispatch`, `main`) with shared global options (`--json`, `--low-spec`, `--no-metal`, `--no-ane`) and experiment journal wrapping.
  - [`workstation/core`](./core/README.md): `TerminalWorkstation` orchestrator and `TypedResult` domain result classes.
  - [`workstation/services`](./services/README.md): `CipherService`, `CorpusService`, `SystemService`, and `BatchCrackRunner` adaptive/batch solver.
  - [`workstation/ui`](./ui/README.md): `ConsoleRenderer`, `JsonRenderer`, interactive REPL, and `TrithemiusApp` Textual TUI.

## Invariants
- `__init__.py` uses PEP 562 `__getattr__` to avoid eager imports of heavy cipher or UI modules at package import time.
- `commands.py` serves as the single declarative source of truth for command names, aliases, presets/stages (`CRACK_PRESETS`, `VALID_CRACK_STAGES`), help docs (`build_command_docs()`), and conflict validation (`validate_crack_auto_conflicts()`, `validate_crack_p3_options()`).
- `Settings.from_env_and_args()` resolves configuration with precedence `explicit args > TRITHEMIUS_* env > trithemius.toml > defaults`.

## Side Effects
- `settings.current()` and `settings.set_current()` read and mutate the module-level `_CURRENT_SETTINGS` singleton and inspect `os.environ["TRITHEMIUS_LOW_SPEC"]`.
- Importing or invoking subpackages triggers CLI/REPL/TUI I/O, filesystem reads/writes, SQLite ledger access, and subprocess execution as documented in each subpackage contract.

## Verification
- Run: `./venv/bin/python -m pytest`
