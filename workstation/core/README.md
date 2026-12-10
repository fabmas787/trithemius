# workstation/core

## Overview
Core orchestration kernel and typed domain result models for the Trithemius workstation. `TerminalWorkstation` composes `CorpusService`, `SystemService`, lazy-loaded `CipherService`, and a pluggable UI renderer (`ConsoleRenderer` or `JsonRenderer`) behind a unified API.

## Interface
- `TypedResult(dict)` (`results.py`): Base result class providing dictionary backward compatibility alongside attribute access (`__getattr__`, `__setattr__`, `__delattr__`, `to_dict()`).
- Typed result classes (`results.py`): `GematriaResult`, `AtbashResult`, `VigenereResult`, `TotientStreamResult`, `SolveResult`, `CrackResult` (includes optional P3 `diagnostic_tool`, `diagnostic_status`, `diagnostic_summary`, `diag_id`), `HardwareResult` & `StatusResult` (`rust_status`), `LedgerResult`, `TriageResult`, `PeriodResult`, `CribResult`, `RunningKeyResult`, `RunningKeyScanResult`, `KeySweepResult`, `LexiconResult`, `OpsecResult`, `HillResult`, `SboxResult`, `OracleEvalResult`, `StegoDctResult`, `NistF29Result`.
- `TerminalWorkstation` (`workstation.py`): Orchestrator class exposing `COMMAND_DOCS`, `repl()`, `run_gematria()`, `run_atbash()`, `run_vigenere()`, `run_totient_stream()`, `run_totient()`, `run_solve()`, `run_crack()`, `run_crack_batch()`, `run_triage()`, `run_period()`, `run_crib()`, `run_running_key()`, `run_running_key_scan()`, `run_key_sweep()`, `run_explain()`, `run_lexicon()`, `run_opsec()`, `run_layout()`, `run_hill()`, `run_sbox()`, `run_oracle()`, `run_stego_dct()`, `run_nist_f29()`, `run_organize()`, `run_page()`, `run_hardware()`, `run_ledger()`, `run_profile()`, `run_status()`, and `run_bench()`.
- Constants (`workstation.py`): `BASE_DIR`, `CORPUS_DIR`, `DB_DIR`.

## Invariants
- `TypedResult` preserves full `dict` compatibility while raising `AttributeError` when accessing missing keys as attributes.
- `TerminalWorkstation.ciphers` is lazy-loaded on first property access to keep CLI cold-start overhead minimal.
- `TerminalWorkstation.__getattr__` delegates `print_*`, `render_json`, and `print_json` calls to `self.ui`.
- `run_crack` captures `calc_steps` into `self.last_calc_steps` when returned by the solver.
- `run_crack_batch` lazily imports `BatchCrackRunner` from `workstation.services.batch_crack_service`.

## Side Effects
- `workstation.py` inserts `BASE_DIR` into `sys.path` if not already present.
- `TerminalWorkstation.__init__` mutates `settings.low_spec = True` on the active `Settings` singleton when initialized with `low_spec=True`.
- Delegated service operations perform filesystem reads/writes, SQLite ledger queries/updates, subprocess execution, and terminal/JSON output via `self.ui`.

## Verification
- Run: `./venv/bin/python -m pytest`
