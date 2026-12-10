# workstation/services

## Overview
Domain service layer encapsulating Liber Primus cryptanalysis, corpus management, system telemetry/benchmarking, and unattended checkpointed batch solving.

## Interface
- Package lazy exports (`__init__.py`): `CipherService`, `CorpusService`, `SystemService` via PEP 562 `__getattr__`.
- `CipherService` (`cipher_service.py`): Implements `run_gematria()`, `run_atbash()`, `run_vigenere()`, `run_totient_stream()`, `run_totient()`, `run_solve()`, `run_crack()`, `run_triage()`, `run_period()`, `run_crib()`, `run_running_key()`, `run_running_key_scan()`, `run_key_sweep()`, `run_lexicon()`, `run_opsec()`, `run_layout()`, `run_hill()`, `run_sbox()`, `run_oracle()`, `run_stego_dct()`, and `run_nist_f29()`.
- `CorpusService` (`corpus_service.py`): Implements `run_organize(quiet=None)` and `run_page(page_num, quiet=None)`.
- `SystemService` (`system_service.py`): Implements `run_hardware()`, `run_ledger(target=None)`, `run_profile(mode=None, quiet=None)`, `run_status()`, and `run_bench(profile=False, compare=None, save_baseline=None, quiet=None)`.
- Adaptive & batch runner (`batch_crack_service.py`): `POLICY_VERSION = "v2"`, `DEFAULT_BATCH_TIMEOUT`, `GRACE_SECONDS`, `MIN_TIER2_BUDGET`, `MIN_TIER3_BUDGET`, `TierSpec`, `TierResult` (`unicity_status`, `interrupter_mode`), `compute_solver_digest()`, `discover_unsolved_pages()`, `plan_escalation_tiers()`, `run_adaptive_crack()`, `compute_benjamini_hochberg()` (`fdr_regime="post_batch_bh"`), and `BatchCrackRunner`.

## Invariants
- `CipherService._resolve_cipher_input` resolves file paths, `corpus/` relative files, page ranges (`A-B` for `0 <= a <= b <= 73`), comma-separated page lists, and single page numbers (`page_XX_runes.md`/`.txt` before boundary-safe glob fallback).
- `CipherService.run_key_sweep` converts keys to `Z_29` shift vectors before rotation/variant expansion (preserving digraphs) and deduplicates via `TestedKeySet` unless `force=True`.
- `plan_escalation_tiers` constructs a deterministic Tier 0–3 plan gated by triage signals and remaining wall-clock budget (`MIN_TIER2_BUDGET`, `MIN_TIER3_BUDGET`).
- `batch_crack_service` isolates timed-out/batch worker runs via `multiprocessing.get_context("spawn")` with `defer_ledger_writes=True` in workers and parent-only SQLite checkpoint commits.
- `CipherService.run_crack` routes opt-in P3 diagnostic flags (`--algebraic`, `--rsa-audit`, `--ecc-stream`) lazily with `<= 4 MB` input caps and `diagnostic_attempts` persistence, bypassing `_resolve_cipher_input` for algebraic and RSA inputs.
- `compute_benjamini_hochberg` annotates `page_records` in-place with raw `batch_p_value`, `batch_p_adj`, `fdr_regime="post_batch_bh"`, and `promotion_status`.

## Side Effects
- Reads corpus pages, reference texts, wordlists, and target artifacts from disk.
- Reads and writes SQLite ledger state in `agents.ledger` (`TestedKeySet`, `log_running_key_attempt_to_ledger`, `create_or_resume_batch`, `commit_page_batch_result`).
- `BatchCrackRunner.run` registers/restores a `SIGINT` handler, spawns `spawn` worker processes, and atomically writes `reports/crack_batch_<batch_id>.json` and `.md`.
- `CorpusService.run_organize` invokes `scripts.porta.organize_corpus(auto_rename=True)`, which may rename or relocate duplicate corpus files.
- `SystemService.run_bench` writes benchmark history, baselines, or cProfile `.pstats` artifacts via `scripts.benchmark`; `SystemService.run_profile` mutates `settings.low_spec` and `ws.low_spec`.

## Verification
- Run: `./venv/bin/python -m pytest`
