# agents

## Overview
The `agents` package implements persistent cryptanalytic accounting, statistical evidence tracking, and reproducible experiment journaling for the Trithemius workstation. It coordinates hypothesis deduplication across solver runs in SQLite (`ledger.sqlite3`), tracks empirical detector power and Bayesian posterior updates (`evidence.py`), manages Donation e-LOND online false-discovery-rate streams and batch checkpoints (`ledger.py`), and records signal-safe run lifecycles with idempotent Obsidian vault Markdown exports (`experiment_journal.py`).

## Interface
- `agents/ledger.py`:
  - `get_db_path()`, `_resolve_db_path()`, `_resolve_db_from_dir()` — SQLite ledger path resolution honoring `TRITHEMIUS_LEDGER_DB` and `DB_PATH` overrides.
  - `backup_ledger(db_path=None)` — creates timestamped SQLite backups via the SQLite backup API.
  - `canonical_page(page)`, `canonical_json(data)`, `canonical_key(...)`, `compute_canonical_fingerprint(...)`, `compute_batch_digest(...)`, `compute_corpus_manifest_sha256(...)` — canonical page normalization, deterministic JSON serialization, and SHA-256 key/corpus digests.
  - `InMemoryDonationStream` (`evaluate()`, `snapshot()`, `pending_e_stream_rows()`), `get_e_stream_snapshot()`, `evaluate_and_record_donation_elond()` — Donation e-LOND online FDR evaluation and `online_e_stream` persistence.
  - `TestedKeySet` (`contains()`, `encode_blob()`, `decode_blob()`, `load()`, `filter_untested()`, `add_and_save()`) — byte-transposed, zlib-compressed uint64 fingerprint set for O(log N) tested-key deduplication.
  - `has_attempt_been_tried()`, `log_canonical_attempt()`, `count_attempts()`, `has_been_tried()`, `record_attempt()`, `record_attempts_batch()`, `record_sweep_summary_and_candidates()`, `has_sweep_run()`, `summary()` — canonical and legacy attempt deduplication, recording, and sweep summaries.
  - `get_tested_words()`, `get_tested_cribs_by_mode()`, `is_word_tested()`, `filter_untested_words()`, `query_similar_attempts()`, `get_attempts_stats()`, `export_ledger_json()` — tested-word/crib queries, similarity lookups, and JSON ledger export.
  - `create_or_resume_batch()`, `commit_page_batch_result()` — resumable batch execution and per-page checkpoint persistence in `batch_runs` and `batch_page_checkpoints` (including `interrupter_mode` and `unicity_status`).
  - `record_diagnostic_attempt()`, `query_diagnostic_attempts()` — isolated persistence and lookup in `diagnostic_attempts` for P3 tools (`algebraic`, `rsa_audit`, `ecc_stream`).
- `agents/evidence.py`:
  - `evidence_status(outcome, detector_power, threshold=0.9, conditional=False, unicity_status="IDENTIFIABLE")` — classifies outcomes (`positive -> 'candidate'`, `UNDERDETERMINED` negative -> `'inconclusive'`, uncalibrated/under-threshold negative -> `'inconclusive'`, `'conditional_negative'`, or `'excluded'`).
  - `posterior_after_negative(prior, detector_power)` — Bayesian posterior probability update after a negative trial.
  - `init_evidence_schema(db_path=None)`, `invalidate_underdetermined_exclusions(...)`, `record_detector_power(...)`, `record_plant_and_recover_report(...)`, `get_detector_power(...)` — atomic 5-column PK (`detector_id, family, n_symbols, interrupter_mode, params_json`) `detector_power` management.
- `agents/experiment_journal.py`:
  - `get_vault_dir()`, `sanitize_path_for_log()`, `sanitize_command()`, `resolve_code_revision()`, `compute_bytes_sha256()`, `compute_file_sha256()`, `resolve_input_metadata()` — vault path resolution, repo-relative/home-redacted path and command sanitization, git HEAD revision lookup (cached with 10s TTL), and SHA-256 input fingerprinting.
  - `ExperimentRunRecorder` (`_write_final_state()`, `finalize_from_result()`) and `record_experiment_run(...)` — context manager recording run lifecycle, scores, and output references in `experiment_runs` with re-entrancy protection and `SIGTERM`/`KeyboardInterrupt` handling.
  - `export_experiments_to_vault(...)` — idempotent Markdown export of `experiment_runs` (and optionally `sweep_summaries`) to `<vault_dir>/Experiments/`, preserving `## Human Annotations` outside generated markers.

## Invariants
- `[agents/ledger.py:canonical_page]` All ledger page identifiers are normalized (stripping quotes, directory paths, extensions, `page_` prefixes, and leading zeros except `'0'`) before indexing, deduplication, or checkpointing.
- `[agents/ledger.py:canonical_key]` `[agents/ledger.py:compute_canonical_fingerprint]` Canonical deduplication keys and fingerprints are deterministic SHA-256 hashes over sorted-key compact JSON (`separators=(",", ":")`) and normalized page/method/parameter inputs.
- `[agents/ledger.py:get_db_path]` `[agents/evidence.py:_resolve_db_path]` Database path resolution dynamically checks `TRITHEMIUS_LEDGER_DB` at call time while preserving explicit `db_path` arguments and direct module-level `DB_PATH` monkeypatches.
- `[agents/ledger.py:_connect]` Before applying schema DDL to an existing non-empty SQLite database lacking `canonical_attempts` or `experiment_runs`, `_connect` creates a timestamped backup via `backup_ledger()`.
- `[agents/ledger.py:TestedKeySet]` `TestedKeySet` stores sorted unique uint64 hashes in versioned (`VERSION = 1`), little-endian byte-transposed zlib blobs and compacts chunks once `COMPACT_THRESHOLD` (16) chunks accumulate.
- `[agents/evidence.py:evidence_status]` Negative outcomes require `detector_power >= threshold` (default `0.9`) to be classified as `'excluded'`; otherwise they are `'inconclusive'` (or `'conditional_negative'` when `conditional=True`).
- `[agents/experiment_journal.py:record_experiment_run]` Re-entrant calls inside an active `_ACTIVE_RUN_ID` context yield a nested no-op `ExperimentRunRecorder` (`is_nested=True`) so only the outermost run writes to `experiment_runs`.
- `[agents/experiment_journal.py:export_experiments_to_vault]` Vault Markdown exports only rewrite content inside `<!-- trithemius:generated:start -->` ... `<!-- trithemius:generated:end -->` markers, preserving human annotations.

## Side Effects
- `[agents/ledger.py:_connect]` `[agents/evidence.py:init_evidence_schema]` Creates parent directories and initializes/migrates SQLite tables (`attempts`, `canonical_attempts`, `sweep_summaries`, `tested_key_chunks`, `online_e_stream`, `experiment_runs`, `batch_runs`, `batch_page_checkpoints`, `diagnostic_attempts`, `detector_power`) with `WAL` journal mode (`_connect`) and busy timeouts.
- `[agents/ledger.py:backup_ledger]` Writes timestamped `.bak` SQLite database copies alongside the target ledger file.
- `[agents/ledger.py:export_ledger_json]` Writes a JSON snapshot of ledger tables and corpus manifest digests to `output_path`.
- `[agents/experiment_journal.py:resolve_code_revision]` Spawns `git rev-parse` and `git status` subprocesses (2s timeout) to resolve the repository revision.
- `[agents/experiment_journal.py:record_experiment_run]` Inserts and updates rows in `experiment_runs`, temporarily installs a `SIGTERM` handler on the main thread, optionally writes debug logs to `sys.stderr` when `TRITHEMIUS_JOURNAL_DEBUG=1`, and triggers `export_experiments_to_vault()` on exit when `TRITHEMIUS_AUTO_EXPORT_VAULT=1`.
- `[agents/experiment_journal.py:export_experiments_to_vault]` Opens the ledger SQLite database in read-only URI mode (`?mode=ro`) and atomically writes Markdown files (via temporary file + `os.replace`) into `<vault_dir>/Experiments/`.

## Verification
- Run: `./venv/bin/python -m pytest`
