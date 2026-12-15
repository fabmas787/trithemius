# scripts

## Overview
Standalone CLI utilities and operational harnesses for the Trithemius Cryptanalytic Workstation. Category A & B operational scripts (`benchmark.py`, `calibrate_power.py`, `export_experiments.py`, `normalize_runes.py`, `porta.py`, `solve_canonical.py`, `split_master_transcript.py`, `totient_stream.py`) now serve as thin CLI shims delegating execution through `workstation.services` (`SystemService`, `CorpusService`, `CipherService`), while preserving their importable library helpers and direct script usage alongside the unified `trithemius` CLI subcommands (`corpus`, `export`, `bench calibrate`, `solve`, `totient-stream`). `cryptanalyze_page56.py` remains a standalone Page 56 research harness.

## Interface
- `scripts/__init__.py`: Empty package marker.
- `scripts/benchmark.py`: `get_bench_dir()`, `get_history_file()`, `get_baselines_file()`, `get_profile_pstats()`, `time_callable()`, `clear_agrippa_caches()`, `run_benchmark()`, `save_history_entry()`, `load_baselines()`, `save_baseline()`, `print_telemetry_table()`, `main()` (CLI flags: `--profile`, `--save-baseline`, `--compare`).
- `scripts/calibrate_power.py`: `calibrate_power()`, `main()` — synthetic Plant-and-Recover power calibration across cipher families, lengths, and Rust/`TRITHEMIUS_NO_RUST=1` backends persisted via `agents.evidence` (CLI flags: `--families`, `--lengths`, `--trials`, `--seed`, `--db-path`, `--json`).
- `scripts/cryptanalyze_page56.py`: `load_page_56_transcript()`, `sieve_primes()`, `reconstruct_formatted_latin()`, `evaluate_candidate()`, `execute_hypothesis_1_euler_totient()`, `generate_pisano_stream()`, `execute_hypothesis_2_pisano_recurrence()`, `execute_hypothesis_3_clause_word_vigenere()`, `enrich_with_surrogate_tests()`, `log_top_candidates_to_ledger()`, `run_cryptanalysis()`, `main()` (CLI flags: `--corpus`, `--top-k`, `--no-log`, `--json`).
- `scripts/export_experiments.py`: `build_parser()`, `main()` (CLI flags: `--db-path`, `--vault-dir`, `--run-id`, `--method`, `--outcome`, `--since`, `--include-sweeps`, `--json`).
- `scripts/normalize_runes.py`: `normalize_text()`, `main()` (CLI args/flags: `input_file`, `-o`/`--output`).
- `scripts/porta.py`: `file_sha256()`, `normalize_for_hash()`, `normalized_sha256()`, `file_normalized_sha256()`, `classify_content()`, `find_and_remove_duplicates()`, `organize_corpus()` (CLI flag: `--dedup`).
- `scripts/solve_canonical.py`: `main()` (CLI args/flags: `target`, `--json`, `--verbose`/`-v`, `--no-log`).
- `scripts/split_master_transcript.py`: `parse_delimiters()`, `format_chunk_runes()`, `transliterate_chunk()`, `process_master_file()`, `main()` (CLI flags: `--dry-run`, `--force`).
- `scripts/totient_stream.py`: `resolve_input()`, `main()` (CLI args/flags: `mode`, `text`, `--offset`, `--f-skip`, `--skip-indices`, `--no-separators`, `--json`, `--quiet`/`-q`, `-o`/`--output`, `--no-log`).

## Invariants
- **Dynamic Benchmark Path Resolution (`benchmark.py`)**: `get_bench_dir()`, `get_history_file()`, `get_baselines_file()`, and `get_profile_pstats()` resolve paths dynamically from `TRITHEMIUS_BENCH_DIR` (defaulting to `vectordb/`) while honoring direct module-attribute monkeypatches. `time_callable()` restores `gc` state in a `finally` block, and `save_baseline()` writes atomically via a PID-suffixed temp file and `os.replace()`.
- **Page 56 Transcript & Gatekeeper Integrity (`cryptanalyze_page56.py`)**: `load_page_56_transcript()` enforces `rune_count == 273`, `prime_sum == 14142`, `len(clauses_indices) == 4`, and `clause_lengths == [13, 71, 114, 75]`. `evaluate_candidate()` rejects any candidate with `score_composite_runes < -3.38` and otherwise requires `is_plausible_runic` or (`is_plausible_english` and `word_ratio >= 0.25` and `ngram_score >= 0.15` and `chi_squared_per_symbol < 0.75`).
- **Corpus Protection & Nomenclature (`porta.py`, `split_master_transcript.py`)**: `porta.py` excludes `SYSTEM_RESERVED_FILES` and dot/underscore-prefixed files, deterministically prefers `page_`-prefixed files during deduplication, and never renames `page_XX_runes.md`, `page_XX_solved.md`, or `harvest_*` files. `split_master_transcript.py` never overwrites `page_XX_solved.md` and writes `page_XX_runes.md` atomically via temp file + `os.replace()`.
- **Canonical Exit Codes & Input Validation (`solve_canonical.py`, `totient_stream.py`, `normalize_runes.py`)**: `solve_canonical.py` exits `0` on full verification pass, `1` on verification failure, and `2` on exception. `totient_stream.py` rejects negative `--offset` or malformed `--skip-indices` via `parser.error()`. `normalize_runes.py` normalizes punctuation (`•`/`·` to `᛫`, `:`/`;` to `᛬`) while preserving `INDEX_BY_RUNE` runes and ASCII characters.

## Side Effects
- **Benchmark Artifacts (`benchmark.py`)**: Creates `get_bench_dir()`, appends JSONL entries to `bench_history.jsonl`, updates `bench_baselines.json`, writes `benchmark_profile.pstats` under `--profile`, toggles `gc`, and clears `agrippa` LRU caches.
- **Ledger & Experiment Journal Writes (`cryptanalyze_page56.py`, `solve_canonical.py`, `totient_stream.py`)**: Unless `--no-log` is specified, records experiment runs via `agents.experiment_journal.record_experiment_run()`; `cryptanalyze_page56.py` also inserts or updates top candidates in the SQLite `canonical_attempts` table.
- **Filesystem & Vault Mutations (`export_experiments.py`, `normalize_runes.py`, `porta.py`, `split_master_transcript.py`, `totient_stream.py`)**: `export_experiments.py` writes Markdown notes to the Obsidian vault; `porta.py` moves duplicate corpus files to `corpus/_duplicates/` and renames non-protected files; `split_master_transcript.py` creates `corpus/page_XX_runes.md` (unless `--dry-run`); `normalize_runes.py` and `totient_stream.py` write output files when `-o`/`--output` is provided.

## Verification
- Run: `./venv/bin/python -m pytest`
