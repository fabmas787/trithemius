# Project: Trithemius Liber Primus Research Workstation

## Current Architecture
- **Interactive Terminal Workstation & CLI**: `trithemius.py` backward-compatible facade routing to `workstation/core/workstation.py`.
- **Domain Services Architecture**:
  - `CipherService` (`workstation/services/cipher_service.py`): Encapsulates classical and Liber Primus ciphers, triage, cascaded solvers, key sweeps, Hill/S-Box/Stego/NIST/Oracle engines, and OpSec inspection.
  - `BatchCrackRunner` (`workstation/services/batch_crack_service.py`): 4-tier adaptive escalation (`--auto`) and unattended sequential `crack-batch` execution with `spawn` timeout isolation, SQLite checkpointing, and Benjamini-Hochberg FDR reconciliation.
  - `CorpusService` (`workstation/services/corpus_service.py`): Unified document deduplication and normalization (Porta) and page browsing.
  - `SystemService` (`workstation/services/system_service.py`): Offline telemetry inspection, hardware detection (Apple Silicon Metal / ANE / C99 / Rust Tier-2C), SQLite ledger inspection, and benchmarking.
- **Presentation & Dual Rendering**:
  - `TrithemiusApp` (`workstation/ui/tui_dashboard.py`): Event-driven 3-pane Textual TUI dashboard (`--tui`, auto-enabled on interactive TTYs).
  - `ConsoleRenderer` (`workstation/ui/formatters.py`): High-density ANSI terminal layout.
  - `JsonRenderer` (`workstation/ui/json_renderer.py`): Machine-readable JSON output for automated pipelines (`--json`).
  - `TypedResult` hierarchy (`workstation/core/results.py`): Strongly typed domain outputs with dictionary/attribute dual access.
- **Command Routing & REPL**:
  - `CommandSpec` declarative registry (`workstation/commands.py`): **32 registered canonical commands** with CLI router and REPL/TUI shell.
  - Interactive REPL (`workstation/ui/repl.py`): Tab-completion, history, and validated tokenized arguments.
- **Regression Test Baseline**: Automated unit, integration, differential acceleration, AST architecture, and golden master suites in `tests/`.

## Milestone Status
| Milestone | Scope | Status | Notes |
|---|---|---|---|
| M1 | Monolith Refactoring & Service Extraction | COMPLETED | `trithemius.py` decomposed into service facade; domain services in `workstation/services/`. |
| M2 | Dual Presentation & Typed Results | COMPLETED | `ConsoleRenderer`, `JsonRenderer` (`--json`), and `TypedResult` dataclasses implemented. |
| M3 | CLI/REPL Command Parity & Autocomplete | COMPLETED | Declarative `CommandSpec` registry in `workstation/commands.py` with CLI/REPL/TUI parity. |
| M4 | Performance & Golden Master Hardening | COMPLETED | Unified corpus enumeration, GC-safe benchmarks, and isolated golden master verification. |
| M5 | Offline Cryptanalysis Core Consolidation | COMPLETED | Removed legacy AI/RAG subsystem; standardized offline SQLite ledger and C99/Metal solvers. |
| M6 | Adaptive Batch Cracker & Tier-2C Rust Kernels | COMPLETED | Added 4-tier `--auto` / `crack-batch` checkpointed runner, Futhorc dual-reading orthography, and `trithemius_rs` PyO3/rayon kernels. |

## Code Layout
- `trithemius.py`: CLI entrypoint and backward-compatible facade.
- `workstation/`: Core workstation kernel, 4 domain services (including `batch_crack_service.py`), UI renderers, and CLI/REPL routers.
- `ciphers/`: 40 Python modules + 3 native C/Obj-C sources (`native_engine.c`, `metal_engine.m`, `stego_dct_native.c`) covering $\text{GF}(29)$ taxonomy, Gematria Primus, Vigenère mod-29, extended solvers, Hill/S-Box/MASC/Skip-Beam/Lattice/Stego/NIST/Oracle engines, ANE/Metal/C99/Rust acceleration, and OpSec verification.
- `trithemius_rs/`: Tier-2C Rust/PyO3 extension crate (`lib.rs`, `ngram_lm.rs`, `masc_beam.rs`, `skip_beam.rs`, `viterbi_fskip.rs`, `abi3-py310`).
- `scripts/`: 8 utilities — corpus librarian (`porta.py`), partitioning (`split_master_transcript.py`), solvers & cryptanalysis (`solve_canonical.py`, `totient_stream.py`, `cryptanalyze_page56.py`), rune normalizer (`normalize_runes.py`), Obsidian export (`export_experiments.py`), and benchmarking (`benchmark.py`).
- `agents/`: Bayesian epistemic evidence ledger (`evidence.py`), SQLite deduplication & batch-checkpoint ledger with `TestedKeySet` bitsets and Donation e-LOND streams (`ledger.py`), and Obsidian experiment journal (`experiment_journal.py`).
- `corpus/`: Standardized page transcripts (`page_XX_runes.md`, `page_XX_solved.md`), indexes, and reference literature (`corpus/reference_texts/`).
- `wordlists/`: Deduplicated uppercase English wordlists totaling 1,248,755 words (`00_sacred_lexicon.txt`, `01_english_dictionary.txt`, `02_english_ngrams_extra.txt`).
- `vectordb/`: Local SQLite hypothesis ledgers (`ledger.sqlite3`, created on demand) and cached background bigram tables (`z29_background_bigrams.json`).
- `tests/`: **554 unit and integration tests across 63 test modules**, AST architecture checks (`test_architecture.py`), differential acceleration parity tests (`test_differential_accel.py`, `test_rust_accel.py`), audit regression tests (`test_audit_regressions.py`), and golden master suites (`tests/golden/`).
