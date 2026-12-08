# Offline Checkpointed `/crack` Escalation and Batch Runner

* **Author:** Fabio Masullo
* **Status:** Ready for Implementation (Post-Review Corrected)
* **Date:** 2026-12-06

--------------------------------------------------------------------------------

## Overview

This design adds two offline orchestration capabilities on top of `/crack` (the workstation's single-page cryptanalytic solver command backed by `crack_liber_primus()` in `ciphers/taxonomy.py`):

1. **Adaptive single-page mode (`/crack <target> --auto`):** Uses statistical triage signals to deterministically select and escalate solver flags across a 4-tier ladder (Tiers 0–3).
2. **Unattended batch runner (`crack-batch` CLI subcommand):** Sequentially sweeps unsolved `page_XX_runes.md` files in `corpus/` under a hard per-page wall-clock timeout, process-level isolation, and crash-safe SQLite checkpointing in `ledger.sqlite3`.

Candidates that pass the promotion gate are written only to a dedicated results report (`reports/crack_batch_<batch_id>.md` and `.json`, gitignored) and `ledger.sqlite3`. Neither `corpus/` nor `SOLVED_PAGES_REGISTRY` (the canonical ground-truth registry of solved pages) is ever modified.

## The Problem

Today, `/crack` automates a single-target cryptanalytic cascade (`crack_liber_primus()`), but three operational steps around that call remain manual:

1. **Manual Flag Selection:** Deciding when to enable `--f-skip`, `--rotations`, `--anti-repeat`, `--route-2d`, `--sbox`, `--hill`, `--compound`, `--extended-dict`, `--deep`, or `--randomize` requires manual trial and error. Enabling every flag blindly wastes compute and inflates false positives.
2. **No Unattended Multi-Page Sweep:** Sweeping all unsolved `page_XX_runes.md` pages in `corpus/` requires manual invocation per page. Without a hard per-page wall-clock limit, a single expensive page stalls the sweep; without persistent checkpoints, a crash or manual interrupt forces restarting from scratch.
3. **Unsafe Auto-Promotion Risk:** Writing unverified heuristic hits directly into `corpus/page_XX_solved.md` or `SOLVED_PAGES_REGISTRY` would poison downstream running-key and key-stream analyses if a statistical false positive slipped through.

## Goals

- Eliminate manual flag selection for single-page runs via `/crack <target> --auto` using deterministic rules over existing `triage_cipher()` and `consensus_key_length_estimation()` signals.
- Enable unattended offline sweeps across unsolved `corpus/page_XX_runes.md` pages via `crack-batch` with `--pages`, `--dry-run`, `--max-pages`, `--resume`, `--batch-id`, `--retry-timed-out`, and `--export-report`.
- Enforce hard per-page wall-clock timeouts (`--timeout 180` default in batch mode) using `multiprocessing.get_context("spawn")` worker isolation so blocked C99 or Metal GPU calls cannot hang a sweep.
- Provide crash-safe checkpointing via atomic SQLite transactions and parent-only writes in `ledger.sqlite3`, invalidating stale checkpoints when the canonical `Z_29` input, solver code, or escalation policy changes.
- Control multiple-testing false positives across tiers and pages using per-page anytime-valid Donation e-LOND (`--fdr`) during execution and batch-level Benjamini–Hochberg (`batch_p_adj`) as a batch-wide advisory check in the final report.
- Promote passing candidates only to atomic `.md`/`.json` results reports (with untruncated `plaintext_latin` and `plaintext_latin_wiki`) and `ledger.sqlite3`.
- Keep CLI cold-start latency under 50 ms via strict lazy imports and maintain CLI/REPL/TUI validation parity.

## Non-Goals

- Modifying, adding to, or deleting files in `corpus/` or mutating `SOLVED_PAGES_REGISTRY`.
- Calling any external network APIs or remote LLMs (the entire loop remains strictly offline).
- Building machine-learning, reinforcement-learning, or bandit-based flag schedulers.
- Running multiple pages concurrently across processes (concurrent Metal GPU / Apple Neural Engine (ANE) sweeps thrash unified memory and Metal command queues).
- Embedding batch orchestration or checkpoint state inside `ciphers/taxonomy.py`.

## Open Questions

- None.

## Critical User Journeys (CUJs)

### CUJ 1: Single-Page Adaptive Escalation (`/crack <target> --auto`)

- **Given:** The operator has a target page or raw rune text and wants `/crack` to choose and escalate solver flags automatically.
- **When:** The operator runs `/crack 56 --auto` (optionally with orthogonal runtime flags such as `--timeout 120`, `--seed 42`, `--no-metal`, `--no-ane`, or `--json`).
- **Then:** The orchestrator runs adaptive escalation across solver strategies based on the page's statistical signature, halts immediately if a candidate passes the promotion gate, and prints the ranked candidates with the escalation rationale (or emits valid JSON to `stdout` when `--json` is set, routing progress to `stderr`).

### CUJ 2: Unattended Batch Sweep with Crash Recovery (`crack-batch`)

- **Given:** `corpus/` contains unsolved `page_XX_runes.md` files, and the operator wants an unattended offline sweep that survives timeouts, crashes, or `SIGINT`.
- **When:** The operator runs `./venv/bin/python -m workstation.cli crack-batch --timeout 180` (or later resumes with `crack-batch --resume --retry-timed-out`).
- **Then:** The coordinator enumerates unsolved `page_XX_runes.md` files, executes each page sequentially in an isolated worker under a hard per-page deadline, commits checkpoints and attempts atomically to `ledger.sqlite3`, and updates the `.md`/`.json` results report atomically after every page without touching `corpus/` or `SOLVED_PAGES_REGISTRY`.

--------------------------------------------------------------------------------

## Technical Plan

### Architecture & Module Boundaries

Batch orchestration and adaptive escalation live in a dedicated lazy-loaded service module (`workstation/services/batch_crack_service.py`) rather than inside `ciphers/taxonomy.py`. Existing `agents/experiment_journal.py` (`resolve_input_metadata()`, `_atomic_write_text()`, `_SigTermInterrupt`) and `agents/ledger.py` (`canonical_page()`, `sweep_summaries`, `online_e_stream`) are reused and extended.

`crack-batch` is a **CLI-only** execution command (matching `--json` on `/crack`). `workstation/commands.py` registers `CommandSpec(name="crack-batch", ...)` for help/validation parity; invoking `/crack-batch` in REPL or TUI prints a direct message pointing to the CLI `crack-batch` subcommand. `/crack --auto` works identically across CLI, REPL, and TUI (with TUI validating `--auto` flag conflicts before switching tabs).

```text
CLI (crack-batch / crack --auto) --(lazy import)--> batch_crack_service.py (Parent Coordinator)
                                                          |
                              +---------------------------+---------------------------+
                              | (1) spawn worker + Queue + Event + e-stream snapshot  | (3) BEGIN IMMEDIATE
                              v                                                       v
                   Worker Process (spawn)                                       ledger.sqlite3
                   - defer_ledger_writes=True                                   - batch_runs
                   - InMemoryDonationStream (shadow state)                      - batch_page_checkpoints
                   - Tier 0..3 delta execution                                  - canonical_attempts / e-LOND
                              |                                                       |
                              +--- (2) Stream TierResult after EACH tier -------------+
                                   (parent drains Queue during deadline poll)         |
                                                                                      v (4) atomic os.replace
                                                                       reports/crack_batch_<id>.{json,md}
```

### Signal-Driven 4-Tier Escalation & Delta Execution

1. **Tier 0 (Baseline & Triage):** Runs default `crack_liber_primus(..., use_donation_fdr=True, use_glm=True)`. Captures and caches `triage_cipher()` and `consensus_key_length_estimation()` outputs.
2. **Tier 1 (Signal-Gated Specialization — Delta Only):** Runs only if Tier 0 fails the promotion gate **and** at least one triage predicate fires (otherwise logged as `skipped_no_signal` and bypassed directly to Tier 2):
   - `doublet_suppressed` (`doubles_elevation_ratio < 0.45`, `0 in indices`, `n >= 40`) enables `--f-skip`.
   - `classification == "PERIODIC_POLYALPHABETIC"` or strong period consensus enables `--rotations` and `--anti-repeat`.
   - `classification == "TRANSPOSITION_LAYER"` (`kappa >= 1.55`, low `bigram_ic`) enables `--route-2d`.
   - `classification == "APERIODIC_OR_STREAM"` (`kappa < 1.14`) enables `--sbox` and `--hill-dim 2`.
3. **Tier 2 (Combinatorial Expansion — Delta Only):** Runs if Tier 1 fails and `remaining_sec >= min_tier2_budget` (`30s`), enabling `--compound`, `--f-skip`, `--rotations`, and `--extended-dict` (when `n >= 60`).
4. **Tier 3 (Deep Exhaustive & Randomized — Delta Only):** Runs if Tier 2 fails and `remaining_sec >= min_tier3_budget` (`45s`), enabling `--deep`, `--hill-dim 3`, and `--randomize` with a deterministic `--seed`.

To avoid re-running Phase 1–3 baseline checks across Tiers 1–3, `crack_liber_primus()` accepts optional `cached_triage`, `cached_periods`, and `skip_baseline: bool = False`.

**Flag Precedence:** Orthogonal runtime flags (`--timeout`, `--seed`, `--no-metal`, `--no-ane`, `--json`) are permitted with `--auto`. Combining tier-controlled solver flags (`--deep`, `--compound`, `--f-skip`, `--rotations`, `--anti-repeat`, `--route-2d`, `--sbox`, `--hill`, `--extended-dict`, `--randomize`) with `--auto` is rejected with a CLI/REPL/TUI validation error.

### Hard Timeouts, `spawn` Isolation & Single-Writer SQLite

1. **Execution Mode (`spawn` vs. In-Process):**
   - `crack-batch` and `/crack --auto --timeout <N>` execute the target page inside one `multiprocessing.get_context("spawn")` worker (avoiding macOS Objective-C/Metal `fork` crashes and reloading heavy assets only once per page).
   - `/crack --auto` *without* `--timeout` executes **in-process** so REPL/TUI live `progress_callback` telemetry and `Ctrl+C` cooperative cancellation continue to work without subprocess overhead.
2. **Two-Stage Deadline & Tier-Streaming IPC (Zero Loss on `SIGKILL`):**
   - Inside the `spawn` worker, each completed tier (Tiers 0–3) immediately pushes a `TierResult` payload (best candidates, escalation log entry, updated `InMemoryDonationStream` state, and pending ledger writes for that tier) onto the `Queue`.
   - The worker installs a `SIGTERM` handler that sets a lock-free local boolean flag (`_local_cancel = True`); a `_CompositeCancelEvent` wrapper exposes `.is_set() -> bool` as `mp_cancel_event.is_set() or _local_cancel`, avoiding any lock/semaphore acquisition inside the signal handler.
   - The parent coordinator drains the `Queue` non-blockingly (`get_nowait()`) while polling the deadline. At `T - grace` (`grace = 5s`), the parent sets `mp_cancel_event`. At `T`, if the worker is still alive, the parent sends `SIGTERM` (1s wait) then `SIGKILL`, discarding the queue without deadlocking on `join()`.
   - Because completed tiers were already drained, a `SIGKILL` in Tier 3 still preserves and commits Tiers 0–2 (`highest_tier_completed = 2`, `status = "timed_out"`, `termination_reason = "sigkill_timeout"`). Parent `SIGINT` terminates any active child and marks the in-flight page `interrupted` before exiting.
3. **Parent-Only SQLite Writes (`defer_ledger_writes=True` + Shadow `online_e_stream`):** `crack_liber_primus()` accepts `defer_ledger_writes: bool = False`, `donation_scope: Optional[str] = None`, and `initial_e_stream_state: Optional[Dict[str, Any]] = None`. When `defer_ledger_writes=True`, `evaluate_and_record_donation_elond()` updates an in-memory `InMemoryDonationStream` shadow state (seeded from the parent's snapshot) so `is_statistically_significant` is computed accurately inline across Tiers 0–3, while all pending `online_e_stream`, `tested_keys`, and `canonical_attempts` writes are buffered in memory and streamed in each `TierResult`. Only the parent coordinator commits to `ledger.sqlite3` inside `BEGIN IMMEDIATE`.
4. **Checkpointing & Invalidation:** `batch_page_checkpoints` in `ledger.sqlite3` uses `PRIMARY KEY (batch_id, canonical_page)` and stores non-key validation columns `canonical_rune_sha256`, `solver_digest`, and `policy_version` (`POLICY_VERSION = "v1"` in `batch_crack_service.py`), plus `status` (`pending`, `running`, `completed`, `timed_out`, `interrupted`, `failed`), `highest_tier_completed`, `elapsed_sec`, `termination_reason`, `escalation_log_json`, `best_candidate_json`, and `updated_at`. `solver_digest` hashes `ciphers/*.py`, `ciphers/*.c`, `ciphers/*.metal`, `agents/ledger.py`, and any compiled `.dylib`. On `--resume`, a page is skipped **only** if `status == "completed"` and `(canonical_rune_sha256, solver_digest, policy_version)` all match; otherwise the existing `(batch_id, canonical_page)` row is invalidated and updated in place.

### Unsolved Page Discovery & Batch Flag Precedence

- **Discovery:** Enumerate `corpus/page_[0-9][0-9]_runes.md` (explicitly excluding `_duplicates/` and `harvest_*`), and keep only pages where `resolve_solved_page(page_num) is None`.
- **Selection Precedence:** `--resume` selects the latest incomplete `batch_id` (unless `--batch-id <id>` is given) and skips valid `completed` pages; `--retry-timed-out` implies `--resume` and re-queues `timed_out` and `interrupted` pages (allowing a new `--timeout` override without invalidating `completed` pages); `--pages <spec>` filters the candidate set; `--max-pages <N>` caps newly executed pages in the current invocation.

### Statistical Promotion Gate & Two-Level FDR Reconciliation

- **Per-Page Anytime-Valid Promotion Gate:** A candidate halts escalation and is marked `promoted` when `is_statistically_significant` (from per-page Donation e-LOND scope `batch:<batch_id>:page_<NN>`) AND `z_score >= max(4.5, z_crit)` AND (`aligned_word_ratio >= 0.45` OR `glm_coherent`). Using e-LOND e-values avoids optional-stopping bias across tiers.
- **Batch-Level Reporting & Reconciliation:** `ledger.sqlite3` and the gitignored results reports (`reports/crack_batch_<batch_id>.json` and `.md`) are updated atomically (`NamedTemporaryFile` in target dir + `os.replace()`) after **every completed page**, as well as on batch completion, `SIGINT` shutdown, or `--export-report`.
- **Benjamini–Hochberg Input Contract (`batch_p_adj`):** For each evaluated page `i` in `{1, ..., M}` with a scored best candidate, compute its per-page anytime-valid p-value `p_i = min(1.0, 1.0 / e_max_i)` from the page's Donation e-LOND stream (falling back to Šidák-adjusted `p_adj`, floored at `1e-300`). Apply Benjamini–Hochberg across the `M` scored pages (pages that timed out or failed before producing a scored candidate are excluded from `M` and emit `batch_p_adj = null`):
  - Candidates that passed the per-page gate and satisfy `batch_p_adj < 0.05` are marked `confirmed`.
  - Candidates that passed the per-page gate with `batch_p_adj >= 0.05` are flagged `needs_manual_review (batch_fdr_unconfirmed)`.
  - Both include full untruncated `plaintext_latin` and `plaintext_latin_wiki`.

### Default Configuration

- Batch default per-page timeout: `--timeout 180` seconds (unbounded in-process in `/crack --auto` unless `--timeout` is passed).
- Grace window: `5s`; minimum remaining-budget guards: `min_tier2_budget = 30s`, `min_tier3_budget = 45s`; `POLICY_VERSION = "v1"`.

--------------------------------------------------------------------------------

## Alternatives Considered

### Alternative A: Multi-Armed Bandit / ML Flag Scheduler

- **Pros:** Could adapt weights over many runs.
- **Cons:** Opaque decisions, hard to reproduce, and requires training data that does not exist for unsolved pages.
- **Reason for Rejection:** Deterministic rules over `triage_cipher()` signals are inspectable, reproducible with `--seed`, and require zero training data.

### Alternative B: Cooperative `cancel_event` Only (No `spawn` Subprocess)

- **Pros:** Zero IPC serialization or subprocess startup overhead.
- **Cons:** Cannot preempt blocked C99/Metal kernels mid-call, violating the hard per-page wall-clock timeout requirement.
- **Reason for Rejection:** Hard wall-clock deadlines require process-level `SIGTERM`/`SIGKILL` isolation.

### Alternative C: Per-Tier `spawn` Workers

- **Pros:** Isolates each tier in its own process.
- **Cons:** Reloads Python, NumPy, C99 `.dylib`, and Metal pipelines up to 4 times per page (~0.5–1.5s overhead per spawn).
- **Reason for Rejection:** One `spawn` worker per page with tier-streaming IPC avoids repeated cold starts while preserving `SIGKILL` isolation and zero loss of completed tiers.

--------------------------------------------------------------------------------

## Detailed Implementation Plan

### Target Files to Create/Modify

#### 1. `agents/ledger.py` (Modify)

- **Type / Scope:** Python Persistence Layer (SQLite schema + Donation e-LOND shadow state)
- **Proposed Changes:**
  - Add `batch_runs` (`batch_id PRIMARY KEY`, `config_json`, `status`, `created_at`, `updated_at`) and `batch_page_checkpoints` (`PRIMARY KEY (batch_id, canonical_page)`, non-key columns: `canonical_rune_sha256`, `solver_digest`, `policy_version`, `status`, `highest_tier_completed`, `elapsed_sec`, `termination_reason`, `escalation_log_json`, `best_candidate_json`, `updated_at`) in `_init_schema()`.
  - Add helper functions: `create_or_resume_batch()`, `get_e_stream_snapshot(scope)`, `commit_page_batch_result(...)` (single `BEGIN IMMEDIATE` transaction upserting the checkpoint row and committing `canonical_attempts`, `tested_keys`, and `online_e_stream` updates), and `InMemoryDonationStream` to evaluate `evaluate_and_record_donation_elond()` in-memory without opening SQLite when `defer_ledger_writes=True`.

#### 2. `ciphers/taxonomy.py` (Modify)

- **Type / Scope:** Cryptanalytic Solver Entry Point
- **Proposed Changes:**
  - Extend `crack_liber_primus()` signature with optional parameters: `defer_ledger_writes: bool = False`, `donation_scope: Optional[str] = None`, `initial_e_stream_state: Optional[Dict[str, Any]] = None`, `cached_triage: Optional[Dict[str, Any]] = None`, `cached_periods: Optional[Dict[str, Any]] = None`, and `skip_baseline: bool = False`.
  - When `cached_triage` / `cached_periods` are provided and `skip_baseline=True`, bypass Phase 1–3 recomputation.
  - When `defer_ledger_writes=True`, route `record_attempts_batch()`, `log_canonical_attempt()`, and `evaluate_and_record_donation_elond()` through `InMemoryDonationStream` and an in-memory buffer, returning `pending_ledger_writes` and `e_stream_state` inside the result dict.

#### 3. `workstation/services/batch_crack_service.py` (Create)

- **Type / Scope:** Lazy-Loaded Orchestration Service
- **Proposed Changes:**
  - Define `POLICY_VERSION = "v1"` and `plan_escalation_tiers(triage, periods, remaining_sec, config) -> List[TierSpec]` for deterministic Tier 0–3 routing and `skipped_no_signal` bypass.
  - Implement `compute_solver_digest()` over `ciphers/*.py`, `ciphers/*.c`, `ciphers/*.metal`, `agents/ledger.py`, and compiled `.dylib` files, plus `discover_unsolved_pages(pages_spec)` over `corpus/page_[0-9][0-9]_runes.md` filtered by `resolve_solved_page(page_num) is None`.
  - Implement `_CompositeCancelEvent` and `_worker_run_page(req, result_queue, mp_cancel_event)` using `multiprocessing.get_context("spawn")`, running Tiers 0–3 sequentially with `defer_ledger_writes=True` and pushing a `TierResult` payload to `result_queue` immediately after each completed tier.
  - Implement `run_adaptive_crack(...)` (in-process when `timeout is None`, `spawn` worker when `timeout` is set) and `BatchCrackRunner.run(...)` with non-blocking queue draining, two-stage `T - grace` / `T` timeout enforcement, `SIGINT` cleanup, Benjamini–Hochberg `batch_p_adj` calculation over `p_i = min(1.0, 1.0 / e_max_i)`, and per-page atomic `.json`/`.md` report rendering via `tempfile.NamedTemporaryFile` + `os.replace()`.

#### 4. `workstation/services/cipher_service.py` (Modify)

- **Type / Scope:** Service Facade
- **Proposed Changes:**
  - Update `CipherService.run_crack()` to accept `auto: bool = False` and `timeout: Optional[float] = None`, lazily delegating to `batch_crack_service.run_adaptive_crack()` when `auto=True`.

#### 5. `workstation/commands.py`, `workstation/cli/parser.py`, `workstation/ui/repl.py`, `workstation/ui/tui_dashboard.py` (Modify)

- **Type / Scope:** CLI / REPL / TUI Command & Validation Parity
- **Proposed Changes:**
  - Register `crack-batch` in `workstation/commands.py` (`CLI only` execution) and add `--auto` / `--timeout` to `/crack` `CommandSpec`.
  - Add `--auto` and `--timeout` to `parser.py` (`crack` subparser) and add the `crack-batch` subparser (`--timeout`, `--pages`, `--dry-run`, `--max-pages`, `--resume`, `--batch-id`, `--retry-timed-out`, `--export-report`, `--seed`, `--no-metal`, `--no-ane`, `--json`), keeping `batch_crack_service` imports strictly lazy inside the handler.
  - Update `_parse_crack_args()` in `workstation/ui/repl.py` (single validation source of truth) to reject `--auto` combined with tier-controlled solver flags, and handle `/crack-batch` in REPL/TUI with a clear CLI-only notice. Ensure `tui_dashboard.py` validates `/crack --auto` arguments before switching tabs.

#### 6. `.gitignore` (Modify)

- **Type / Scope:** Repository Ignore Rules
- **Proposed Changes:**
  - Add `reports/crack_batch_*.json` and `reports/crack_batch_*.md` so unattended batch output reports remain untracked.

#### 7. `tests/test_batch_crack.py` (Create)

- **Type / Scope:** Unit & Integration Test Suite (`unittest`)
- **Proposed Changes:**
  - Test `plan_escalation_tiers()`, `InMemoryDonationStream` parity with SQLite `evaluate_and_record_donation_elond()`, `crack_liber_primus(..., defer_ledger_writes=True, skip_baseline=True)` end-to-end, `discover_unsolved_pages()`, checkpoint upsert & invalidation on `canonical_rune_sha256` / `solver_digest` / `policy_version` (verifying zero duplicate rows per `(batch_id, canonical_page)`), two-stage `spawn` timeout (`cancel_event` -> `SIGTERM` -> `SIGKILL`) verifying preservation of prior tiers without `Queue` deadlock, BH `batch_p_adj` with `null` timed-out pages, `--resume` / `--retry-timed-out`, CLI/REPL/TUI `--auto` conflict rejection, and zero mutation of `corpus/`.

### Verification Plan

- **Unit & Integration Tests:** `./venv/bin/python -m unittest tests/test_batch_crack.py tests/test_architecture.py` (with isolated temp `TRITHEMIUS_LEDGER_DB`).
- **Cold-Start Check:** Measure `./venv/bin/python -m workstation.cli --help` startup time to confirm `< 50 ms` cold-start budget is preserved.
- **Golden Snapshots & Full Suite:** Regenerate `tests/golden/ref/` via `./venv/bin/python -m tests.golden.record` inside an isolated temp `TRITHEMIUS_LEDGER_DB` after all code edits are finalized, and run the full test suite (`./venv/bin/python -m unittest discover -s tests`).
