# Trithemius Mathematical & Cryptanalytic Blueprint (v1.1) — Codebase Extension

*   **Author:** Fabio Masullo
*   **Status:** Proposed
*   **Date:** 2026-12-09

---

## Overview

The `trithemius` workstation is an offline cryptanalytic research tool for the *Liber Primus* (Cicada 3301's 29-rune *Gematria Primus* manuscript, modeled over the additive cyclic group $\mathbb{Z}_{29}$ and finite field $\mathbb{F}_{29}$). This design extends the workstation across four independently shippable priority tiers (P0–P3) by upgrading existing Python modules in `ciphers/`, `agents/`, and `workstation/` alongside the Rust PyO3 extension `trithemius_rs`, and by adding three bounded, opt-in modules (`ciphers/algebraic.py`, `ciphers/rsa_audit.py`, `ciphers/ecc_stream.py`).

The primary objective is to close the epistemic loop across the solver pipeline:
1. **Unicity tagging & verdict capping:** Short ciphertexts whose cipher-family keyspace entropy $H(K)$ exceeds available language redundancy $N \cdot D$ are tagged `UNDERDETERMINED` so negative outcomes cap at `'inconclusive'` without suppressing solver execution or positive candidate discovery.
2. **Calibrated inference:** Multi-hypothesis sweeps apply Chao–Shen short-sample entropy, an exact binomial double-rune suppression test (testing whether adjacent identical runes $C_t = C_{t+1}$ occur significantly below the uniform $1/29$ rate), Generalized Pareto Distribution (GPD) tail extrapolation, Donation e-LOND online sequential false discovery rate (FDR) control, and Benjamini–Hochberg FDR (BH-FDR) post-batch summaries.
3. **Plant-and-Recover gating:** Before a cipher family can be marked `'excluded'` in `vectordb/ledger.sqlite3`, it must achieve synthetic Plant-and-Recover detection power $\ge 0.90$ (planting known ciphertexts of that family/length and measuring recovery rate) and hold an `IDENTIFIABLE` unicity verdict.
4. **Hardware acceleration with fallback parity:** Extensions to `trithemius_rs` and NumPy hot paths preserve pure-Python (`numpy=None`, `TRITHEMIUS_NO_RUST=1`) and C99 (`ciphers/native_engine.c`) fallbacks, exact equality on discrete $\mathbb{F}_{29}$/$\mathbb{Q}$ outputs, combined relative/absolute tolerance (`rtol=1e-9`, `atol=1e-12`) on floating-point outputs, and a target CLI cold start under $50\text{ ms}$.

## The Problem

Three structural and statistical gaps limit confidence in current solver results on unsolved *Liber Primus* pages:

1. **False Exclusions on Short Ciphertexts:** `ciphers/unicity.py` computes redundancy $D = \log_2(29) - H_L$ (where $H_L$ is language entropy in bits/rune) and unicity distance $U = H(K)/D$, but does not emit an `UNDERDETERMINED` status when $H(K) > N \cdot D$ (for ciphertext length $N$ runes). Meanwhile, `agents/evidence.py:evidence_status()` requires a non-optional `float` `detector_power` and gates `'excluded'` solely on `detector_power >= 0.9`, allowing short-page negative trials to be marked `'excluded'` even when unique decryption is information-theoretically impossible.
2. **Broken `numpy=None` Fallbacks & Interrupter Ambiguity:** Per [AGENTS.md](../../AGENTS.md) (`## Native C99 & GPU Fallbacks`), pure-Python CPU fallbacks must remain functional when `numpy` or compiled libraries are absent. Today, `ciphers/hill29.py`, `ciphers/spectral_sbox.py`, and `ciphers/solvers_ext.py` raise `ImportError` via `_require_numpy()` when `numpy` is missing. In addition, `ciphers/running_key.py` / `ciphers/native_engine.c` pause keystream advance on *plaintext* Fehu (rune `0`, `ᚠ`), whereas `ciphers/interrupter.py` / `trithemius_rs/src/viterbi_fskip.rs` pass through *ciphertext* Fehu without an explicit ledger key distinguishing the two interrupter modes.
3. **Missing Bounded Algebraic, RSA, and ECC Diagnostics:** Researchers investigating nonlinear $\mathbb{F}_{29}$ recurrences, RSA/PGP key weaknesses (extending `ciphers/zimmermann.py`, which currently verifies RFC 4880 v4 RSA signatures), or elliptic-curve keystreams (such as $E(\mathbb{F}_p)$ for Cicada-characteristic primes like $p = 3301$) lack in-repo tools. Adding them without strict degree/iteration caps, isolated ledger persistence, and lazy loading would risk out-of-memory failures and violate the $< 50\text{ ms}$ CLI cold-start target.

## Goals

*   **P0 — Epistemic & Parity Foundation (Independently Shippable):**
    *   Add family-aware `UNDERDETERMINED` / `IDENTIFIABLE` classification to `ciphers/unicity.py` and wire `unicity_status` + `detector_power: Optional[float]` into `agents/evidence.py:evidence_status()` so underdetermined or uncalibrated (`None`) negatives cap at `'inconclusive'`.
    *   Implement pure-Python (`numpy=None`) fallbacks in `ciphers/hill29.py`, `ciphers/spectral_sbox.py`, and `ciphers/solvers_ext.py` using canonical summation (`math.fsum`) and exact $\mathbb{F}_{29}$ arithmetic.
    *   Add Chao–Shen entropy, exact binomial double-rune suppression $p$-value, GPD tail extrapolation, and explicit Donation e-LOND (online) vs. BH-FDR (post-batch) partitioning across `ciphers/taxonomy.py`, `ciphers/eprocess.py`, `ciphers/nist_f29.py`, and `workstation/services/batch_crack_service.py`.
*   **P1 — Core Solvers & Rust Acceleration:**
    *   Extend `trithemius_rs/src/ngram_lm.rs` with `score_with_abort()` and wire `RustNgramLM.score_batch_par` into `ciphers/taxonomy.py`, `ciphers/running_key.py`, and `ciphers/solvers_ext.py` (Autokey).
    *   Extend `trithemius_rs/src/viterbi_fskip.rs` with a `u32` interrupt trigger bitmask, optional `reset` (resetting key pointer to `0`) and `double_advance` (advancing key pointer by `2`) transitions, and top-$K$ backtracking while tagging `InterrupterMode` explicitly.
    *   Upgrade `ciphers/transposition_2d.py` (grid/torus routes, multi-channel DFT, lag-$k$ Mutual Information, 2D recurrence matrix) and `ciphers/lattice29.py` (bounded LLL/Coppersmith), plus deterministic `trithemius_rs/src/f29_rref.rs` acceleration with `TRITHEMIUS_NO_RUST=1` parity.
*   **P2 — Calibration, Solved-Page Parity & Workstation Sync:**
    *   Calibrate Plant-and-Recover synthetic benchmarks ($\ge 0.90$ recovery power) in isolated temp `TRITHEMIUS_LEDGER_DB` / `TRITHEMIUS_BENCH_DIR` paths for each upgraded solver family before allowing `'excluded'` ledger transitions.
    *   Verify all 9 canonical solved pages in `ciphers/solved_pages.py:SOLVED_PAGES_REGISTRY` (`verify_all_solved_pages()` returning 9/9, plus `ciphers.taxonomy.crack_liber_primus` on raw encrypted transcripts loaded via `load_solved_page_transcript`) under Rust, NumPy-only, and `TRITHEMIUS_NO_RUST=1` / `numpy=None` paths.
    *   Maintain single-source-of-truth validation across `workstation/commands.py`, `workstation/cli/parser.py`, `workstation/ui/repl.py`, and `workstation/ui/tui_dashboard.py`, regenerating `tests/golden/ref/` in isolation after CLI/REPL/formatter changes finalize.
*   **P3 — Bounded Opt-In Cryptanalytic Modules:**
    *   Implement `ciphers/algebraic.py` (Macaulay/XL over $\mathbb{F}_{29}$), `ciphers/rsa_audit.py` (Wiener, Fermat, Pollard $\rho$/$p-1$, Batch GCD for OpenPGP/JSON/`N,e` inputs), and `ciphers/ecc_stream.py` ($E(\mathbb{F}_p)$ keystreams and Miller's algorithm Weil/Tate pairing audit on $\mathbb{F}_p$-rational points) as pure `ciphers/` modules with hard resource caps, lazy-loaded only via mutually exclusive opt-in `/crack` flags (`--algebraic`, `--rsa-audit`, `--ecc-stream`) and persisted to a dedicated `diagnostic_attempts` table in `agents/ledger.py`.

## Non-Goals

*   Creating parallel duplicate files (`ciphers/hill.py`, `ciphers/lattice.py`, `ciphers/transposition.py`, `ciphers/autokey.py`) instead of extending existing modules in place.
*   Dropping pure-Python, `numpy=None`, `TRITHEMIUS_NO_RUST=1`, or C99 fallbacks, or introducing mandatory heavy dependencies (`scipy`, `torch`).
*   Running P3 algebraic, RSA, or ECC sweeps inside default `/crack --auto` or `crack-batch` escalation tiers (the 4-tier adaptive scheduler in `workstation/services/batch_crack_service.py`).
*   Skipping solver tiers automatically on `UNDERDETERMINED` pages (solvers still run; only negative verdicts are capped at `'inconclusive'`).
*   PEM/ASN.1 DER parsing in `ciphers/rsa_audit.py` (scoped to OpenPGP armored blocks, JSON, and inline `N,e` specs; PEM/DER is deferred as future work).
*   Implementing excluded general-cryptography scope: NIST post-quantum standards (FIPS 203 ML-KEM, FIPS 204 ML-DSA), high-blocksize BKZ ($\beta \ge 60$), GPU sieving, quantum algorithm simulations (QAOA/Shor), F-theory/genus-2 isogenies, or full GNFS/SNFS integer factorization.

## Open Questions

None. Both architectural boundaries (Unicity `UNDERDETERMINED` tag-and-cap policy and P3 opt-in `/crack` flags with dedicated `diagnostic_attempts` ledger persistence) and the two P0 statistical/epistemic policies (`detector_power = None -> 'inconclusive'` and Donation e-LOND vs. BH-FDR partitioning) have been resolved and specified in the Technical Plan below.

## Critical User Journeys (CUJs)

### CUJ 1: Short-Page Unicity Tagging & Calibrated Exclusion (P0)
*   **Given:** A researcher runs `/crack` or `crack-batch` on a short *Liber Primus* page ($N = 120$ runes) against a high-keyspace cipher family such as a $4 \times 4$ Hill cipher or Monoalphabetic Substitution Cipher (MASC).
*   **When:** `ciphers/unicity.py` evaluates $H(K) > N \cdot D$ under the authoritative `moderate_2_5` ($H_L = 2.5\text{ bits/rune}$) baseline and the solver executes its normal tiers.
*   **Then:** Any verified positive decryption still surfaces as `'candidate'`; if no candidate passes significance, the result is tagged `unicity_status = "UNDERDETERMINED"` and `agents/evidence.py:evidence_status()` records `'inconclusive'` rather than `'excluded'`.

### CUJ 2: Pure-Python Fallback & Multi-Backend Parity (P0–P1)
*   **Given:** A user runs the workstation or test suite on a CPU-only machine with `TRITHEMIUS_NO_RUST=1` and `numpy` unavailable (`numpy=None`).
*   **When:** Any solver (`ciphers/hill29.py`, `ciphers/spectral_sbox.py`, `ciphers/solvers_ext.py`, `ciphers/transposition_2d.py`, `ciphers/lattice29.py`, `viterbi_fskip`, `ngram_lm`) executes.
*   **Then:** The pure-Python fallback completes without `ImportError`, matches exact $\mathbb{F}_{29}$/$\mathbb{Q}$/discrete outputs with zero difference, and matches floating-point outputs within `rtol=1e-9, atol=1e-12`.

### CUJ 3: P1 Solver Upgrade & Interrupter Mode Separation (P1)
*   **Given:** A researcher runs `/crack` with `--f-skip` and a custom interrupt bitmask or Autokey sweep on a page using plaintext-Fehu pause vs. ciphertext-Fehu pass-through.
*   **When:** `trithemius_rs/src/viterbi_fskip.rs` (or its pure-Python fallback) and `ciphers/solvers_ext.py` execute with cooperative cancellation (`_CompositeCancelEvent`).
*   **Then:** Results carry an explicit `interrupter_mode` (`PLAINTEXT_PAUSE` or `CIPHERTEXT_PASSTHROUGH`), top-$K$ candidates are rescored via `RustNgramLM.score_batch_par`, and ledger records never collide across incompatible interrupter semantics.

### CUJ 4: P2 Plant-and-Recover Calibration & Solved-Page Regression Gate (P2)
*   **Given:** A maintainer runs the calibration and regression harness with isolated temp `TRITHEMIUS_LEDGER_DB` and `TRITHEMIUS_BENCH_DIR`.
*   **When:** Synthetic ciphertexts for each upgraded family are planted/recovered and all 9 canonical pages in `ciphers/solved_pages.py:SOLVED_PAGES_REGISTRY` are solved via `verify_all_solved_pages()` and `ciphers.taxonomy.crack_liber_primus` on raw encrypted transcripts (`load_solved_page_transcript`).
*   **Then:** Only families achieving recovery power $\ge 0.90$ record eligible `detector_power` rows, all 9 canonical pages verify across all backends, and repo-local `vectordb/ledger.sqlite3` SHA-256 remains unchanged.

### CUJ 5: Opt-In Bounded P3 Diagnostic Run via `/crack` (P3)
*   **Given:** A researcher invokes `/crack <target> --algebraic`, `--rsa-audit`, or `--ecc-stream` with bounded flags (`--max-degree`, `--max-steps`, `--timeout`, `--ecc-prime`).
*   **When:** `workstation/commands.py` validates flags before any TUI tab switch (rejecting any combination with `--auto`) and lazy-imports only the requested `ciphers/` module inside `CipherService.run_crack()`.
*   **Then:** The diagnostic enforces hard memory/iteration ceilings and cooperative cancellation without direct `stdout`/`stderr` writes from TUI workers, returns a `workstation/core/results.py:TypedResult` / `--json` payload, and persists the run to the dedicated `diagnostic_attempts` table in `agents/ledger.py`.

---

## Technical Plan (Architecture)

### 1. System Component & Data-Flow Architecture

The extension preserves the strict inward dependency layering (`workstation/` $\to$ `agents/` + `ciphers/`; `ciphers/` has zero imports from `workstation/` and only optional/lazy ledger hooks; `trithemius_rs/` and `ciphers/native_engine.c` are pure compute accelerators behind `ciphers/rust_accel.py` and `ciphers/native_accel.py`).

```text
+-----------------------------------------------------------------------------+
|  workstation/  (Single Validation Source: workstation/commands.py)          |
|  CLI (parser.py)  |  REPL (repl.py)  |  Textual TUI (tui_dashboard.py)      |
|  - Rejects --auto + P3 opt-in flags (--algebraic/--rsa-audit/--ecc-stream)  |
|  - Pre-tab-switch validation; zero worker stdout/stderr call_from_thread    |
+--------------------------------------+--------------------------------------+
                                       | TypedResult / _CompositeCancelEvent
                                       v
+-----------------------------------------------------------------------------+
|  workstation/services/                                                      |
|  - cipher_service.py: Lazy-imports P3 modules only when opt-in flag is set  |
|  - batch_crack_service.py: 4-tier scheduler (Donation e-LOND online;        |
|    BH-FDR post-batch); tag-and-cap unicity (never auto-skips tiers)         |
+-----------------------+-----------------------------------+-----------------+
                        |                                   |
                        v                                   v
+---------------------------------------------+  +----------------------------+
|  ciphers/  (Pure Cryptanalysis Layer)       |  |  agents/ (Persistence)     |
|  - unicity.py: H(K) registry & status tag   |  |  - evidence.py:            |
|  - taxonomy.py, eprocess.py, nist_f29.py:   |  |    evidence_status()       |
|    Chao-Shen, double-rune, GPD tail         |  |    (unicity + power>=0.90) |
|  - hill29.py, spectral_sbox.py,             |  |    detector_power table    |
|    solvers_ext.py: numpy=None fallbacks     |  |  - ledger.py:              |
|  - transposition_2d.py, lattice29.py        |  |    canonical_attempts      |
|  - [P3 Lazy Opt-In]: algebraic.py,          |  |    (+ interrupter_mode)    |
|    rsa_audit.py, ecc_stream.py              |  |    diagnostic_attempts     |
|  - rust_accel.py / native_accel.py          |  |    (isolated P3 table)     |
+-----------------------+---------------------+  +----------------------------+
                        | ABI v2 + getattr probing (TRITHEMIUS_NO_RUST=1 fallback)
                        v
+-----------------------------------------------------------------------------+
|  Compiled Accelerators (Optional; Pure-Python Reference Always Functional)  |
|  - trithemius_rs/src/: ngram_lm.rs (score_with_abort), viterbi_fskip.rs     |
|    (u32 trigger mask, reset/double_advance, top-K), f29_rref.rs             |
|  - ciphers/native_engine.c: GIL-free C99 kernels (PLAINTEXT_PAUSE explicit) |
+-----------------------------------------------------------------------------+
```

### 2. Cross-Module Epistemic State Machine (`ciphers/unicity.py`, `agents/evidence.py`, `agents/ledger.py`)

#### 2.1 Family-Aware Unicity Classification (`ciphers/unicity.py`)
`ciphers/unicity.py` adds a deterministic per-family keyspace entropy registry and status classifier while preserving all existing functions (`redundancy`, `unicity_distance`, `max_periodic_key_length`, `max_unconstrained_periodic_key_length`, `identifiability_report`):

*   **Authoritative Baseline:** `DEFAULT_LANGUAGE_ENTROPY_BITS = 2.5` (`moderate_2_5` empirical bigram scenario, yielding $D = \log_2(29) - 2.5 \approx 2.357981\text{ bits/rune}$). Callers may override `language_entropy_bits` to evaluate `conservative_3_3` ($3.3$) or `ideal_1_5` ($1.5$).
*   **Per-Family $H(K)$ Formulas (`estimate_keyspace_entropy_bits(family, **params)`):**
    *   `vigenere_periodic` / `progressive` / `word_reset` (`period: int`): $\text{period} \cdot \log_2(29)$.
    *   `autokey` (`primer_len: int`): $\text{primer\_len} \cdot \log_2(29)$.
    *   `hill` (`dim: int, affine: bool = False`): $\sum_{i=0}^{\text{dim}-1} \log_2(29^{\text{dim}} - 29^i)$ plus $\text{dim} \cdot \log_2(29)$ when `affine=True`.
    *   `masc`: $\log_2(29!) = \sum_{k=1}^{29} \log_2(k) \approx 102.80\text{ bits}$.
    *   `sbox_affine_inv`: $\log_2(28 \cdot 29) \approx 9.665\text{ bits}$; `sbox_mobius`: $\log_2(|\text{PGL}(2, \mathbb{F}_{29})|) = \log_2(29 \cdot 28 \cdot 30) \approx 14.572\text{ bits}$; `sbox_power`: $\log_2(12) \approx 3.585\text{ bits}$; `sbox_power_affine`: $\log_2(12 \cdot 28 \cdot 29) \approx 13.250\text{ bits}$.
    *   `transposition_2d` (`width: Optional[int] = None, route_count: Optional[int] = None`): $\log_2(\text{width}!)$ when `width` is provided, else $\log_2(\text{route\_count})$.
    *   `dictionary_sweep` / `compound_dictionary` (`vocab_size: int, compound_k: int = 1`): $\text{compound\_k} \cdot \log_2(\max(1, \text{vocab\_size}))$.
    *   `atbash`: $0.0\text{ bits}$; `affine_z29`: $\log_2(28 \cdot 29) \approx 9.665\text{ bits}$; `totient_stream` (`offset_count: int = 1024`): $\log_2(\max(1, \text{offset\_count}))$; `running_key` (`corpus_positions: int`): $\log_2(\max(1, \text{corpus\_positions}))$; `truncated_lcg`: $3 \log_2(29) \approx 14.574\text{ bits}$; `anti_repeat_stream`: $2 \log_2(29) \approx 9.716\text{ bits}$.
*   **Classifier (`classify_unicity(family, n_symbols, language_entropy_bits=2.5, n=29, **params) -> Dict[str, Any]`):**
    *   Computes `budget_bits = n_symbols * redundancy(language_entropy_bits, n=n)`.
    *   `unicity_distance` is `0.0` when `key_entropy_bits == 0.0` (`atbash`) and `float("inf")` when `redundancy <= 0.0`.
    *   `estimate_keyspace_entropy_bits()` raises `ValueError` on unknown families or missing/invalid parameters. `classify_unicity()` catches unknown families or missing parameters and conservatively returns `status="UNDERDETERMINED"` with `reason="unknown_family_or_params"`.
    *   Otherwise returns `{"status": "UNDERDETERMINED" if key_entropy_bits > budget_bits else "IDENTIFIABLE", "family": family, "n_symbols": n_symbols, "key_entropy_bits": ..., "budget_bits": ..., "unicity_distance": ..., "spurious_keys_log2": max(0.0, key_entropy_bits - budget_bits), "language_entropy_bits": language_entropy_bits}`.
*   **Execution Policy (Author Decision):** `taxonomy.py` and `batch_crack_service.py` **do not skip** tiers when `unicity_status == "UNDERDETERMINED"`. Solvers run normally, verified positive candidates surface as `'candidate'`, and negative outcomes are tagged `UNDERDETERMINED` and capped at `'inconclusive'`.

#### 2.2 Updated Epistemic Verdict Function (`agents/evidence.py`)
`agents/evidence.py:evidence_status()` is extended with backward-compatible optional parameters:

```python
evidence_status(
    outcome: str,
    detector_power: Optional[float],
    threshold: float = 0.9,
    conditional: bool = False,
    unicity_status: str = "IDENTIFIABLE",
) -> str
```

Strict evaluation precedence:
1. `outcome.strip().lower() == "positive"` $\to$ `'candidate'` (a verified positive hit on a short page is never suppressed).
2. `unicity_status.strip().upper() == "UNDERDETERMINED"` $\to$ `'inconclusive'` (short-page negatives cannot become `'excluded'`).
3. `conditional is True` $\to$ `'conditional_negative'`.
4. `detector_power is None or detector_power < threshold` $\to$ `'inconclusive'` (resolves the P0/P2 interim rule cleanly without raising `TypeError`).
5. Otherwise (`detector_power >= threshold` and `IDENTIFIABLE`) $\to$ `'excluded'`.

#### 2.3 SQLite Schema & Migration (`agents/ledger.py` & `agents/evidence.py`)
All migrations run idempotently via `PRAGMA table_info(...)` + `ALTER TABLE ... ADD COLUMN` after creating a timestamped `.bak` backup via `backup_ledger()` whenever a non-empty legacy DB lacks the new tables:

1. **`canonical_attempts` (`agents/ledger.py`):**
   *   Add `interrupter_mode TEXT NOT NULL DEFAULT 'NONE'` and `unicity_status TEXT NOT NULL DEFAULT 'IDENTIFIABLE'`.
   *   In `canonical_key()`, parse `parameters` as a `dict` and inject `"interrupter_mode": interrupter_mode` before sorted-key `json.dumps` whenever `interrupter_mode != "NONE"`. Add `interrupter_mode: str = "NONE"` as an explicit keyword argument to `compute_canonical_fingerprint()`, `compute_batch_digest()`, and `TestedKeySet` (`_fp64`) helpers (included in the hashed payload only when `!= "NONE"`), so plaintext-Fehu pause and ciphertext-Fehu pass-through trials never collide.
   *   **Legacy Short-Page `'excluded'` Invalidation:** Do not delete historical rows. Add `invalidate_underdetermined_exclusions(db_path=None, language_entropy_bits=2.5) -> int` in `agents/evidence.py`, invoked idempotently inside `init_evidence_schema()` whenever `detector_power_new` rebuild occurs (and safe on repeated calls). For legacy rows with `params_json == '{}'`, exempt them from `unknown_family_or_params` invalidation unless their minimum possible keyspace (e.g., `masc` $\approx 102.80$ bits) exceeds $N \cdot D$; callers must pass explicit family parameters to `get_detector_power()` / `evidence_status()` at read time.
2. **`detector_power` (`agents/evidence.py`):**
   *   In `init_evidence_schema(db_path=None)`, only when `detector_power_new` rebuild is required on a non-empty DB, call `agents.ledger.backup_ledger(resolved)` before DDL, then atomically rebuild `detector_power` in one transaction (`CREATE TABLE detector_power_new` with columns `detector_id TEXT NOT NULL`, `family TEXT NOT NULL`, `n_symbols INTEGER NOT NULL`, `interrupter_mode TEXT NOT NULL DEFAULT 'NONE'`, `params_json TEXT NOT NULL DEFAULT '{}'`, `unicity_status TEXT NOT NULL DEFAULT 'IDENTIFIABLE'`, `power REAL NOT NULL`, `trials INTEGER NOT NULL`, `measured_at TEXT NOT NULL`, `anti_repeat_p_keep REAL DEFAULT 1.0`, `corpus_sha256 TEXT DEFAULT ''`, `notes TEXT DEFAULT ''`, `PRIMARY KEY (detector_id, family, n_symbols, interrupter_mode, params_json)`), copying legacy rows with `interrupter_mode='NONE'`, dropping the old table, and renaming. Update `record_detector_power(...)` and `get_detector_power(...)` to filter/key by `interrupter_mode` and canonical `params_json: str = "{}"` (or sorted-key `params`).
3. **`diagnostic_attempts` (`agents/ledger.py`, P3 Dedicated Table — Author Decision):**
   *   Isolated from `canonical_attempts` and `canonical_page()` (`00`–`73`) normalization so RSA moduli, ECC curve parameters, and polynomial systems never corrupt rune-page keys:
   ```sql
   CREATE TABLE IF NOT EXISTS diagnostic_attempts (
       diag_id         INTEGER PRIMARY KEY AUTOINCREMENT,
       tool            TEXT NOT NULL,          -- 'algebraic' | 'rsa_audit' | 'ecc_stream'
       target_label    TEXT NOT NULL,          -- sanitized target / page / key fingerprint
       parameters_json TEXT NOT NULL,          -- canonical sorted-key JSON including caps
       input_digest    TEXT NOT NULL,          -- SHA-256 of normalized input
       status          TEXT NOT NULL,          -- 'completed' | 'capped' | 'timed_out' | 'cancelled' | 'error'
       summary_json    TEXT NOT NULL,          -- structured result metrics
       runtime_ms      REAL NOT NULL DEFAULT 0.0,
       created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP
   );
   CREATE INDEX IF NOT EXISTS idx_diag_tool_digest ON diagnostic_attempts (tool, input_digest);
   ```

### 3. Statistical Inference & Multiple-Testing Architecture

1. **Donation e-LOND vs. BH-FDR Partitioning:**
   *   **Online Sequential Control (Donation e-LOND):** `agents/ledger.py:InMemoryDonationStream` and `use_donation_fdr=True` in `workstation/services/batch_crack_service.py:plan_escalation_tiers()` remain the **sole authority** for anytime-valid online tier escalation, adaptive early stopping, and per-page candidate promotion during `/crack --auto` and `crack-batch`.
   *   **Post-Batch Reporting Summary (BH-FDR):** After the batch finishes, `batch_crack_service.py:compute_benjamini_hochberg()` ranks one final per-page $p$-value (`min(1.0, 1.0 / e_max)` from that page, or the raw unadjusted per-page $p$-value when no e-value exists) and writes `batch_p_adj`, `promotion_status`, and `fdr_regime="post_batch_bh"` into each page record (and into the top-level `_build_report_payload()` dict) strictly for reporting; it never feeds back into online stopping decisions.
2. **Short-Sample Entropy & Double-Rune Suppression (`ciphers/entropy.py`, `ciphers/nist_f29.py`, `ciphers/taxonomy.py`):**
   *   Add `chao_shen_entropy(seq, alphabet_size=29)` in `ciphers/entropy.py` (base-2 bits, filtering string inputs via `_clean_runic_data`, returning `round(val, 4)` and `0.0` for `L == 0`) using Good–Turing coverage $\hat{C} = 1 - f_1 / L$ (clamping $f_1 \leftarrow L - 1$ when $f_1 = L$) and `math.fsum` Horvitz–Thompson summation.
   *   Add `exact_double_rune_suppression_pvalue(indices)` in `ciphers/nist_f29.py` computing the exact lower-tail $\text{Binomial}(L-1, 1/29)$ CDF via `math.lgamma` + `math.fsum` (with `L < 2 -> {"observed_repeats": 0, "expected_repeats": 0.0, "p_value": 1.0}`) to distinguish anti-repeat filters and Autokey schemes from uniform noise.
3. **Extreme Value Theory / GPD Tail Extrapolation (`ciphers/eprocess.py` & `ciphers/taxonomy.py`):**
   *   Add `fit_gpd_exceedances(samples, tail_fraction=0.10, min_exceedances=20)` and `gpd_tail_pvalue(observed, samples, tail_fraction=0.10, min_exceedances=20)` in `ciphers/eprocess.py` using Hosking–Wallis (1987) complementary Probability-Weighted Moments (PWM): threshold $u = s_{(N-k)}$ where $k = \max(\text{min\_exceedances}, \lceil \text{tail\_fraction} \cdot N \rceil)$, exceedances $y_i = s_i - u > 0$, $a_0 = \text{mean}(y)$, $a_1 = \frac{1}{k}\sum_{i=0}^{k-1} \frac{k - 1 - i}{k - 1} y_{(i)}$, $\hat{\xi} = 2 - a_0 / (a_0 - 2 a_1)$, $\hat{\sigma} = 2 a_0 a_1 / (a_0 - 2 a_1)$ (treating $|\hat{\xi}| < 10^{-6}$ as exponential).
   *   Decision table: invalid/degenerate fit ($k < \text{min\_exceedances}$ or $a_0 - 2 a_1 \le 0$ or $\hat{\sigma} \le 0$ or $\hat{\xi} \ge 0.5$) $\to$ empirical fallback $(1 + \#)/(N + 1)$ (`method="empirical"`); $\hat{\xi} < 0$ and $s_{\text{obs}} \ge u - \hat{\sigma}/\hat{\xi}$ (strong hit beyond fitted finite upper endpoint) $\to$ $p = \frac{1}{N+1} \cdot 10^{-6}$ (`method="gpd_beyond_endpoint"`); otherwise $\hat{p} = \frac{k}{N}(1 + \hat{\xi}(s_{\text{obs}} - u)/\hat{\sigma})^{-1/\hat{\xi}}$ (`method="gpd"`).
   *   Wire `gpd_tail_pvalue()` (replacing `_fit_gpd_tail_pvalue`) and dynamic $Z_{\text{crit}}(M, \alpha = 0.05) = \text{norm\_ppf}(1 - \alpha / M)$ (using `ciphers.nist_f29.norm_ppf` and retaining the `max(4.0, ...)` floor in `compute_z_crit`) into `taxonomy.py` Phase 10 surrogate reporting.

### 4. Interrupter Semantics, `trithemius_rs` ABI Lifecycle & Backend Parity

1. **Explicit `InterrupterMode` Separation:**
   *   Extend `ciphers/interrupter.py` with `FehuTriggerDomain(Enum)` (`NONE = "NONE"`, `PLAINTEXT_PAUSE = "PLAINTEXT_PAUSE"`, `CIPHERTEXT_PASSTHROUGH = "CIPHERTEXT_PASSTHROUGH"`).
   *   `ciphers/running_key.py` attaches `interrupter_mode="PLAINTEXT_PAUSE"` at the Python boundary (leaving `ciphers/native_engine.c` untouched as a pure C99 compute kernel); `ciphers/interrupter.py` and `trithemius_rs/src/viterbi_fskip.rs` tag ciphertext pass-through runs `CIPHERTEXT_PASSTHROUGH`. Both tags propagate into `TypedResult`, `CalcStepEvent`, and `agents/ledger.py`.
2. **Rust (`trithemius_rs`) Extensions & ABI Policy (`ciphers/rust_accel.py`):**
   *   **Versioning Rule:** Bump `_EXPECTED_RUST_ABI` from `1` to `2` in `trithemius_rs/src/lib.rs` and `ciphers/rust_accel.py` for the new v2 exports (`rust_viterbi_f_skip_decode_topk` adding `trigger_mask: u32`, `allow_reset: bool`, `allow_double_advance: bool`, `top_k: usize`, and `cancel_event`, plus `rust_f29_rref` and `rust_f29_batch_rank`), while `rust_viterbi_f_skip_decode` remains backward-compatible. Also use `getattr(mod, name, None)` capability probing for additive symbols (`RustNgramLM::score_with_abort`, `rust_f29_rref`).
   *   **Stale Wheel / Missing Extension Safety:** If `abi_version() != _EXPECTED_RUST_ABI` or a symbol is absent, `_load_rust_mod()` keeps `logger.debug(...)` with a `logging.NullHandler()` attached to the `rust_accel` logger (never writing to `sys.stdout`/`sys.stderr` inside TUI workers), exposes fallback status via `rust_status` in `HardwareResult` / `StatusResult`, and returns `None` so pure-Python fallbacks activate transparently.
   *   **Build Lifecycle:** Local dev/CI builds via `VIRTUAL_ENV="$PWD/venv" ./venv/bin/python -m maturin develop --release -m trithemius_rs/Cargo.toml`; compiled `.so`/`.dylib` artifacts remain gitignored per `AGENTS.md`.
   *   **Kernels Added/Extended in `trithemius_rs/src/`:**
       *   `ngram_lm.rs`: Enforce `0.0 < alpha <= 1.0 && alpha.is_finite()` in `RustNgramLM::train` (raising `PyValueError` otherwise) and update `self.max_step_logp` to the maximum over `unigram_logp` and every `ln(full_cnt / denom)` observed across n-gram tables (at most `0.0`). Add `score_with_abort(&self, indices: Vec<u8>, best_score: f64) -> Option<f64>` halting at step $j$ when `acc + (n - j - 1) as f64 * self.max_step_logp + 1e-12 < best_score * (n as f64)`, returning `Some(acc / n as f64)` when not aborted (and `Some(-999.0)` when `n == 0`), and wire `score_batch_par` into `ciphers/taxonomy.py`, `ciphers/running_key.py`, and `ciphers/solvers_ext.py`.
       *   `viterbi_fskip.rs`: Accept `cancel_event: Option<PyObject>`, run the trellis in 64-step `py.allow_threads` blocks, and poll `is_set()` with the GIL held between blocks. Parameterize trigger runes via `trigger_mask: u32` (default `1u32 << 0`) with explicit `normal`, `pause`, `reset`, and `double_advance` transitions, 2-bit transition tag + 5-bit `prev_rank` + 25-bit `prev_state` in `u32` backpointers, list-Viterbi `top_k` (`0` clamped to `1`, hard cap `32`, explicit `num_states <= (1 << 25)` and memory guard `<= 256 MB`), and matching pure-Python `viterbi_f_skip_decode_topk` in `ciphers/taxonomy.py` (while keeping `viterbi_f_skip_decode` 3-tuple backward-compatible).
       *   `f29_rref.rs` (New Rust Module): Exact `u8` ($\mathbb{F}_{29}$) dense RREF and rank solver (`rust_f29_rref`, `rust_f29_batch_rank`) accelerating `ciphers/hill29.py`, `ciphers/nist_f29.py`, and `ciphers/algebraic.py` with bit-exact parity against Python.
       *   *LLL Decision:* All lattice code in `ciphers/lattice29.py` uses exact `fractions.Fraction` `lll_reduce_exact` with dimension `<= 20`; Rust LLL is deferred.
3. **Three-Way Parity Matrix & `numpy=None` Remediation:**
   *   **Exact Equality (0 difference):** $\mathbb{F}_{29}$ RREF/rank/determinants (`hill29.py`, `f29_rref.rs`, `algebraic.py`), `fractions.Fraction` LLL (`lattice29.py`), discrete double-rune counts, and permutation cycle decompositions.
   *   **Floating-Point Tolerance (`math.isclose(..., rel_tol=1e-9, abs_tol=1e-12)`):** Log-probability scores (`ngram_lm.rs`, `viterbi_fskip.rs`, `solvers_ext.py`), $\zeta_{29}$ character transforms (`spectral_sbox.py`), multi-channel DFT (`transposition_2d.py`), and GPD tail $p$-values (`eprocess.py`), using `math.fsum` in pure-Python loops.
   *   **Specific `numpy=None` Targets:**
       *   `ciphers/hill29.py`: Replace `_require_numpy()` in `projective_rows_f29`, `f29_matrix_det_inv`, `_get_scoring_tables`, `_assemble_hill_cycles_beam`, `sweep_hill_ciphertext_only`, and `solve_hill_known_plaintext` with pure-Python list/tuple $\mathbb{F}_{29}$ routines (`_rank_f29` is already pure Python).
       *   `ciphers/spectral_sbox.py`: Replace `_require_numpy()` in `_inv_lut_f29`, `_zeta29_matrix`, `generate_affine_inverse_maps`, `generate_power_affine_maps`, `generate_mobius_bijections`, `mattson_solomon_f29`, `profile_z29_bijection`, `_get_scoring_arrays`, `_score_batch_u8`, and `sweep_nonlinear_z29` with pure-Python `cmath.rect` + `math.fsum` fallbacks over lazily cached $29 \times 29$ roots of unity.
       *   `ciphers/solvers_ext.py`: Replace `_require_numpy()` in `_get_logp_arrays`, `_batch_score_z29`, `_decrypt_matrix`, `_columnar_gather_indices`, `_rail_fence_decrypt_indices`, `_build_keyword_masc_maps`, `_masc_sa_delta`, `solve_stream_selective_fskip`, `sweep_autokey_z29`, `sweep_transposition_z29`, `solve_masc_z29` (unifying PRNG draws on `random.Random(seed)` across both backends), and `sweep_progressive_and_word_reset_z29`.
       *   `ciphers/taxonomy.py`: Remove `if np is not None:` guards blocking `sweep_autokey_z29`, `sweep_transposition_z29`, `solve_masc_z29`, `sweep_progressive_and_word_reset_z29`, `hill29`, `spectral_sbox`, and Phase 7 compound fallback, and handle `RUNIC_*_NP is None` cleanly in `_get_scoring_arrays`.

### 5. P1 Solver Upgrades & P3 Bounded Opt-In Modules

1. **P1 In-Place Upgrades:**
   *   `ciphers/transposition_2d.py`: Add multi-channel $\mathbb{Z}_{29}$ DFT periodogram (`multichannel_dft_periodogram`, $O(29 N \log N)$ with NumPy FFT / $O(29 N^2)$ pure-Python `math.fsum` DFT), lag-$k$ Mutual Information (`lag_mutual_information` with bias correction), discrete torus geodesics & perimeter stripping (*Shedding the Circumference*), and 2D recurrence matrix diagonal/anti-diagonal Radon projection (`recurrence_radon_projection`).
   *   `ciphers/hill29.py` & `ciphers/spectral_sbox.py`: Add $\mathbb{F}_{29^2} \cong \mathbb{F}_{29}[x]/(x^2 - 2)$ and $\mathbb{F}_{29^3}$ extension field helpers, DDT/LAT tables, and permutation cycle decomposition ($S_{29}$ order, parity, involution, conjugacy signature).
   *   `ciphers/lattice29.py`: Add Babai Nearest Plane (`babai_nearest_plane`), bounded univariate Coppersmith shift-polynomial builder (`coppersmith_univariate_small_roots`, capped at degree $d \le 5$, lattice dim $\le 20$), and Gematria subset-sum knapsack helper.
   *   `ciphers/solvers_ext.py`: Extend `sweep_autokey_z29` for plaintext/ciphertext autokey across `sub`/`add`/`beaufort` with explicit `InterrupterMode` and `RustNgramLM.score_batch_par` rescoring.
2. **P3 Opt-In Modules (Pure `ciphers/`, Lazy-Loaded Only on Explicit `/crack` Flags):**
   *   **`ciphers/algebraic.py` (`--algebraic`):** Macaulay matrix $\mathcal{M}_D$ / XL linearization over $\mathbb{F}_{29}$ using `ciphers.hill29.f29_rref` (with `cancel_event` and `deadline` threaded through) plus optional SageMath/SymPy ideal export string. Accepts a JSON file `{"num_vars": int, "equations": [{"terms": [[coef, [e0, e1, ...]], ...]}]}` with integer coefficients reduced mod 29; rune-page targets with `--algebraic` are rejected with a clear error.
       *   *Defaults & Hard Ceilings:* `--max-degree` default `2`, hard cap `4`; `--max-monomials` default `256`, hard cap `1024` (caps dense $\mathbb{F}_{29}$ matrix below $\sim 4\text{ MB}$); `--timeout` default `10.0s`, hard cap `60.0s`.
   *   **`ciphers/rsa_audit.py` (`--rsa-audit`):** Scoped to three inputs: OpenPGP ASCII-armored public key block (parsed via lazy `ciphers.zimmermann.parse_keys`), JSON file `{"keys": [{"n": "<int or 0x-hex>", "e": <int or 0x-hex>}]}`, and inline string `N=<int or 0x-hex>,e=<int or 0x-hex>`. Runs Wiener continued-fraction attack, Fermat factorization, Pollard $\rho$ (Brent), Pollard $p-1$ (`B1 = min(max_steps, 50_000)`), and Batch GCD (product/remainder tree). Multi-precision RSA integers (`n`, `p`, `q`, `d`) are serialized as `0x`-prefixed hex strings in JSON and ledger payloads to avoid CPython's 4,300-digit `int` string limit.
       *   *Defaults & Hard Ceilings:* `--max-steps` default `50_000`, hard cap `500_000` iterations per algorithm per key; `HARD_MAX_KEYS = 2048`; `--timeout` default `10.0s`, hard cap `60.0s`; rejects moduli $> 16384$ bits.
   *   **`ciphers/ecc_stream.py` (`--ecc-stream`):** Short Weierstrass $E(\mathbb{F}_p)$ group law, Hasse-bound check, deterministic keystream testing ($x(tP) \bmod 29$ and $y(tP) \bmod 29$ across `sub`/`add`/`beaufort`, ending stream at point at infinity $\mathcal{O}$) with optional `--ecc-curve a,b` targeting (`per_curve_steps = max_steps`) or deterministic lexicographic `(a, b)` enumeration from `(0, 1)` (skipping singular pairs, `per_curve_steps = min(max_steps, 200)` when `curve is None`), plus Miller's algorithm Weil/Tate pairing audit on $\mathbb{F}_p$-rational points and `check_mov_embedding_degree` ($p^k \equiv 1 \pmod n$ for $k \le 6$).
       *   *Defaults & Hard Ceilings:* `--ecc-prime` default `3301` (validated prime `> 2` and `<= 64`-bit via deterministic Miller–Rabin/Baillie–PSW); `--max-steps` default `10_000`, hard cap `100_000` total point additions; `--timeout` default `10.0s`, hard cap `60.0s`.
   *   **Input Routing & Failure Payloads:** Routing is strictly by flag (never by file extension): whenever `--algebraic` or `--rsa-audit` is set, `_resolve_cipher_input()` is bypassed; inline `N=...,e=...` and `-----BEGIN PGP` strings are distinguished before checking `os.path.getsize(...) <= 4 MB`; `--max-steps` defaults to `None` in `CommandSpec` so each tool applies its own default and ceiling. Every P3 loop polls `cancel_event.is_set()` and wall-clock deadline every 256 iterations, returning a `CrackResult` (`TypedResult`) with `diagnostic_tool`, `diagnostic_status` (`"completed"|"capped"|"timed_out"|"cancelled"|"error"`), `diagnostic_summary`, `diag_id`, `top_candidates=[]`, `winner=None`, and persisting one row to `diagnostic_attempts`.

### 6. CLI / REPL / TUI Parity & Thread-Safety Contract

*   **Single Validation Source (`workstation/commands.py`):** Register `--interrupter-mode` (P1/P2) and P3 options (`--algebraic`, `--rsa-audit`, `--ecc-stream`, `--max-degree`, `--max-monomials`, `--max-steps`, `--ecc-prime`, `--ecc-curve`, all parameter flags parsed with `default=None` so explicit usage is distinguishable before per-tool defaults apply) on `crack` `CommandSpec`, add `--algebraic`, `--rsa-audit`, and `--ecc-stream` to `AUTO_TIER_CONTROLLED_FLAGS`, and add a shared mutually-exclusive validator: at most one P3 flag, never combined with `--interrupter-mode`, `--deep`, `--compound`, `--hill-dim`, `--sbox`, `--route-2d`, `--auto`, `--f-skip`, `--rotations`, `--anti-repeat`, `--extended-dict`, or `--randomize`, and P3 parameter flags (`--max-degree`, `--max-monomials`, `--max-steps`, `--ecc-prime`, `--ecc-curve`) are rejected when their corresponding P3 mode flag is omitted (`--max-steps` allowed only with `--rsa-audit` or `--ecc-stream`). Validate existing `--timeout` in `(0, 60.0]` when any P3 flag is active and `--ecc-prime` (`> 2`, `<= 64`-bit prime) at CLI/REPL parse time.
*   **Pre-Tab-Switch Validation & TUI Worker Hygiene:** `workstation/ui/repl.py:validate_solver_command()` validates all new flag types, mutual exclusions, and per-tool ceilings before `workstation/ui/tui_dashboard.py` switches to the Solver tab. P0–P3 solvers emit zero direct `print()` / `sys.stderr` writes; telemetry flows exclusively through `TelemetryEmitter` callbacks and structured `TypedResult` returns.
*   **Cold-Start Budget (`< 50 ms` Target):** All P3 modules and `numpy` / `trithemius_rs` bindings are imported lazily inside solver functions. Verified by timing `for i in 1..5; do ./venv/bin/python trithemius.py --help >/dev/null; done` (median wall time `< 50 ms`).

### 7. Phased Rollout & Exit Gates

| Phase | Deliverables | Independent Exit Gate |
| :--- | :--- | :--- |
| **P0** | `unicity.py`, `evidence.py`, `ledger.py` (columns + migration), `entropy.py` (Chao–Shen), `nist_f29.py` (double-rune), `eprocess.py` (GPD), `numpy=None` fallbacks (`hill29.py`, `spectral_sbox.py`, `solvers_ext.py`, `taxonomy.py` guard removal) | Full `unittest` pass via `tests/run_without_numpy.py` & normal env; `evidence_status()` handles `None` + `UNDERDETERMINED`; repo `ledger.sqlite3` SHA-256 unchanged; default `crack_0.txt`/`triage_56.txt` goldens unchanged |
| **P1** | `trithemius_rs/{Cargo.toml,pyproject.toml}` + `src/{lib,ngram_lm,viterbi_fskip,f29_rref}.rs` (ABI v2), `rust_accel.py`, `interrupter.py`, `transposition_2d.py`, `lattice29.py`, `solvers_ext.py`, `taxonomy.py` | `cargo test` + `TRITHEMIUS_NO_RUST=1` differential parity (exact $\mathbb{F}_{29}/\mathbb{Q}$, float `rtol=1e-9, atol=1e-12`); stale-ABI fallback test |
| **P2** | `calibrate_power.py` in temp `TRITHEMIUS_LEDGER_DB`/`TRITHEMIUS_BENCH_DIR`, `verify_all_solved_pages()` + 9/9 `crack_liber_primus` parity, `batch_crack_service.py` (`v2`), CLI/REPL/TUI `--interrupter-mode` + `unicity_status` sync | All 9 solved pages verified across Rust/NumPy/`numpy=None`+`TRITHEMIUS_NO_RUST=1`; `tests/golden/ref/` regenerated in isolated temp env if `CommandSpec`/`formatters`/`StatusResult` changed |
| **P3** | `ciphers/algebraic.py`, `ciphers/rsa_audit.py`, `ciphers/ecc_stream.py`, `diagnostic_attempts` table, `/crack` opt-in flags + ceilings + `workstation.py`/`results.py`/`cipher_service.py` routing | Cap/timeout/cancel tests pass; mutual-exclusion & `--auto` conflicts rejected; CLI cold start `< 50 ms`; final `tests/golden/ref/` regeneration & diff audit |

---

## Alternatives Considered

### Alternative A: Require `numpy` and `trithemius_rs` Unconditionally (Drop Pure-Python Fallbacks)
*   **Pros:** Eliminates duplicate pure-Python implementations for `ciphers/hill29.py`, `ciphers/spectral_sbox.py`, `ciphers/solvers_ext.py`, and Rust kernels; simplifies vectorization code paths.
*   **Cons:** Violates [AGENTS.md](../../AGENTS.md) (`## Native C99 & GPU Fallbacks`), breaks Windows/CPU environments without a Rust or `maturin` toolchain, and removes the independent reference oracle needed to run differential parity tests against compiled Rust/C99 kernels.
*   **Reason for Rejection:** Rejected by author: preserving pure-Python fallbacks (`numpy=None`, `TRITHEMIUS_NO_RUST=1`) is mandatory for portability and differential verification.

### Alternative B: Create Parallel New Files (`ciphers/hill.py`, `ciphers/lattice.py`, `ciphers/transposition.py`, `ciphers/autokey.py`)
*   **Pros:** Lets new algorithms start from a clean slate without touching legacy callers or existing test fixtures.
*   **Cons:** Duplicates $\mathbb{F}_{29}$ primitives and splits solver ownership across parallel modules (`hill29.py` vs. `hill.py`, `lattice29.py` vs. `lattice.py`, `transposition_2d.py` vs. `transposition.py`, `solvers_ext.py` vs. `autokey.py`), increasing maintenance burden and diverging bug fixes.
*   **Reason for Rejection:** Rejected by author: extending existing modules in place keeps a single owner per cryptanalytic family and preserves existing callers and tests.

### Alternative C: Pre-Flight Skip Unconstrained Solver Tiers When `UNDERDETERMINED`
*   **Pros:** Saves batch wall-clock budget on short pages by skipping high-keyspace tiers (e.g., MASC, $d \times d$ Hill) when $H(K) > N \cdot D$, unless `--force-underdetermined` is passed.
*   **Cons:** Risks missing true plaintexts on short *Liber Primus* pages when the actual key is structured or falls in a low-entropy subset of the family, and makes recall sensitive to the assumed language entropy $H_L = 2.5$.
*   **Reason for Rejection:** Rejected by author: solvers should still execute so verified positive candidates can surface; unicity gating only tags results `UNDERDETERMINED` and caps negative verdicts at `'inconclusive'`.

### Alternative D: Expose P3 Diagnostics as Dedicated Stateless Subcommands (`/algebraic`, `/rsa-audit`, `/ecc-stream`)
*   **Pros:** Keeps non-$\mathbb{Z}_{29}$ inputs (RSA keys, ECC curves) completely separate from `/crack`'s rune-page resolver and avoids adding a new SQLite table.
*   **Cons:** Expands top-level CLI/REPL command count beyond 32 commands and leaves P3 diagnostic runs outside the persistent ledger query workflow.
*   **Reason for Rejection:** Rejected by author: P3 diagnostics will be exposed as opt-in flags on `/crack` (rejected under `--auto` via `AUTO_TIER_CONTROLLED_FLAGS`) and persisted to a dedicated `diagnostic_attempts` table in `agents/ledger.py`.

### Alternative E: Evaluate Success Solely on Unsolved *Liber Primus* Target Pages
*   **Pros:** Directly measures end-to-end cryptanalytic progress on the target manuscript without building synthetic benchmark harnesses.
*   **Cons:** A negative result on an unsolved page cannot distinguish a wrong cipher hypothesis from a broken solver or miscalibrated threshold.
*   **Reason for Rejection:** Rejected by author: acceptance requires passing all 9 canonical solved pages in `ciphers/solved_pages.py:SOLVED_PAGES_REGISTRY` (`prefer_solved=False`), synthetic Plant-and-Recover calibration ($\ge 0.90$ power), and null-surrogate checks alongside target-page runs.

### Alternative F: Include P2/P3 Modules in Default `/crack --auto` and `crack-batch` Tiers
*   **Pros:** Fully automated single-command coverage across classical, algebraic, RSA, and ECC hypotheses.
*   **Cons:** Macaulay/XL matrices, Pollard $\rho$ loops, and ECC sweeps have combinatorial or unbounded search spaces that would exhaust batch timeouts and threaten the $< 50\text{ ms}$ CLI cold-start target.
*   **Reason for Rejection:** Rejected by author: P3 diagnostics remain strictly opt-in behind explicit flags and hard resource ceilings.

### Alternative G: Algorithmic Alternatives (Empirical-Only $p$-Values, External `mpmath`/GMP LLL, Full F4/F5 Gröbner Bases)
*   **Pros:** Pure empirical permutation $p$-values require no tail-distribution fitting; `mpmath`/GMP provides fast arbitrary-precision LLL; F4/F5 solves higher-degree polynomial ideals than dense Macaulay linearization.
*   **Cons:** Empirical $p$-values with $N = 1000$ surrogates hit a floor of $1/1001$, making Bonferroni/BH significance impossible for sweeps with $M \ge 11$ hypotheses; `mpmath`/GMP adds external dependencies excluded by the zero-heavy-dependency invariant; full F4/F5 is complex and out of scope for bounded $\mathbb{F}_{29}$ degree $d \le 4$ checks (higher-degree ideals can be exported to SageMath/SymPy).
*   **Reason for Rejection:** Rejected during technical design: PWM-fitted GPD tail extrapolation solves the $1/(N+1)$ floor in pure Python, `fractions.Fraction` LLL preserves exact zero-dependency arithmetic for $n \le 20$, and bounded Macaulay/XL over `f29_rref.rs` (with Sage export) stays tractable and deterministic.

---

## Non-Functional Requirements

*   **Performance & Latency:**
    *   CLI cold-start target: median wall time `< 50 ms` for `./venv/bin/python trithemius.py --help` (enforced via lazy imports for `numpy`, `trithemius_rs`, and all P3 modules).
    *   P3 memory & runtime bounds: `ciphers/algebraic.py` hard-capped at `max_degree <= 4` and `max_monomials <= 1024` ($\le 4\text{ MB}$ dense $\mathbb{F}_{29}$ matrix); `ciphers/rsa_audit.py` hard-capped at `max_steps <= 500_000` and moduli $\le 16384$ bits; `ciphers/ecc_stream.py` hard-capped at `max_steps <= 100_000` and 64-bit primes; all three hard-capped at `timeout <= 60.0s` with cooperative `_CompositeCancelEvent` polling every 256 iterations.
*   **Determinism & Reproducibility:**
    *   All stochastic routines (Monte Carlo surrogates, Plant-and-Recover trials, MASC/Autokey sampling) use isolated `random.Random(seed)` instances in Python and explicit seeded RNGs in Rust; global `random.seed()` is forbidden.
    *   Exact equality (`0` diff) for discrete $\mathbb{F}_{29}/\mathbb{Q}$ outputs across Rust, NumPy, and pure Python; `math.isclose(..., rel_tol=1e-9, abs_tol=1e-12)` with `math.fsum` accumulation for floating-point kernels.
*   **Security, Privacy & State Isolation:**
    *   100% offline execution with zero network calls across all P0–P3 modules.
    *   All tests and calibration benchmarks isolate mutable runtime state via `TRITHEMIUS_LEDGER_DB` and `TRITHEMIUS_BENCH_DIR`; repo-local `vectordb/ledger.sqlite3*` SHA-256 digests must remain unchanged after test runs.
*   **Rollout & Rollback:**
    *   Phases P0 → P1 → P2 → P3 are independently shippable; SQLite migrations (`ALTER TABLE`, `CREATE TABLE IF NOT EXISTS diagnostic_attempts`) are additive and trigger an automatic timestamped `backup_ledger()` copy before mutating legacy DBs.
    *   Rust acceleration (`trithemius_rs`) can be disabled instantly via `TRITHEMIUS_NO_RUST=1` without code rollback; stale ABI wheels fall back cleanly to pure Python with a `logger.debug` log and `rust_status` metadata.

---

## Risks & Mitigations

| Risk | Effect | Mitigation |
| :--- | :--- | :--- |
| **SQLite migration or lock failure** | `detector_power` table rebuild or `ALTER TABLE` fails mid-run or hits lock contention during batch execution | Call `backup_ledger()` before DDL on non-empty DBs; run table rebuild in one atomic transaction; enforce `PRAGMA busy_timeout=30000` and parent-only SQLite writes in `crack-batch` |
| **Wrong $H_L$ unicity assumption** | `H_L = 2.5` over- or under-estimates redundancy on archaic/structured English | Allow `language_entropy_bits` override per call, report all 3 scenarios (`3.3`, `2.5`, `1.5`), and never skip solvers (`UNDERDETERMINED` only caps negative outcomes at `'inconclusive'`) |
| **GPD tail fit instability** | Degenerate null variance or $\hat{\xi} < 0$ endpoint truncation suppresses strong positive hits | Fall back to empirical $(1+\#)/(N+1)$ on invalid fits ($\hat{\sigma} \le 0$ or $\hat{\xi} \ge 0.5$); return $(1/(N+1)) \cdot 10^{-6}$ (`method="gpd_beyond_endpoint"`) when $s_{\text{obs}}$ exceeds finite upper endpoint |
| **Stale compiled `trithemius_rs` wheel** | Missing new P1 symbols or changed `viterbi_fskip` signature crashes callers | Bump `_EXPECTED_RUST_ABI = 2`, probe additive symbols via `getattr`, and fall back to pure Python with `logger.debug` + `NullHandler` (zero `stderr` corruption in TUI) |
| **P3 memory or runtime explosion** | Macaulay/XL matrix or `batch_gcd` over large keyrings OOMs or hangs UI | Enforce hard ceilings (`max_degree <= 4`, `max_monomials <= 1024`, `HARD_MAX_KEYS = 2048`, `max_steps`, `timeout <= 60s`, `<= 4 MB` input cap) and poll `cancel_event`/deadline every 256 iterations |
| **Pure-Python DFT $O(29 N^2)$ runtime** | Long transcripts stall when `numpy` is unavailable | Cap pure-Python exact DFT input in `multichannel_dft_periodogram` at `4096` runes without NumPy (raising a clear `ValueError` above 4096) |

---

## Detailed Implementation Plan

All changes below are grouped in strict execution order (P0 $\to$ P1 $\to$ P2 $\to$ P3 $\to$ Tests & Documentation/Goldens) inside one unified implementation list. Every source file path is explicitly marked (`Create`) or (`Modify`); globs are used only for generated golden snapshot outputs.

### Target Files to Create/Modify

#### Phase P0: Epistemic State Machine, Statistical Inference & `numpy=None` Fallbacks

1. **`ciphers/unicity.py`** (`Modify`)
   *   **Type / Scope:** Pure-Python stdlib module (`math` only).
   *   **Rationale:** Provide family-aware keyspace entropy $H(K)$ estimation and `UNDERDETERMINED` / `IDENTIFIABLE` tagging without external dependencies.
   *   **Proposed Changes:**
       *   Add `DEFAULT_LANGUAGE_ENTROPY_BITS: float = 2.5`.
       *   Add `estimate_keyspace_entropy_bits(family: str, **params: Any) -> float` with explicit kwargs (`period` for `vigenere_periodic`/`progressive`/`word_reset`; `primer_len` for `autokey`; `dim, affine=False` for `hill`; `width` or `route_count` for `transposition_2d`; `vocab_size, compound_k=1` for `dictionary_sweep`/`compound_dictionary`; `offset_count=1024` for `totient_stream`; `corpus_positions` for `running_key`; parameterless `masc`, `atbash`, `affine_z29`, `sbox_affine_inv`, `sbox_mobius`, `sbox_power`, `sbox_power_affine`, `truncated_lcg`, `anti_repeat_stream`), raising `ValueError` on unknown families or missing/invalid dimensions.
       *   Add `classify_unicity(family: str, n_symbols: int, language_entropy_bits: float = DEFAULT_LANGUAGE_ENTROPY_BITS, n: int = 29, **params: Any) -> Dict[str, Any]` returning `unicity_distance=0.0` when `key_entropy_bits == 0.0` (`atbash`) and `float("inf")` when `D <= 0`, and catching `ValueError` from unknown/parameterless legacy families to return `status="UNDERDETERMINED"` with `reason="unknown_family_or_params"`.

2. **`agents/evidence.py`** (`Modify`)
   *   **Type / Scope:** SQLite epistemic evidence register (stdlib only).
   *   **Rationale:** Prevent short-page or uncalibrated (`detector_power=None`) negative trials from being marked `'excluded'`, and annotate legacy underdetermined `detector_power` rows safely.
   *   **Proposed Changes:**
       *   Update `evidence_status(outcome: str, detector_power: Optional[float], threshold: float = 0.9, conditional: bool = False, unicity_status: str = "IDENTIFIABLE") -> str` with precedence: `positive -> 'candidate'`, `unicity_status == 'UNDERDETERMINED' -> 'inconclusive'`, `conditional -> 'conditional_negative'`, `detector_power is None or detector_power < threshold -> 'inconclusive'`, else `'excluded'`.
       *   Delegate fallback DB path resolution (when `evidence.DB_PATH == _INIT_DB_PATH` and `db_path is None`) to `agents.ledger.get_db_path()`.
       *   In `init_evidence_schema(db_path=None)`, only when `detector_power_new` rebuild is required on a non-empty DB, call `agents.ledger.backup_ledger(resolved)` before DDL, then atomically rebuild `detector_power` in a single transaction (`CREATE TABLE detector_power_new` with `detector_id`, `family`, `n_symbols`, `interrupter_mode TEXT NOT NULL DEFAULT 'NONE'`, `params_json TEXT NOT NULL DEFAULT '{}'`, `unicity_status TEXT NOT NULL DEFAULT 'IDENTIFIABLE'`, `power`, `trials`, `measured_at`, `anti_repeat_p_keep`, `corpus_sha256`, `notes TEXT DEFAULT ''`, `PRIMARY KEY (detector_id, family, n_symbols, interrupter_mode, params_json)`), copying legacy rows with `interrupter_mode='NONE'`.
       *   Update `record_detector_power(...)`, `record_plant_and_recover_report(...)`, and `get_detector_power(..., interrupter_mode="NONE", params_json="{}")` with optional `interrupter_mode`, `unicity_status`, and canonical `params_json: str = "{}"` (or sorted-key `params: Optional[Dict[str, Any]] = None`) arguments.
       *   Invoke `invalidate_underdetermined_exclusions(db_path=..., language_entropy_bits=2.5) -> int` idempotently inside `init_evidence_schema()` whenever `detector_power_new` rebuild occurs (safe on repeated calls), exempting legacy `params_json == '{}'` rows unless their minimum possible keyspace exceeds $N \cdot D$, and tagging underdetermined rows (`unicity_status='UNDERDETERMINED'`, `notes` appended with `underdetermined_cap=true`).

3. **`agents/ledger.py`** (`Modify`)
   *   **Type / Scope:** SQLite persistent hypothesis and batch ledger.
   *   **Rationale:** Separate plaintext-Fehu vs. ciphertext-Fehu keys across all deduplication/checkpoint tables and hashes.
   *   **Proposed Changes:**
       *   In `_connect(db_path=None)`, add idempotent `ALTER TABLE` migrations adding `interrupter_mode TEXT NOT NULL DEFAULT 'NONE'` and `unicity_status TEXT NOT NULL DEFAULT 'IDENTIFIABLE'` to `canonical_attempts` and `batch_page_checkpoints` (checking column presence first and calling `backup_ledger(resolved)` only when `canonical_attempts` or `batch_page_checkpoints` lacks `interrupter_mode` or `unicity_status`).
       *   Update `_build_canonical_attempt_row`, `log_canonical_attempt`, `_build_attempts_batch_rows`, `record_attempts_batch`, `record_sweep_summary_and_candidates`, and `commit_page_batch_result` (adding `unicity_status`/`interrupter_mode` kwargs and `ON CONFLICT DO UPDATE SET` on `batch_page_checkpoints`) to accept and `INSERT` both columns.
       *   In `canonical_key()`, parse `parameters` as a `dict` and inject `"interrupter_mode"` before sorted-key `json.dumps` when `!= 'NONE'`. Add `interrupter_mode: str = "NONE"` as an explicit keyword arg to `compute_canonical_fingerprint()`, `compute_batch_digest()`, and `TestedKeySet` (`_fp64`) helpers (hashed only when `!= 'NONE'`).

4. **`ciphers/entropy.py`** (`Modify`)
   *   **Type / Scope:** Pure-Python entropy metrics module.
   *   **Rationale:** Provide low-bias Chao–Shen entropy estimation for short *Liber Primus* pages ($L \in [200, 500]$).
   *   **Proposed Changes:**
       *   Add `chao_shen_entropy(data: Union[str, Sequence[int]], alphabet_size: int = 29) -> float` in base-2 bits, filtering string inputs via `_clean_runic_data`, returning `round(val, 4)` (and `0.0` when `L == 0`), using Good–Turing coverage $\hat{C} = 1 - f_1 / L$ (with $f_1 \leftarrow L - 1$ clamp when $f_1 = L$) and `math.fsum` Horvitz–Thompson accumulation.

5. **`ciphers/nist_f29.py`** (`Modify`)
   *   **Type / Scope:** Statistical randomness suite over $\mathbb{F}_{29}$.
   *   **Rationale:** Add exact binomial double-rune suppression $p$-value (pure Python in P0).
   *   **Proposed Changes:**
       *   Add `exact_double_rune_suppression_pvalue(indices: Sequence[int], n: int = 29) -> Dict[str, Any]` computing observed adjacent repeats $K$, expected $(L-1)/n$, and exact lower-tail $\text{Binomial}(L-1, 1/n)$ CDF via log-space `math.lgamma` + `math.fsum` (with `L < 2 -> {"observed_repeats": 0, "expected_repeats": 0.0, "p_value": 1.0}`).

6. **`ciphers/eprocess.py`** (`Modify`)
   *   **Type / Scope:** Pure-Python anytime-valid inference and tail modeling module.
   *   **Rationale:** Eliminate the $1/(N+1)$ empirical permutation $p$-value floor on large sweeps via deterministic PWM-fitted GPD tail extrapolation.
   *   **Proposed Changes:**
       *   Add `fit_gpd_exceedances(samples: Sequence[float], tail_fraction: float = 0.10, min_exceedances: int = 20) -> Optional[Dict[str, float]]` using Hosking–Wallis complementary PWM ($u = s_{(N-k)}$, $b_0 = a_0$, $a_1 = \frac{1}{k}\sum_{i=0}^{k-1} \frac{k-1-i}{k-1} y_i$, $\hat{\xi}$, $\hat{\sigma}$, treating $|\hat{\xi}| < 10^{-6}$ as exponential), returning `None` if `k < min_exceedances`, $a_0 - 2 a_1 \le 0$, $\hat{\sigma} \le 0$, or $\hat{\xi} \ge 0.5$.
       *   Add `gpd_tail_pvalue(observed: float, samples: Sequence[float], tail_fraction: float = 0.10, min_exceedances: int = 20) -> Dict[str, Any]` returning `method="empirical"` on invalid fits, `p = (1/(N+1)) * 1e-6` (`method="gpd_beyond_endpoint"`) when $\hat{\xi} < 0$ and $s_{\text{obs}} \ge u - \hat{\sigma}/\hat{\xi}$, and $\hat{p}_{\text{GPD}}$ (`method="gpd"`) otherwise.

7. **`ciphers/hill29.py`** (`Modify`)
   *   **Type / Scope:** $\text{GL}(d, \mathbb{F}_{29})$ Hill/Affine Hill solver.
   *   **Rationale:** Remove hard `_require_numpy()` crash (`AGENTS.md` fallback invariant) and add $\mathbb{F}_{29^2}$ / $\mathbb{F}_{29^3}$ extension-field helpers.
   *   **Proposed Changes:**
       *   Replace `_require_numpy()` calls in `projective_rows_f29`, `f29_matrix_det_inv`, `_get_scoring_tables`, `_assemble_hill_cycles_beam`, `sweep_hill_ciphertext_only`, and `solve_hill_known_plaintext` with dual NumPy / pure-Python list paths (using a module-local 29-entry modular inverse tuple and `math.fsum` scoring).
       *   Add pure-Python `f29_rref(matrix: Sequence[Sequence[int]], cancel_event: Optional[Any] = None, deadline: Optional[float] = None) -> Tuple[List[List[int]], int]` in P0 raising `TimeoutError` on `deadline` expiry and `InterruptedError` on `cancel_event.is_set()` (when dispatching to Rust in P1, check `deadline <= time.monotonic()` first to raise `TimeoutError`, else pass `timeout_ms = max(1, int((deadline - time.monotonic()) * 1000))`).
       *   Add `F29Ext2` ($\mathbb{F}_{29}[x]/(x^2 - 2)$) and `F29Ext3` ($\mathbb{F}_{29}[x]/(x^3 + x + 4)$, verified root-free over $\mathbb{F}_{29}$) lightweight immutable classes supporting `+`, `-`, `*`, `inv()`.

8. **`ciphers/spectral_sbox.py`** (`Modify`)
   *   **Type / Scope:** Nonlinear $\mathbb{F}_{29}$ S-box and spectral profiler.
   *   **Rationale:** Remove hard `_require_numpy()` crash across all generators and scorers, and add exact DDT, character LAT, and $S_{29}$ permutation group diagnostics.
   *   **Proposed Changes:**
       *   Replace `_require_numpy()` in `_inv_lut_f29`, `_zeta29_matrix`, `generate_affine_inverse_maps`, `generate_power_affine_maps`, `generate_mobius_bijections`, `mattson_solomon_f29`, `profile_z29_bijection`, `_get_scoring_arrays`, `_score_batch_u8`, and `sweep_nonlinear_z29` with pure-Python `cmath.rect` + `math.fsum` fallbacks over lazily cached $29 \times 29$ roots of unity.
       *   Add `compute_ddt_z29(sbox: Sequence[int]) -> Dict[str, Any]`, `compute_lat_f29(sbox: Sequence[int]) -> Dict[str, Any]`, and `analyze_permutation_s29(perm: Sequence[int]) -> Dict[str, Any]`.

9. **`ciphers/solvers_ext.py`** (`Modify`)
   *   **Type / Scope:** Extended $\mathbb{Z}_{29}$ solvers (selective F-skip, Autokey, transposition, MASC, progressive/word-reset).
   *   **Rationale:** Remove `_require_numpy()` failures across all entry points and helpers, and unify `solve_masc_z29` PRNG on `random.Random(seed)`.
   *   **Proposed Changes:**
       *   Replace `_require_numpy()` in `_get_logp_arrays`, `_batch_score_z29`, `_decrypt_matrix`, `_columnar_gather_indices`, `_rail_fence_decrypt_indices`, `_build_keyword_masc_maps`, `_masc_sa_delta`, `solve_stream_selective_fskip`, `sweep_autokey_z29`, `sweep_transposition_z29`, `solve_masc_z29` (unifying restart/swap draws on `random.Random(seed)` across both NumPy and pure-Python paths; regenerate expected MASC seed test values once), and `sweep_progressive_and_word_reset_z29`.
       *   Extend `sweep_autokey_z29(...)` to support plaintext-autokey and ciphertext-autokey across `sub`/`add`/`beaufort`, explicit `interrupter_mode: str = "NONE"`, and cooperative `cancel_event`.

10. **`ciphers/taxonomy.py` (P0 Guard Removal)** (`Modify`)
    *   **Type / Scope:** 10-stage automated cascade solver (P0 fallback wiring).
    *   **Rationale:** Ensure `/crack` executes the new pure-Python fallbacks when `numpy` is absent instead of bypassing them.
    *   **Proposed Changes:**
        *   Remove `if np is not None:` guards blocking `sweep_autokey_z29`, `sweep_transposition_z29`, `solve_masc_z29`, `sweep_progressive_and_word_reset_z29`, `hill29`, `spectral_sbox`, and the Phase 7 compound fallback, and handle `RUNIC_*_NP is None` cleanly in `_get_scoring_arrays`.

#### Phase P1: Rust ABI v2 Extensions, Interrupter Tagging & Core Solver Upgrades

11. **`trithemius_rs/Cargo.toml` & `trithemius_rs/pyproject.toml`** (`Modify`)
    *   **Type / Scope:** Rust crate build configuration.
    *   **Rationale:** Allow `cargo test` to link `libpython` on macOS while keeping `maturin` wheel builds unchanged.
    *   **Proposed Changes:**
        *   In `trithemius_rs/Cargo.toml`, move `extension-module` out of `pyo3` default features into `[features] extension-module = ["pyo3/extension-module"]`.
        *   In `trithemius_rs/pyproject.toml`, add `[tool.maturin] features = ["extension-module"]`.

12. **`trithemius_rs/src/f29_rref.rs`** (`Create`)
    *   **Type / Scope:** Rust PyO3 kernel (`u8` $\mathbb{F}_{29}$ linear algebra).
    *   **Rationale:** Accelerate dense $\mathbb{F}_{29}$ RREF and batch rank tests for `hill29.py`, `nist_f29.py`, and `algebraic.py` with bit-exact parity.
    *   **Proposed Changes:**
        *   Implement `pub fn rust_f29_rref(py: Python<'_>, rows: Vec<Vec<u8>>, cancel_event: Option<PyObject>, timeout_ms: Option<u64>) -> PyResult<(Vec<Vec<u8>>, usize)>` and `pub fn rust_f29_batch_rank(py: Python<'_>, matrices: Vec<Vec<Vec<u8>>>) -> PyResult<Vec<usize>>` using a const 29-byte inverse table, releasing the GIL via `py.allow_threads`, polling `cancel_event.is_set()` (raising `PyInterruptedError`) and `Instant` deadline (raising `PyTimeoutError`) across row blocks, and using Rayon for `matrices.len() >= 16`.
        *   Add Rust unit tests (`#[cfg(test)]`) verifying full-rank, singular, zero, and rectangular matrices mod 29.

13. **`trithemius_rs/src/ngram_lm.rs`** (`Modify`)
    *   **Type / Scope:** Rust PyO3 packed base-29 Stupid Backoff LM.
    *   **Rationale:** Accelerate 2-opt polish and hill climbing via a mathematically sound upper-bound early-abort scoring method.
    *   **Proposed Changes:**
        *   In `RustNgramLM::train`, enforce `0.0 < alpha <= 1.0 && alpha.is_finite()` (raising `PyValueError` otherwise) and compute `max_step_logp` as the maximum over `unigram_logp` and every `ln(full_cnt / denom)` seen across n-gram tables (at most `0.0`).
        *   Add `pub fn score_with_abort(&self, indices: Vec<u8>, best_score: f64) -> Option<f64>` (and internal `score_slice_with_abort`) halting at step $j$ when `acc + (n - j - 1) as f64 * self.max_step_logp + 1e-12 < best_score * (n as f64)`; otherwise returning `Some(acc / n as f64)` (and `Some(-999.0)` for `n == 0`), matching `score_sequence` identically.
        *   Add Rust unit tests verifying random sequences never abort when `best_score` equals the true `score_sequence` value.

14. **`trithemius_rs/src/viterbi_fskip.rs`** (`Modify`)
    *   **Type / Scope:** Rust PyO3 exact interrupter Viterbi decoder.
    *   **Rationale:** Generalize single-rune Fehu skipping to a `u32` trigger mask, optional `reset`/`double_advance` transitions, list-Viterbi top-$K$ paths, and thread-safe cooperative cancellation.
    *   **Proposed Changes:**
        *   Keep `rust_viterbi_f_skip_decode(...)` backward compatible and add `rust_viterbi_f_skip_decode_topk(...)` accepting `trigger_mask: u32` (default `1u32 << 0`), `allow_reset: bool`, `allow_double_advance: bool`, `top_k: usize` (clamped to `1..=32`, mapping `0 -> 1`), and `cancel_event: Option<PyObject>`, returning `PyResult<(Vec<(Vec<u8>, Vec<usize>, f64)>, bool)>` where the trailing `bool` is `cancelled`.
        *   Run the DP trellis in 64-step `py.allow_threads` blocks, polling `cancel_event.is_set()` with the GIL held between blocks.
        *   When `(trigger_mask >> c_i) & 1 == 1` at key pointer `s` (mod `P`): `normal` decrypts `(c_i - k_s) mod 29` and advances `s -> (s+1) mod P`; `pause` emits `c_i` unchanged and keeps `s`; `reset` (if `allow_reset`) emits `c_i` unchanged and sets `s -> 0`; `double_advance` (if `allow_double_advance`) emits `c_i` unchanged and sets `s -> (s+2) mod P`. Every non-`normal` transition records its position in `interrupt_positions`. Pack backpointers with 5-bit `prev_rank`, 2-bit transition tag, and 25-bit `prev_state`, and track top-$K$ `(score, backpointer)` entries per state (enforcing `num_states <= (1 << 25)` and `O(top_k * N * 29 * P)` memory capped at `256 MB`, raising `ValueError` above).

15. **`trithemius_rs/src/lib.rs`** (`Modify`)
    *   **Type / Scope:** Rust PyO3 module entrypoint.
    *   **Rationale:** Register `f29_rref` and `viterbi_f_skip_decode_topk` functions and bump ABI version to protect against stale local wheels.
    *   **Proposed Changes:**
        *   Bump `fn abi_version() -> u32` from `1` to `2`.
        *   Add `mod f29_rref;` and register `rust_f29_rref`, `rust_f29_batch_rank`, and `rust_viterbi_f_skip_decode_topk` on the `trithemius_rs` `PyModule`.

16. **`ciphers/rust_accel.py`** (`Modify`)
    *   **Type / Scope:** Pure `ciphers/` Rust bridge and fallback controller.
    *   **Rationale:** Enforce ABI v2 checking, capability-probe additive symbols, and provide `NullHandler`-safe fallback without printing to `stdout`/`stderr`.
    *   **Proposed Changes:**
        *   Bump `_EXPECTED_RUST_ABI = 2`; attach `logging.NullHandler()` to the `rust_accel` logger and keep `logger.debug(...)` on ABI mismatch so TUI `stderr` is never corrupted.
        *   Add `rust_score_with_abort(rust_lm, indices, best_score)` (using `getattr(rust_lm, "score_with_abort", None)`), `rust_f29_rref(rows, cancel_event=None, timeout_ms=None)`, and `rust_f29_batch_rank(matrices)` (using `getattr(mod, ..., None)`).
        *   Keep `rust_viterbi_f_skip(...)` backward compatible (single best path, returning `None` when cancelled) and add `rust_viterbi_f_skip_topk(...)` returning `(paths, cancelled)` for top-$K$ rescoring.

17. **`ciphers/interrupter.py`** (`Modify`)
    *   **Type / Scope:** Dynamic key interrupter engine.
    *   **Rationale:** Formalize `PLAINTEXT_PAUSE` vs. `CIPHERTEXT_PASSTHROUGH` trigger domains.
    *   **Proposed Changes:**
        *   Add `FehuTriggerDomain(Enum)` with `NONE = "NONE"`, `PLAINTEXT_PAUSE = "PLAINTEXT_PAUSE"`, `CIPHERTEXT_PASSTHROUGH = "CIPHERTEXT_PASSTHROUGH"` (clarifying in the docstring that `CIPHERTEXT_PASSTHROUGH` means a ciphertext Fehu may pass through unshifted, and `viterbi_fskip` chooses between pass-through and normal decryption at each Fehu).
        *   Add `trigger_domain: FehuTriggerDomain = FehuTriggerDomain.CIPHERTEXT_PASSTHROUGH` field to `InterrupterConfig`.

18. **`ciphers/running_key.py`** (`Modify`)
    *   **Type / Scope:** Running-key decryption and scanning module.
    *   **Rationale:** Tag Fehu-pause runs explicitly as `PLAINTEXT_PAUSE` and wire `RustNgramLM.score_batch_par` rescoring for top candidates.
    *   **Proposed Changes:**
        *   Emit `interrupter_mode = "PLAINTEXT_PAUSE"` (when `f_skip=True`) or `"NONE"` in scan/decrypt result dicts and pass it to `log_running_key_attempt_to_ledger`.
        *   Add optional high-order `RustNgramLM.score_batch_par` rescoring pass over top-$K$ windows when `rust_accel.is_rust_available()`.

19. **`ciphers/transposition_2d.py`** (`Modify`)
    *   **Type / Scope:** 2D transposition and spectral/recurrence analysis module.
    *   **Rationale:** Add multi-channel $\mathbb{Z}_{29}$ DFT, lag-$k$ Mutual Information, torus geodesics, perimeter stripping, and 2D recurrence Radon projection with `numpy=None` parity.
    *   **Proposed Changes:**
        *   Add `multichannel_dft_periodogram(indices: Sequence[int]) -> Dict[str, Any]` (29 binary indicator channels, `S(f)` for `f in 0..N-1`, DC bin `f=0` reported separately; Parseval check sums all bins and null baseline $N(1 - 1/29)$ applies to non-DC bins only; pure-Python `math.fsum` fallback caps input at `4096` runes without NumPy), returning `{"dc_power", "non_dc_powers", "max_non_dc_power", "dominant_freq", "total_power", "null_baseline", "capped"}`.
        *   Add `lag_mutual_information(indices: Sequence[int], max_lag: int = 32) -> List[Dict[str, float]]` computing plug-in MI minus Miller–Madow correction `(K - 1)^2 / (2 * N_pairs * ln 2)` clamped at `0.0`, returning `{"lag", "mi_bits", "mi_corrected_bits", "pairs"}` per lag.
        *   Extend `_route_perms_for_grid(h: int, w: int, n_valid: int)` with discrete torus geodesics ($\text{lcm}(R/\gcd(R,\Delta r), C/\gcd(C,\Delta c)) = RC$) and concentric perimeter stripping.
        *   Add `recurrence_radon_projection(indices: Sequence[int], continuous: bool = False) -> Dict[str, Any]` using `1[x_i == x_j]` (`continuous=False`) or `min(|a-b|, 29-|a-b|)/14` (`continuous=True`), returning `{"diagonal", "anti_diagonal", "max_diagonal_lag", "max_anti_diagonal_lag"}`.

20. **`ciphers/lattice29.py`** (`Modify`)
    *   **Type / Scope:** Exact Euclidean lattice module.
    *   **Rationale:** Add Babai Nearest Plane, bounded Coppersmith small-root solver, and Gematria subset-sum helper without external dependencies.
    *   **Proposed Changes:**
        *   Add `babai_nearest_plane(basis: Sequence[Sequence[int]], target: Sequence[int]) -> List[int]` using exact `fractions.Fraction` Gram–Schmidt (raising `ValueError` if `len(basis) > 20`).
        *   Add `coppersmith_univariate_small_roots(coeffs: Sequence[int], modulus: int, root_bound: int, m: int = 2) -> List[int]` (`coeffs[i]` = coefficient of $x^i$ ascending; strips trailing `0 mod modulus` terms and normalizes non-monic leading coefficient via `pow(coeffs[-1], -1, modulus)`, raising `ValueError` if `gcd(coeffs[-1], modulus) > 1`, degree $d > 5$, or lattice dimension $> 20$ before `lll_reduce_exact`; returns sorted integer roots `r` with `|r| <= root_bound` and `f(r) % modulus == 0`).
        *   Add `gematria_subset_sum(weights: Sequence[int], target_sum: int) -> Optional[List[int]]` using LLL basis construction capped at `len(weights) <= 19` (`ValueError` above) and returning the ascending list of selected indices or `None`.

21. **`ciphers/taxonomy.py`** (`Modify`)
    *   **Type / Scope:** 10-stage automated cascade solver.
    *   **Rationale:** Wire P0/P1 unicity tagging, GPD tail $p$-values, Chao–Shen entropy, double-rune suppression, `RustNgramLM.score_batch_par` rescoring, `interrupter_mode` metadata, and the generalized pure-Python `viterbi_f_skip_decode_topk` reference.
    *   **Proposed Changes:**
        *   In `triage_cipher(...)`, include `chao_shen_entropy` and `double_rune_suppression_pvalue` alongside existing IoC/entropy fields, defaulting to `0.0` and `1.0` when `n < 2`.
        *   Update pure-Python `viterbi_f_skip_decode(...)` / add `viterbi_f_skip_decode_topk(...)` supporting `trigger_mask`, `allow_reset`, `allow_double_advance`, `top_k` (`0 -> 1`, clamped `<= 32`), and `cancel_event` with identical tie-breaking (lowest state index, then lowest rank) for exact parity with `viterbi_fskip.rs`.
        *   In `crack_liber_primus(...)`: accept `interrupter_mode: Optional[str] = None` (`None` runs the default cascade, `"NONE"` skips interrupter stages, `"PLAINTEXT_PAUSE"` restricts F-skip stages to plaintext-pause, `"CIPHERTEXT_PASSTHROUGH"` restricts F-skip stages to ciphertext pass-through); attach `unicity_status` from `ciphers.unicity.classify_unicity(...)` to candidates and `CalcStepEvent` (without skipping solver tiers); pass `interrupter_mode` through Viterbi/Autokey/running-key stages; use `RustNgramLM.score_batch_par` for Phase 4–10 top-candidate rescoring; compute Phase 10 `gpd_tail_pvalue` and dynamic $Z_{\text{crit}}(M, \alpha)$ via `ciphers.eprocess`; wire `getattr(rust_accel, "rust_f29_rref", None)` and `rust_f29_batch_rank` dispatch into `hill29.f29_rref` and `nist_f29`.

#### Phase P2: Calibration, Batch Reconciliation & Workstation Parity (Workstation Items 23–30 Include P3 Opt-In Flag Wiring Inline)

22. **`workstation/services/batch_crack_service.py`** (`Modify`)
    *   **Type / Scope:** Adaptive 4-tier scheduler and batch runner.
    *   **Rationale:** Clarify Donation e-LOND (online) vs. BH-FDR (post-batch) boundaries, propagate `unicity_status` + `interrupter_mode` into checkpoints, and include `agents/evidence.py` in solver digesting.
    *   **Proposed Changes:**
        *   Add `unicity_status: str = "IDENTIFIABLE"` and `interrupter_mode: str = "NONE"` fields to `TierResult`, and propagate them into parent-only SQLite checkpoint commits (`commit_page_batch_result`) and report JSON/Markdown rows.
        *   Add `"agents/evidence.py"` to `compute_solver_digest` patterns and bump `POLICY_VERSION` to `"v2"`.
        *   Keep `use_donation_fdr=True` strictly for online tier promotion/early stopping; `compute_benjamini_hochberg()` ranks one final per-page raw `p_value` (`min(1.0, 1.0 / e_max)` or raw `p_value`, never pre-adjusted `p_adj`) and writes `batch_p_adj`, `promotion_status`, and `fdr_regime="post_batch_bh"` into each page record and the top-level `_build_report_payload()` dict for reporting only.

23. **`workstation/core/results.py`** (`Modify`)
    *   **Type / Scope:** Typed domain result models (`CrackResult`, `HardwareResult`, `StatusResult`).
    *   **Rationale:** Expose `rust_status` on `HardwareResult`/`StatusResult` and define optional P3 diagnostic fields on `CrackResult`.
    *   **Proposed Changes:**
        *   Add `rust_status` (`str`) field documentation/accessors on `HardwareResult` and `StatusResult` (populated from `rust_accel` status).
        *   Extend `CrackResult` (no separate `DiagnosticResult` class) with optional P3 fields: `diagnostic_tool: Optional[str] = None` (`"algebraic"|"rsa_audit"|"ecc_stream"`), `diagnostic_status: Optional[str] = None` (`"completed"|"capped"|"timed_out"|"cancelled"|"error"`), `diagnostic_summary: Optional[Dict[str, Any]] = None`, `diag_id: Optional[int] = None`, returning `top_candidates=[]`, `winner=None` on P3 runs.

24. **`workstation/core/workstation.py`** (`Modify`)
    *   **Type / Scope:** Core workstation orchestrator (`TerminalWorkstation`).
    *   **Rationale:** Forward P2 `--interrupter-mode` and P3 opt-in flags + `timeout` from CLI/REPL/TUI to `CipherService.run_crack()`.
    *   **Proposed Changes:**
        *   Extend `TerminalWorkstation.run_crack(...)` signature with `interrupter_mode: Optional[str] = None` (P2) and `algebraic: bool = False`, `rsa_audit: bool = False`, `ecc_stream: bool = False`, `max_degree: int = 2`, `max_monomials: int = 256`, `max_steps: Optional[int] = None`, `ecc_prime: int = 3301`, `ecc_curve: Optional[Tuple[int, int]] = None` (P3), forwarding all parameters and forwarding `timeout` whenever `auto`, `timeout is not None`, or any P3 flag is set.

25. **`workstation/commands.py`** (`Modify`)
    *   **Type / Scope:** Single declarative command/flag registry.
    *   **Rationale:** Register `--interrupter-mode` (P2), register P3 opt-in flags + ceilings + `--ecc-curve` (P3), and enforce mutual exclusion.
    *   **Proposed Changes:**
        *   P2: Add `--interrupter-mode` (`choice`: `none`, `plaintext-pause`, `ciphertext-passthrough`) to `crack` `CommandSpec`.
        *   P3: Add `("algebraic", "--algebraic")`, `("rsa_audit", "--rsa-audit")`, and `("ecc_stream", "--ecc-stream")` to `AUTO_TIER_CONTROLLED_FLAGS`; add `Option` definitions on `crack` for `--algebraic` (`store_true`), `--rsa-audit` (`store_true`), `--ecc-stream` (`store_true`), `--max-degree` (`int`, `default=None`, effective `2`, cap `1..4`), `--max-monomials` (`int`, `default=None`, effective `256`, cap `1..1024`), `--max-steps` (`int`, `default=None`), `--ecc-prime` (`int`, `default=None`, effective `3301`, prime check), and `--ecc-curve` (`str`, `default=None`, `a,b` pair), and validate the existing `--timeout` option in `(0.0, 60.0]` only when a P3 flag is active.
        *   P3: Add shared mutual-exclusion validator (at most one P3 flag, and never combined with `--deep`, `--compound`, `--hill-dim`, `--sbox`, `--route-2d`, `--auto`, `--f-skip`, `--rotations`, `--anti-repeat`, `--extended-dict`, `--randomize`, `--interrupter-mode`, or any P3-only parameter flag including `--max-steps` on another P3/standard mode).

26. **`workstation/cli/parser.py`** (`Modify`)
    *   **Type / Scope:** CLI argument parser and dispatcher.
    *   **Rationale:** Mirror `workstation/commands.py` validation strictly (`parser.error` on out-of-range or conflicting flags).
    *   **Proposed Changes:**
        *   P2: Add `--interrupter-mode`.
        *   P3: Add `--algebraic`, `--rsa-audit`, `--ecc-stream`, `--max-degree` (`default=None`, `1..4`), `--max-monomials` (`default=None`, `1..1024`), `--max-steps` (`default=None`, `>= 1`, enforced `<= 100_000` when `--ecc-stream` and `<= 500_000` when `--rsa-audit`), `--ecc-prime` (`default=None`), and `--ecc-curve` (`default=None`, two comma-separated integers), enforce `(0.0, 60.0]` on the existing `--timeout` argument when a P3 flag is active, run shared mutual-exclusion and `--auto` conflict checks, and then resolve `None` P3 parameter defaults to `(2, 256, 3301)`.

27. **`workstation/ui/repl.py`** (`Modify`)
    *   **Type / Scope:** Interactive REPL parser and pre-tab-switch validator.
    *   **Rationale:** Maintain 1:1 flag validation parity with CLI before TUI tab switching.
    *   **Proposed Changes:**
        *   Update `validate_solver_command()` and `/crack` token parser to accept `--interrupter-mode` (P2) and `--algebraic`, `--rsa-audit`, `--ecc-stream`, `--max-degree`, `--max-monomials`, `--max-steps` (`>= 1`, per-tool cap), `--ecc-prime`, `--ecc-curve` (two comma-separated integers; all `default=None` prior to validation, resolved to `(2, 256, 3301)` afterward), enforcing `(0.0, 60.0]` on the existing `--timeout` flag only when a P3 flag is active, and rejecting unknown flags, out-of-range caps, and mutual-exclusion/`--auto` conflicts explicitly.

28. **`workstation/ui/tui_dashboard.py`** (`Modify`)
    *   **Type / Scope:** Textual TUI dashboard.
    *   **Rationale:** Ensure P2/P3 `/crack` flags validate before tab switch and render P2 `unicity_status` / P3 `diagnostic_tool` summaries cleanly.
    *   **Proposed Changes:**
        *   Verify `validate_solver_command()` runs prior to switching to the Solver tab; in `_display_crack_summary()`, branch on `data.get("diagnostic_tool")` to render P3 `diagnostic_status` and `diagnostic_summary` instead of `"Cascade solver completed with no dominant candidates."`, and display P2 `unicity_status` when present.

29. **`workstation/ui/formatters.py`** (`Modify`)
    *   **Type / Scope:** Pure-Python terminal console formatter.
    *   **Rationale:** Display P2 `unicity_status` / `interrupter_mode` when non-default and branch on `diagnostic_tool` for P3 summaries while keeping default `crack_0.txt`/`triage_56.txt` output unchanged.
    *   **Proposed Changes:**
        *   Extend `ConsoleRenderer.print_crack()` to display P2 `Unicity: UNDERDETERMINED` only when `unicity_status == "UNDERDETERMINED"`, `interrupter_mode` only when non-`'NONE'`, and branch on `data.get("diagnostic_tool")` to render P3 summary blocks without rune-triage headers.

30. **`workstation/services/cipher_service.py`** (`Modify`)
    *   **Type / Scope:** Domain cipher service coordinator.
    *   **Rationale:** Wire P2 `interrupter_mode` and route opt-in P3 `/crack` flags via lazy imports + `agents/ledger.py:record_diagnostic_attempt` (P3).
    *   **Proposed Changes:**
        *   P2: Accept `interrupter_mode: Optional[str] = None` in `CipherService.run_crack(...)`, normalize CLI kebab-case strings (`"none"`, `"plaintext-pause"`, `"ciphertext-passthrough"`) to `FehuTriggerDomain` (`"NONE"`, `"PLAINTEXT_PAUSE"`, `"CIPHERTEXT_PASSTHROUGH"`), and pass the normalized value to `crack_liber_primus(...)`.
        *   P3: Accept `algebraic=False`, `rsa_audit=False`, `ecc_stream=False`, `max_degree=2`, `max_monomials=256`, `max_steps=None`, `ecc_prime=3301`, `ecc_curve=None`; route strictly by flag (bypassing `_resolve_cipher_input()` for `--algebraic` and `--rsa-audit`, rejecting files `> 4 MB`), lazy-import only the requested P3 module, resolve per-tool `max_steps` (`50_000` RSA / `10_000` ECC), pass `cancel_event` + capped `timeout <= 60.0s`, persist one row via `record_diagnostic_attempt`, and return `CrackResult`.

31. **`scripts/calibrate_power.py`** (`Create`)
    *   **Type / Scope:** Standalone P2 Plant-and-Recover calibration harness.
    *   **Rationale:** Measure empirical detection power ($\ge 0.90$) across solver families using isolated temp `TRITHEMIUS_LEDGER_DB` / `TRITHEMIUS_BENCH_DIR` and isolated `random.Random(seed)` before marking families eligible for `'excluded'`.
    *   **Proposed Changes:**
        *   CLI accepting `--families`, `--lengths`, `--trials` (default `50`), `--seed` (default `3301`), `--db-path`, `--json`; plants synthetic ciphertexts for each `(family, length, interrupter_mode)`, runs the corresponding solver under both Rust and `TRITHEMIUS_NO_RUST=1`, and writes calibrated reports via `agents.evidence.record_plant_and_recover_report`.

#### Phase P3: Bounded Opt-In Cryptanalytic Modules (Pure `ciphers/`) & Isolated Persistence

32. **`agents/ledger.py` (P3 `diagnostic_attempts`)** (`Modify`)
    *   **Type / Scope:** SQLite P3 diagnostic persistence table.
    *   **Rationale:** Isolate non-$\mathbb{Z}_{29}$ diagnostic runs (`algebraic`, `rsa_audit`, `ecc_stream`) from `canonical_attempts` and `canonical_page()` (`00`–`73`).
    *   **Proposed Changes:**
        *   Create `diagnostic_attempts` table (`diag_id`, `tool`, `target_label`, `parameters_json`, `input_digest`, `status`, `summary_json`, `runtime_ms`, `created_at`) and index `idx_diag_tool_digest (tool, input_digest)`.
        *   Add `record_diagnostic_attempt(...) -> int` and `query_diagnostic_attempts(...) -> List[Dict[str, Any]]`, and include `diagnostic_attempts` in `export_ledger_json()`.

33. **`ciphers/algebraic.py`** (`Create`)
    *   **Type / Scope:** Pure `ciphers/` module (zero imports from `agents/` or `workstation/`).
    *   **Rationale:** Provide bounded Macaulay matrix $\mathcal{M}_D$ / XL linearization over $\mathbb{F}_{29}$ with SageMath/SymPy export.
    *   **Proposed Changes:**
        *   Define constants `HARD_MAX_DEGREE = 4`, `HARD_MAX_MONOMIALS = 1024`, `HARD_MAX_TIMEOUT = 60.0`, `HARD_MAX_INPUT_BYTES = 4 * 1024 * 1024`.
        *   Accept JSON input `{"num_vars": int, "equations": [{"terms": [[coef, [e0, e1, ...]], ...]}]}` (reducing coefficients mod 29; rejecting rune-page targets with a clear `ValueError`).
        *   Implement `build_macaulay_matrix_f29(equations, num_vars, target_degree, max_monomials=256)` using descending graded reverse lexicographic (`grevlex`) column ordering (constant `1` rightmost) and generating Macaulay shifts `x^alpha * f_i` for `deg(x^alpha) + deg(f_i) <= target_degree`, returning `(matrix_mod29, monomial_basis)` and capping cleanly if monomial count exceeds `min(max_monomials, HARD_MAX_MONOMIALS)`.
        *   Implement `solve_xl_f29(equations, num_vars, max_degree=2, max_monomials=256, timeout=10.0, cancel_event=None) -> Dict[str, Any]` dispatching RREF to `ciphers.hill29.f29_rref(..., cancel_event=cancel_event, deadline=deadline)`, catching `TimeoutError` (`status="timed_out"`) and `InterruptedError` (`status="cancelled"`), and returning `{"status": "completed"|"capped"|"timed_out"|"cancelled", "rank": int, "monomials": int, "univariate_polys": Dict[int, List[int]], "sage_export": str}` (where `univariate_polys` maps variable index `k` to ascending mod-29 coefficients `[c_0, c_1, ...]`).
        *   Implement `export_ideal_sage(equations, num_vars) -> str`.

34. **`ciphers/rsa_audit.py`** (`Create`)
    *   **Type / Scope:** Pure `ciphers/` module (stdlib `math`, `json` + lazy `ciphers.zimmermann` OpenPGP parser; zero `agents/`/`workstation/` imports).
    *   **Rationale:** Audit RSA/PGP moduli and exponents for classical factorization/small-exponent weaknesses without external dependencies.
    *   **Proposed Changes:**
        *   Define constants `HARD_MAX_STEPS = 500_000`, `HARD_MAX_KEYS = 2048`, `HARD_MAX_MODULUS_BITS = 16384`, `HARD_MAX_TIMEOUT = 60.0`, `HARD_MAX_INPUT_BYTES = 4 * 1024 * 1024`.
        *   Implement `parse_rsa_audit_input(raw_input: str) -> List[Dict[str, Any]]` supporting three inputs: OpenPGP ASCII-armored public key block (`ciphers.zimmermann.parse_keys`), JSON file `{"keys": [{"n": "<int or 0x-hex>", "e": <int or 0x-hex>}]}`, and inline string `N=<int or 0x-hex>,e=<int or 0x-hex>`.
        *   Implement `wiener_attack(e: int, n: int) -> Optional[Tuple[int, int, int]]` (returning `(d, p, q)`), `fermat_factor(...)`, `pollard_rho_brent(...)`, `pollard_p_minus_1(..., B1: int = ...)`, and `batch_gcd(moduli: Sequence[int], cancel_event=None, deadline=None) -> Dict[int, int]` (rejecting `len(moduli) > HARD_MAX_KEYS` with `ValueError`, polling cancel/deadline at each tree level, and returning only nontrivial factors `{n: g}` with `1 < g < n`).
        *   Implement `audit_rsa_keys(keys: Sequence[Dict[str, int]], max_steps: int = 50_000, timeout: float = 10.0, seed: int = 3301, cancel_event=None) -> Dict[str, Any]` (`max_steps` budgeted per algorithm per key) returning `{"status": "completed"|"capped"|"timed_out"|"cancelled", "keys_audited": int, "findings": List[Dict[str, Any]], "batch_gcd_factors": Dict[str, int], "steps_used": int}`.

35. **`ciphers/ecc_stream.py`** (`Create`)
    *   **Type / Scope:** Pure `ciphers/` module (stdlib `math` + `ciphers.agrippa`; zero `agents/`/`workstation/` imports).
    *   **Rationale:** Test short-Weierstrass $E(\mathbb{F}_p)$ point-coordinate keystreams mod 29 (default $p = 3301$) and run bounded Miller Weil/Tate pairing checks on $\mathbb{F}_p$-rational points.
    *   **Proposed Changes:**
        *   Define constants `DEFAULT_ECC_PRIME = 3301`, `HARD_MAX_STEPS = 100_000`, `HARD_MAX_PRIME_BITS = 64`, `HARD_MAX_EMBEDDING_DEGREE = 6`, `HARD_MAX_TIMEOUT = 60.0`.
        *   Represent points as `Optional[Tuple[int, int]]` (`None` as $\mathcal{O}$); implement `is_probable_prime_bpsw(n: int) -> bool`, Tonelli–Shanks modular square root for arbitrary odd primes $p > 2$, `EllipticCurveFp(p, a, b)` validating $\Delta \not\equiv 0 \pmod p$, `miller_weil_pairing(curve: EllipticCurveFp, P, Q, order_n)` on $\mathbb{F}_p$-rational points, and `check_mov_embedding_degree(p, order_n, max_k=6)` checking $p^k \equiv 1 \pmod n$ without extension-field arithmetic.
        *   Implement `sweep_ecc_keystreams(cipher_indices: Sequence[int], prime: int = 3301, curve: Optional[EllipticCurveFp] = None, max_steps: int = 10_000, timeout: float = 10.0, cancel_event=None) -> Dict[str, Any]` testing `curve` if supplied (`per_curve_steps = max_steps`) or deterministically enumerating `(a, b)` lexicographically from `(0, 1)` (skipping singular pairs, `per_curve_steps = min(max_steps, 200)`), taking the first base point $P$ by increasing $x$, generating $x(tP) \bmod 29$ and $y(tP) \bmod 29$ (ending at $\mathcal{O}$) across `sub`/`add`/`beaufort`, scoring via `triage_cipher` + `RustNgramLM` / `NgramLM` to retain top-5 candidates, stopping at `max_steps` total additions, and returning `{"status": str, "prime": int, "curves_tested": int, "steps_used": int, "best_score": Optional[float], "top_candidates": List[Dict[str, Any]]}`.

#### Tests, Documentation & Golden Snapshots

36. **`tests/run_without_numpy.py`** (`Create`)
    *   **Type / Scope:** `numpy=None` test runner harness.
    *   **Rationale:** Provide a reproducible command that blocks `numpy` in `sys.modules` prior to any `ciphers.*` import and executes `unittest discover -s tests`.
    *   **Proposed Changes:**
        *   Set `sys.modules["numpy"] = None` before any workspace import and invoke `unittest.main(module=None, argv=["unittest", "discover", "-s", "tests", "-v"])`.

37. **`tests/test_epistemic_unicity_and_gpd.py`** (`Create`)
    *   **Type / Scope:** Unit & integration tests for P0.
    *   **Rationale:** Verify `unicity.py`, `evidence_status()` (`None` + `UNDERDETERMINED` precedence), `chao_shen_entropy`, `exact_double_rune_suppression_pvalue`, `gpd_tail_pvalue`, and SQLite migration + legacy underdetermined invalidation in temp `TRITHEMIUS_LEDGER_DB`.

38. **`tests/test_numpy_and_rust_parity.py`** (`Create`)
    *   **Type / Scope:** Differential parity test suite for P0–P1.
    *   **Rationale:** Verify zero-difference exact equality ($\mathbb{F}_{29}$, $\mathbb{Q}$, discrete counts) and `math.isclose(..., rel_tol=1e-9, abs_tol=1e-12)` float parity across `Rust` / `NumPy` / `numpy=None` / `TRITHEMIUS_NO_RUST=1` / `native_engine.c` for `hill29.py`, `spectral_sbox.py`, `solvers_ext.py`, `transposition_2d.py`, `lattice29.py`, `ngram_lm.rs` (`score_with_abort`), `viterbi_fskip.rs` (`trigger_mask`, `reset`, `double_advance`, `top_k`), and `f29_rref.rs`, plus stale-ABI fallback handling.

39. **`tests/test_p3_opt_in_diagnostics.py`** (`Create`)
    *   **Type / Scope:** Unit, boundary, and CLI/REPL/TUI parity tests for P3.
    *   **Rationale:** Verify `algebraic.py` (known $\mathbb{F}_{29}$ quadratic system + monomial cap), `rsa_audit.py` (synthetic Wiener, Fermat, Pollard, Batch GCD + iteration cap), `ecc_stream.py` (group law, Hasse check, $p=3301$ stream recovery, MOV check + step cap), `--auto` conflict rejection, `diagnostic_attempts` persistence, `_CompositeCancelEvent` abort, and `< 50 ms` CLI cold-start check.

40. **`tests/test_canonical_solved_pages.py`** (`Modify`)
    *   **Type / Scope:** Canonical 9-page regression suite.
    *   **Rationale:** Assert all 9 pages in `ciphers/solved_pages.py:SOLVED_PAGES_REGISTRY` pass both `verify_all_solved_pages()` (9/9) and `ciphers.taxonomy.crack_liber_primus` on raw encrypted transcripts (`load_solved_page_transcript`) under Rust, NumPy-only, and `TRITHEMIUS_NO_RUST=1` / `numpy=None`.

41. **`tests/test_differential_accel.py`** (`Modify`)
    *   **Type / Scope:** Existing differential acceleration test suite (`solve_masc_z29` seed assertions).
    *   **Rationale:** Regenerate deterministic `solve_masc_z29` seed expectations once after unifying restart/swap draws on `random.Random(seed)` across NumPy and pure-Python paths.

42. **`ciphers/README.md`** (`Modify`)
    *   **Type / Scope:** Package EGM contract.
    *   **Rationale:** Document new and updated P0–P3 exports (`unicity.py`, `entropy.py`, `nist_f29.py`, `eprocess.py`, `hill29.py`, `spectral_sbox.py`, `solvers_ext.py`, `rust_accel.py`, `interrupter.py`, `running_key.py`, `transposition_2d.py`, `lattice29.py`, `taxonomy.py`, `algebraic.py`, `rsa_audit.py`, `ecc_stream.py`).

43. **`agents/README.md`** (`Modify`)
    *   **Type / Scope:** Package EGM contract.
    *   **Rationale:** Document `evidence_status()`, `detector_power` PK rebuild, `interrupter_mode`/`unicity_status`, and `diagnostic_attempts`.

44. **`scripts/README.md`** (`Modify`)
    *   **Type / Scope:** Package EGM contract.
    *   **Rationale:** Document `scripts/calibrate_power.py`.

45. **`trithemius_rs/README.md` & `trithemius_rs/src/README.md`** (`Modify`)
    *   **Type / Scope:** Crate & module EGM contracts.
    *   **Rationale:** Document `f29_rref.rs`, ABI v2, `score_with_abort`, and generalized `viterbi_fskip.rs`.

46. **`workstation/README.md`, `workstation/cli/README.md`, `workstation/core/README.md`, `workstation/services/README.md`, `workstation/ui/README.md`, `README.md`** (`Modify`)
    *   **Type / Scope:** Workstation & root EGM contracts.
    *   **Rationale:** Document updated `CommandSpec`, `TerminalWorkstation.run_crack`, `CrackResult`, `POLICY_VERSION="v2"`, and P3 diagnostic UI rendering.

47. **`tests/golden/ref/*`** (`Modify` at end of every phase touching `commands.py`, `formatters.py`, or `TypedResult`)
    *   **Type / Scope:** Golden CLI/REPL/formatter snapshots.
    *   **Rationale:** Keep `TestGoldenMaster` green across phases via isolated `tests/golden/record.py` regeneration.

---

### Verification Plan

*   **Rust Compilation & Unit Tests:**
    *   `cargo test --manifest-path trithemius_rs/Cargo.toml`
    *   `VIRTUAL_ENV="$PWD/venv" ./venv/bin/python -m maturin develop --release -m trithemius_rs/Cargo.toml`
*   **Full Python Test Suite (Normal & `numpy=None` Isolated State):**
    *   Record pre-run SHA-256 of `vectordb/ledger.sqlite3` (if present).
    *   Run with isolated temp env:
        `TRITHEMIUS_LEDGER_DB=/tmp/trithemius_test_ledger.sqlite3 TRITHEMIUS_BENCH_DIR=/tmp/trithemius_test_bench ./venv/bin/python -m unittest discover -s tests -v`
    *   Run `numpy=None` full pass:
        `TRITHEMIUS_LEDGER_DB=/tmp/trithemius_test_ledger_nonumpy.sqlite3 TRITHEMIUS_BENCH_DIR=/tmp/trithemius_test_bench ./venv/bin/python tests/run_without_numpy.py`
    *   Run no-Rust parity pass:
        `TRITHEMIUS_NO_RUST=1 TRITHEMIUS_LEDGER_DB=/tmp/trithemius_test_ledger_norust.sqlite3 TRITHEMIUS_BENCH_DIR=/tmp/trithemius_test_bench ./venv/bin/python -m unittest tests/test_numpy_and_rust_parity.py tests/test_canonical_solved_pages.py -v`
    *   Verify post-run SHA-256 of repo-local `vectordb/ledger.sqlite3` matches pre-run SHA-256.
*   **CLI Cold-Start Budget Check (`< 50 ms` Target):**
    *   Run 5 warm-cache timings of `./venv/bin/python trithemius.py --help >/dev/null` and confirm median wall time `< 50 ms` (and zero eager imports of `ciphers.algebraic`, `ciphers.rsa_audit`, `ciphers.ecc_stream`, or `trithemius_rs` via `./venv/bin/python -X importtime trithemius.py --help`).
*   **P2 Plant-and-Recover Calibration & Canonical Verification:**
    *   `TRITHEMIUS_LEDGER_DB=/tmp/trithemius_cal.sqlite3 TRITHEMIUS_BENCH_DIR=/tmp/trithemius_cal_bench ./venv/bin/python scripts/calibrate_power.py --seed 3301`
    *   `./venv/bin/python scripts/solve_canonical.py --no-log` (exit code `0`, 9/9 pages verified).
*   **Golden Snapshot Regeneration (At Close of Each Phase Changing CLI/REPL/Formatters):**
    *   `TRITHEMIUS_LEDGER_DB=/tmp/trithemius_golden.sqlite3 TRITHEMIUS_BENCH_DIR=/tmp/trithemius_golden_bench ./venv/bin/python tests/golden/record.py`
    *   Inspect `git diff tests/golden/ref/` to confirm only intentional CLI/REPL help, `crack_0.txt`, or `triage_56.txt` changes appear.

---

<!-- Provenance: Indicates initial structural drafting via EGM. -->

*Drafted with EGM*
