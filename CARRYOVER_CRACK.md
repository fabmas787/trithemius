# `/crack` Specification, Architecture & Optimization Carry-Over

**Date:** 2026-11-25  
**Workspace:** `/Users/fabio/Downloads/trithemius-cicada`  
**Python Environment:** `./venv/bin/python` (Python 3.11)  
**Primary Entry Points:** `workstation/commands.py` (`crack`), `workstation/ui/repl.py`, `workstation/cli/parser.py`, `workstation/ui/tui_dashboard.py` $\rightarrow$ `Workstation.run_crack` (`workstation/core/workstation.py`) $\rightarrow$ `CipherService.run_crack` (`workstation/services/cipher_service.py`) $\rightarrow$ `crack_liber_primus` (`ciphers/taxonomy.py`, lines 2364–3354).

---

## 1. Command Interface & Input Resolution

### CLI / REPL / API Signature

```text
/crack <text_filepath_or_page> [--deep] [--compound] [--randomize|--random] [--rotations]
                               [--f-skip] [--crib-limit N] [--top-k N] [--no-metal] [--no-ane]
```

| Parameter (`crack_liber_primus`) | CLI / REPL Flag | Default | Purpose |
|---|---|---|---|
| `target_text` | `<text_filepath_or_page>` | Required | Raw Futhorc runes, Latin text, file path, or corpus page number (e.g., `56`, `page_56`, `corpus/page_56_runes.md`). |
| `page_id` | *(derived)* | `None` | Resolved to `file_meta["source_file"]` by `CipherService.run_crack` or `stripped_target` in `crack_liber_primus`. |
| `deep` | `--deep` (REPL `-d`) | `False` | Expands `tested_periods` from top 8 to top 12, enables cyclic key rotations (`include_rotations`), enables Step 7 Metal compound sweep, raises `crib_limit` default from 30 to 60, and runs Step 9b (affine mod 29 + cross-page running-key scans). |
| `top_k` | `--top-k N` (REPL `-k`, `--limit`) | `5` | Number of ranked candidates retained for Phase 10 validation and output. |
| `randomize` | `--randomize`, `--random` (REPL `-r`, `--rand`, `--rnd`) | `False` | Samples crib vocabulary randomly from untested lexicon entries instead of deterministic page-hashed rotation. |
| `include_rotations` | `--rotations` (REPL `--rotation`, `--rot`, `--rots`) | `False` | Expands dictionary key variants with all cyclic phase shifts $k_{(i+r) \bmod L}$ (`190,028` variants vs `54,472`). |
| `crib_limit` | `--crib-limit N` | `None` (`30` normal, `60` deep) | Maximum number of cribs dragged in Phase 9. |
| `seed` | *(Python API only)* | `None` | PRNG seed forwarded to `get_rotated_vocabulary` when `randomize=True`. |
| `use_metal` | `--no-metal` (REPL `--metal`, `--gpu`) | `True` | Enables Apple Silicon Metal GPU compound key sweep in Step 7. |
| `use_ane` | `--no-ane` (REPL `--ane`) | `True` | Enables CoreML / Apple Neural Engine (`all-MiniLM-L6-v2`) semantic reranking in Step 9c. |
| `compound` | `--compound` (REPL `--comp`, `-c`) | `False` | Enables Step 7 Metal GPU 2-word compound sweep (`w1 + w2`) without enabling full `--deep`. |
| `f_skip` | `--f-skip` (REPL `--fskip`) | `False` | Enables opt-in cleartext Fehu (`ᚠ` = 0) pause sweeps in Step 5b (`solve_f_skip_periodic_exact` + sacred Viterbi) and Step 8 (stream F-skip). |
| `progress_callback` | *(Python API / TUI)* | `None` | Receives `TelemetryEvent` (`PhaseEvent`, `CalcStepEvent`, `CandidateEvent`, `CandidateUpdateEvent`) via `TelemetryEmitter`. |
| `cancel_event` | *(Python API / TUI)* | `None` | `threading.Event` checked before each phase and inside key loops to abort early. |

### Input Extraction (`CipherService._resolve_cipher_input` & `clean_runes_to_indices`)
1. Multiline or >260-char inputs are treated as direct text; otherwise `CipherService._resolve_cipher_input` resolves exact file paths, `corpus/<target>`, or `page_NN_runes.*` / `page_NN_*.*` / `*NN*.*`.
2. Markdown transcripts prefer lines under `## Rune Transcription`, falling back to lines containing recognized Futhorc runes, then raw file content. `crack_liber_primus` also supports direct file-path arguments via `extract_runes_from_file`.
3. `clean_runes_to_indices` converts Latin text via `latin_to_rune` if no runes are present, then maps recognized Futhorc runes to indices `0..28` in `GF(29)` (`M = 29`).

---

## 2. Calibrated Scoring & Candidate Data Model

- **Language Model (`_build_calibrated_model`, `ciphers/taxonomy.py` lines 230–338):**
  - Unigram log-probabilities `RUNIC_UNIGRAM_LOGP`: add-1 smoothing + weighted `SOLVED_LP_PLAINTEXTS` (+2.0/rune) + standard English letter frequencies mapped to Futhorc.
  - Bigram log-probabilities `RUNIC_BIGRAM_LOGP`: hybrid interpolation $P_{\text{hybrid}}(r_2 \mid r_1) = 0.35\,P_{\text{lp}}(r_2 \mid r_1) + 0.65\,P_{\text{bg}}(r_2 \mid r_1)$, where $P_{\text{bg}}$ is built from `corpus/reference_texts/*.txt` (add-0.05 smoothing) and cached in `vectordb/z29_background_bigrams.json` with mtime invalidation.
- **Composite Fitness (`score_composite_runes`, lines 371–392):**
  $$\text{Score}(X) = 0.4 \cdot \bar{\ell}_1(X) + 0.6 \cdot \bar{\ell}_2(X) + \min\!\left(1.0,\; \sum_{w \in \mathcal{W}_{\ge 3},\; w \in \text{runes}(X)} 0.25 \cdot \frac{|w|}{4}\right)$$
  where $\mathcal{W}_{\ge 3}$ are `CANONICAL_RUNE_WORDS` of length $\ge 3$.
- **Tiers & MDL Penalty (`_register_dec_candidate`, lines 2528–2560):**
  - `tier = 1` (canonical, dictionary, Beaufort, compound, deterministic streams, affine, cross-page running key): `score = raw_score`.
  - `tier = 2` (unconstrained periodic solvers with $p > 0$): `score = raw_score - lambda_mdl * (p * ln(29)) / max(1, n)` with `lambda_mdl = 0.20`.
- **Separator Reconstruction (`_format_decrypted_with_separators`, lines 1888–1909):** Re-inserts Futhorc word/clause separators (`•`, `᛫`, `᛬`, `᛭`) and whitespace from `target_text` into decrypted `plaintext_runes` and `plaintext_latin` before lexical gating and output.

---

## 3. Execution Cascade (10 Phases)

1. **Phase 1 — Statistical Triage (`triage_cipher`, lines 489–576):** Computes `ic`, `normalized_kappa = 29 * ic`, `bigram_ic`, `conditional_entropy`, `word_lengths`, consecutive doublet statistics, and Fehu positions/intervals. Classifies input as `MONOALPHABETIC_SUBSTITUTION`, `TRANSPOSITION_LAYER`, `PERIODIC_POLYALPHABETIC`, or `APERIODIC_OR_STREAM`.
2. **Phase 2 — Key Length Consensus & Real-Time Baseline (`consensus_key_length_estimation`, lines 706–744):**
   - Computes shared `lag_coincidence_spectrum` up to `2 * max_p` (`max_p = min(30, n // 3)` for $n \ge 12$).
   - Combines `kasiski_weighted_gcd`, `difference_periodogram` ($\chi^2$ on $c_i - c_{i+\tau} \bmod 29$), and `column_ioc_scan` with BIC penalty: $0.35\,K + 0.35\,D + 0.30\,C - 0.15 \cdot (4.86\,m / \max(10, n))$.
   - Calibrates baseline `(null_mean, null_std)` via `surrogate_shuffle_test(indices, -4.0, n_shuffles=30, seed=3301)` (fallback `-3.45, 0.15`) to assign immediate `z_score` values on `CandidateEvent` emissions.
3. **Phase 3 — Canonical Solved Methods (lines 2562–2665):** Registers 6 known Liber Primus methods (`tier=1`):
   - `CANONICAL_DIRECT_TRANSLITERATION`
   - `CANONICAL_ATBASH_F29`: $(28 - c) \bmod 29$
   - `CANONICAL_ATBASH_SHIFT_3`: $((28 - c) + 3) \bmod 29$
   - `CANONICAL_VIGENERE_DIVINITY_FSKIP` (period 8, `WELCOME_F_SKIP_POSITIONS`)
   - `CANONICAL_VIGENERE_FIRFUMFERENFE_FSKIP` (period 13, `KOAN2_F_SKIP_POSITIONS`)
   - `CANONICAL_PRIME_TOTIENT_STREAM_FSKIP` (offset 0, `skip_indices={56}`)
4. **Phase 4 — Unconstrained Periodic Solvers (lines 2667–2717):**
   - Selects `tested_periods = [p[0] for p in periods[:num_periods]]` (`num_periods = 12` if `deep` else `8`), always ensuring `1` is present.
   - Applies **Unicity Cap** (`max_unconstrained_periodic_key_length(n) = min(16, max(1, n // 16))`) and **Sinkov Pre-Gate** (`passes_sinkov_columnar_ioc_gate`, threshold $\approx 0.066 - 2\sigma$).
   - For each surviving period $p$, builds `compute_t_table(indices, p)` and registers 4 `tier=2` candidates: `EXACT_BIGRAM` (`solve_periodic_bigram_exact`, $O(29^3 m)$ conditioned Viterbi on cycle MRF), `SEPARABLE_UNIGRAM` (`solve_separable_key`), `MIC_GAUGE` (`align_columns_mic`), and `HILL_CLIMBING` (`hill_climbing_coupled`, seeded from `exact_key` with `restarts=2`).
5. **Phase 5 — Fast T-Table Dictionary Matching + Opt-In F-Skip (lines 2719–2838):**
   - Loads cached `master_variants` from `_get_master_key_variants(include_rotations=(include_rotations or deep))` (`54,472` base variants; `190,028` with rotations).
   - Across **all** `tested_periods` (unrestricted by Unicity or Sinkov), runs `score_dictionary_keys_t_table(t_table, master_variants)`, tiles the top 5 keys via `[d_key[i % k_len] for i in range(p)]`, registers them (`tier=1`), and records them via `agents.ledger.record_attempt`.
   - If `f_skip=True` and `0 in indices` and $n \ge 16$:
     - Step 5b-1: Runs `solve_f_skip_periodic_exact` for $p \in [6, \min(13, m_{\text{unicity\_cap}})]$ (when $n \ge \max(24, 3p)$), promoting exact matches against `master_variants` to `tier=1` and keeping others as `tier=2`.
     - Step 5b-2: Runs `viterbi_f_skip_decode` over up to 120 `SACRED_CANONICAL_WORDS` (length `5..15`), registering candidates scoring $\ge -3.35$ (`tier=1`).
6. **Phase 6 — Beaufort Dictionary Matching (lines 2840–2886):** Across all `tested_periods`, computes `compute_beaufort_t_table(indices, p, RUNIC_UNIGRAM_LOGP)`, scores `master_variants`, decrypts the top 3 per period via $(k_{i \bmod p} - c_i) \bmod 29$ (`tier=1`), and logs to the ledger.
7. **Phase 7 — Apple Silicon Metal GPU Compound Key Sweeps (lines 2888–2951):** When `(compound or deep)` and `use_metal` and `is_metal_available()`, takes `dict_words[:250]` and calls `metal_sweep_2words(t_table, sweep_words, p, threshold=-2.35, max_hits=20)` for each $p \in \text{tested\_periods}$, registering up to 3 hits per period (`tier=1`, `METAL_COMPOUND_2WORD_PERIOD_{p}`).
8. **Phase 8 — Deterministic Stream Sweeps (lines 2952–2964):** Calls `sweep_deterministic_streams(indices, max_offset=200, f_skip=f_skip)` over `TOTIENT_STREAM`, `PRIME_STREAM`, and `FIBONACCI_STREAM` (plus F-skip variants up to offset 119 on totients/primes when `f_skip=True`), registering the top 5 hits scoring $\ge -3.35$ (`tier=1`).
9. **Phase 9, 9b, 9c — Crib Dragging, Deep Sweeps & ANE Reranking (lines 2966–3091):**
   - **Step 9:** Pulls `limit = crib_limit or (60 if deep else 30)` untested words via `get_rotated_vocabulary` and runs `drag_crib(indices, crib)` (Berlekamp-Massey linear complexity in `GF(29)`, finite differences order `0..2`, `StreamHashBank` 6-rune lookup, `LEXICON_INDEX` word/prefix match). Batch-records attempts to ledger (`record_attempts_batch`) and keeps up to 10 `crib_hits` (max 2 per crib), returning `crib_drag_hits[:5]`.
   - **Step 9b (`deep=True`):** Runs `sweep_affine_mod29` (all 812 $(a, b)$ maps, top 5 $\ge -3.35$) and `cross_page_running_key_scan` against `SOLVED_LP_PLAINTEXTS[:3]` (top 3 per source $\ge -3.35$).
   - **Step 9c (ANE Reranking & Tier-1 Slot Reservation):** If `use_ane` and `is_ane_available()`, runs `score_candidate_naturalness_neural` on all `candidates` and sorts by `blended_score = round(score + 0.35 * neural_score, 4)`. Reserves up to 2 slots in `top_k` for `tier == 1` candidates (`reserve_slots = min(2, max(1, top_k - 1), len(t1_cands))` when `top_k >= 2`), then re-sorts `top_candidates` descending.
10. **Phase 10 — Uniform Statistical & Structural Validation (lines 3092–3354):** Evaluates every candidate in `top_candidates[:top_k]`:
    - `surrogate_shuffle_test(..., sequential=True, n_eff=n_eff_cand)` where `n_eff_cand = 29^period` for `tier == 2` ($p \ge 1$) else `max(1, len(candidates))` — uses doublet-preserving permutation repair, Besag-Clifford early stopping (`h=10, n_max=1000`), GPD tail p-value on `exceedances == 0`, Šidák/Bonferroni `p_adj`, Vovk-Wang calibrated `e_value_adj`, and adaptive $Z_{\text{crit}} = \max(4.0, \sqrt{2 \ln N_{\text{eff}}} + 2.5)$.
    - For `tier == 2` ($p \ge 1$): `_estimate_optimizer_matched_null` re-runs the same periodic solver on $M=20$ doublet-preserving shuffled surrogates (cached per `(n, period, solver_kind)`), replacing `z_score`, `p_value`, `p_adj`, and `e_value_adj`.
    - `evaluate_piecewise_key_consistency`: splits decrypted stream near word boundaries into $K \in \{1..4\}$ segments without resetting key phase (`consistent_segment_ratio >= 0.65` and `min_segment_score >= -3.65` for $K \ge 2$).
    - `validate_periodic_holdout` (`tier == 2`, $p \ge 2$, $n \ge \max(100, 4p)$): split-half cross-validation (`mean_holdout_z >= 3.0` and `mean_holdout_score >= -3.30`).
    - `validate_column_key_sensitivity` (`tier == 2`, $p > 2$): Leave-One-Column-Out perturbation requiring $\ge 80\%$ of columns to drop score by $> 0.25/p$.
    - `analyze_runic_lexical_coverage` (`ciphers/al_kindi.py`, lines 571–628): requires `aligned_word_ratio >= 0.20` (or `word_ratio >= 0.22`) and `distinct_long_words >= 2` (or `distinct_5plus_words >= 1` for $n < 100$).
    - `doublet_rate_plausibility` (`ciphers/al_kindi.py`, lines 631–657): rejects $n \ge 120$ candidates with adjacent identical rune rate $< 0.005$.
    - **Conjunctive Significance Gate:** `is_sig = (effective_z >= z_crit_eff) and (p_adj_eff < 0.01 or e_val_adj_eff >= 100.0) and (cand_score >= score_floor) and word_coverage_ok and doublet_rate_ok and segment_consistency_ok and holdout_ok and column_cliff_ok`, where `score_floor = -2.85` if $n < 100$ else `-2.75`.
    - Logs `best_candidate` via `log_canonical_attempt` and returns the full result dict (`page_id`, `rune_count`, `triage`, `estimated_periods`, `top_period`, `top_candidates`, `crib_drag_hits`, `winner`, `recorded_attempts_count`, `total_page_tested_words`, `calc_steps`, `cancelled`, `hardware`).

---

## 4. Measured Baseline Performance & Observed Behavior (2026-11-25)

Measured under `./venv/bin/python` on Apple Silicon M4 (Metal GPU + 16-core ANE active):

- `corpus/page_00_runes.md` (184 runes, default flags): **4.058s** $\rightarrow$ `CANONICAL_ATBASH_F29`, `score=-1.6592`, `z=+43.19`, `is_significant=True`.
- `corpus/page_56_runes.md` (273 runes, default flags): **3.382s** $\rightarrow$ `DICTIONARY_REVERSED_ATBASH_PERIOD_11`, `score=-3.682`, `z=+9.75`, `is_significant=False`.
- `corpus/page_34_runes.md` (271 runes, default flags): **3.227s** $\rightarrow$ `BEAUFORT_VARIANT_BEAUFORT_PERIOD_3`, `score=-3.8057`, `z=+9.44`, `is_significant=False`.
- `corpus/page_18_runes.md` (217 runes, default flags): **4.304s** $\rightarrow$ `DICTIONARY_VARIANT_BEAUFORT_PERIOD_25`, `score=-3.8416`, `z=+8.57`, `is_significant=False`.
- `corpus/page_18_runes.md` (`deep=True, compound=True, f_skip=True`): **27.234s** (104,979,946 calls). `cProfile` top hotspots:
  - `score_dictionary_keys_t_table` (24 calls $\times$ 190,028 keys = 4,560,672 evaluations): **14.568s** (`53.5%` of total runtime).
  - `solve_periodic_bigram_exact` (148 calls): **2.826s** (`10.4%`).
  - `solve_interrupter_bigram_exact` (74 calls): **2.524s** (`9.3%`).
  - `onnxruntime.run` (5 calls, all candidates): **1.977s** + **0.297s** session init (`8.3%`).
  - `viterbi_f_skip_decode` (1,975 calls): **0.882s** (`3.2%`).
- **Metal Step 7 Verification (`page_18`, $p=10$):** `compute_t_table` produced `t_table[0][:3] = [-88.8925, -89.5036, -78.7803]` (raw column sums), and `metal_sweep_2words(t_tab, words[:50], 10, threshold=-2.35)` returned **0 hits** because `metal_sweep_2words` divides by `period` only, yielding ~`-27.8` per rune instead of normalized unigram log-likelihoods.

---

## 5. Identified Bugs, Bottlenecks & Coverage Gaps

1. **Broken Metal Compound Sweep (`ciphers/taxonomy.py:2908–2911`):** Passing unnormalized `compute_t_table` sums to `metal_sweep_2words(..., threshold=-2.35)` guarantees 0 hits. Even after normalizing each column $c$ by `len(indices[c::p])`, `-2.35` exceeds typical English unigram log-likelihood (`~-2.9` to `-3.1`) and should be calibrated around `-3.20`.
2. **Unaccelerated Dictionary Loop (`score_dictionary_keys_t_table`):** Evaluates 54k–190k keys per period in pure Python across Phases 5 and 6 while `metal_score_keys_batch` (`ciphers/metal_accel.py:215–264`) and NumPy vectorized indexing remain unused.
3. **Unigram-Only Pre-Filter & Period Mismatch in Phases 5–6:**
   - Top-5 (Vigenère) and top-3 (Beaufort) cutoffs are chosen purely by unigram T-table rank before bigram/word scoring, risking false negatives (amplified under `--rotations`, where cyclic rotations of one keyword crowd out distinct words).
   - `tested_periods` is not capped by `m_unicity_cap` in Phases 5–6, and `[d_key[i % k_len] for i in range(p)]` truncates longer dictionary keys when $p < k_{\text{len}}$ or creates non-periodic phase jumps when $k_{\text{len}} \nmid p$ (producing artifacts such as `DICTIONARY_VARIANT_BEAUFORT_PERIOD_25` on `page_18`).
4. **Slow Python Viterbi & Surrogate Re-Solving:** `_estimate_optimizer_matched_null` runs 20 full Python solves per `(n, period, solver_kind)` (and `HILL_CLIMBING` re-invokes `solve_periodic_bigram_exact` plus 240 `score_composite_runes` calls with `indices_to_runes` string conversions). Meanwhile `native_score_z29_batch` (`ciphers/native_accel.py:226–253`) and `metal_surrogate_shuffles` (`ciphers/metal_accel.py:455–504`) are unused.
5. **Unfiltered ANE Embedding Calls:** Step 9c runs `onnxruntime` inference on all registered `candidates` (often >100 items, padded to 128 tokens) instead of pre-filtering to top unique plaintexts.
6. **Dead-End Crib Dragging:** Phase 9 (`drag_crib`) discovers `HASH_BANK` stream offsets, low linear-complexity GF(29) sequences, and `LEXICON_INDEX` key fragments, but never decrypts the page with them to register candidates in `candidates`.
7. **Missing / Unwired Cryptanalytic Methods:**
   - **Autokey:** Listed in `ciphers/taxonomy.py` docstring (Section 8) and CLI help, but completely unimplemented in `crack_liber_primus`.
   - **Transposition:** Diagnosed by `triage_cipher` (`TRANSPOSITION_LAYER`), yet zero transposition solvers (columnar, rail-fence, route/reversal) exist in `/crack`.
   - **Unused `ciphers/difference.py` Primitives:** Number-theoretic sequences (`mobius`, `liouville`, `carmichael`, `sigma`, `divisors_count`, `omega_distinct`, `omega_total`) and `is_keystream_delta_valid` (zero-hole constraint, doublets $\le 1.5\%$) are not wired into `sweep_deterministic_streams` or `StreamHashBank`.
   - **Limited Stream/Running-Key Modes:** `sweep_deterministic_streams` and `cross_page_running_key_scan` only test `sub` (`C - K`), omitting `add` (`C + K`) and `beaufort` (`K - C`); Step 9b only scans `SOLVED_LP_PLAINTEXTS[:3]` in pure Python instead of all 8 via `native_rk_scan_z29` / `metal_scan_running_key`.
   - **Page-Sliced Canonical F-Skip & Default `f_skip`:** Hardcoded `WELCOME_F_SKIP_POSITIONS` / `KOAN2_F_SKIP_POSITIONS` fail when solving an individual page slice (e.g., `page_04` or `page_15`) without `--f-skip`, and `sweep_affine_mod29` (only 812 maps) is locked behind `--deep`.

---

## 6. Recommended Optimizations & Buffs (Prioritized Roadmap)

### Tier A — High-ROI Performance & Correctness Fixes (Minimal Diff)
1. **Normalize `t_table` for Step 7 Metal Compound Sweep:** Normalize `t_table` per column (`v / max(1, len(indices[c::p]))`) before `metal_sweep_2words` and set `threshold=-3.20` (optionally adaptive to `null_mean`).
2. **Vectorize `score_dictionary_keys_t_table` + Two-Stage Bigram Re-Ranking:** Pre-pack `master_variants` into a cached padded `(N_variants, max_len)` NumPy `uint8` matrix (or call `metal_score_keys_batch`), evaluate all variants in one vectorized gather (`table_np[np.arange(p), idx_mat].mean(axis=1)`), deduplicate identical keys, and re-rank the top ~32 unigram survivors with `score_composite_runes` before selecting `[:5]` / `[:3]`. Expected speedup on `page_18 --deep`: **~14s $\rightarrow$ <0.1s** for Phases 5–6.
3. **Test Dictionary Keys at Natural Periods:** In Phases 5–6, avoid truncating longer keywords to $p < k_{\text{len}}$ or jaggedly tiling non-divisors; test dictionary keys cleanly at their own period $k_{\text{len}}$ (bounded by viable column support) plus exact period divisors, eliminating `PERIOD_25` artifacts.
4. **Vectorize `solve_periodic_bigram_exact` DP & Batch Scoring:** Replace the inner `for y in range(M)` transition loop with `(dp[:, None] + S_j).max(axis=0)` and `argmax(axis=0)` in NumPy, and route batch scoring in `sweep_affine_mod29`, `surrogate_shuffle_test`, and `cross_page_running_key_scan` through `native_score_z29_batch` / `native_rk_scan_z29` (`ciphers/native_accel.py`).
5. **Pre-Filter ANE Reranking:** Deduplicate `candidates` by `plaintext_latin` and pass only the top ~25–30 candidates by `score` to `score_candidate_naturalness_neural` (since `0.35 * neural_score` shifts rank by at most $\pm 0.70$).

### Tier B — Cryptanalytic Buffs (Expanding Solvable Cipher Space)
1. **Promote Crib-Drag Recoveries to Candidates:** Whenever `drag_crib` in Phase 9 returns a `HASH_BANK` stream+offset match or a `LEXICON_INDEX` key word, immediately decrypt the full ciphertext with that stream/offset or periodic key and register it into `candidates` for Phase 10 validation.
2. **Implement GF(29) Autokey Solver:** Add plaintext-autokey ($K_i = P_{i-L}$) and ciphertext-autokey ($K_i = C_{i-L}$) sweeps seeded by `SACRED_CANONICAL_WORDS` (testing `sub`, `add`, and `beaufort`) in Step 9b (or as a lightweight default sweep).
3. **Expand Deterministic Streams & Cross-Page Running Keys:** Add `add` and `beaufort` decryption modes to `sweep_deterministic_streams` and `cross_page_running_key_scan`, include all 8 `SOLVED_LP_PLAINTEXTS` via `native_rk_scan_z29` / `metal_scan_running_key`, and add `ciphers/difference.py` sequences (`mobius`, `liouville`, `carmichael`, `sigma`, `divisors_count`) plus `is_keystream_delta_valid` pre-pruning.
4. **Wire Triage-Triggered Transposition & Auto-F-Skip:**
   - When `triage_cipher` classifies `TRANSPOSITION_LAYER` ($\kappa \ge 1.55$, low bigram IC), run columnar transposition, rail-fence, and segment-reversal probes scored with `score_composite_runes`.
   - When `0 in indices` and ciphertext doublet rate $\le 0.015$, automatically run `viterbi_f_skip_decode` on top canonical/sacred keys (`DIVINITY`, `FIRFUMFERENFE`, etc.) even without `--f-skip`, so single-page slices of F-skip sections succeed out of the box.
5. **Unlock `sweep_affine_mod29` by Default:** Once backed by `native_score_z29_batch` (<1 ms for all 812 maps), run `sweep_affine_mod29` unconditionally in Phase 3/4 instead of gating it behind `--deep`.
