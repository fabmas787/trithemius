# Cipher Tools

## Overview
Offline $\text{GF}(29)$ cryptanalysis, statistical rigor, steganalysis, and hardware-accelerated solver package (**46 Python modules + 3 native C/Objective-C sources**, paired with the optional Tier-2C Rust crate `../trithemius_rs/`) for *Liber Primus* research. All modules are pure `ciphers/` packages with zero imports from `workstation/` and only optional/lazy imports from `agents.ledger` (`taxonomy.py`, `running_key.py`, `layout.py`, `lexicon.py`), preserving transparent pure-Python/NumPy fallbacks when native, Rust, Metal, or ANE acceleration is unavailable.

## Interface

### Core Historical-Scholar Modules

#### `agrippa.py` — Gematria Primus & Sacred Math
Named for Heinrich Cornelius Agrippa (Renaissance occultist, numerology/gematria). Full mapping of the 29 Futhorc runes with indices (0..28) and official prime values (2..109).

- **Tables & Constants**: `RUNE_TABLE`, `RUNE_BY_INDEX`, `INDEX_BY_RUNE`, `PRIME_BY_RUNE`, `LATIN_BY_RUNE`, `PUNCTUATION_MAP`, `FUTHORC_VARIANT_MAP`
- **Transliteration & Gematria**: `index_to_rune`, `rune_to_prime`, `decode_runes`, `latin_to_rune`, `to_wiki_reading`, `gematria_prime_sum`, `gematria_word_sums`
- **Classical Transforms & Sacred Math**: `rune_atbash`, `rune_atbash_shift`, `direct_translation`, `is_prime`, `is_prime_mr64`, `is_emirp_mr64`, `prime_factors`, `euler_totient`

```python
from ciphers.agrippa import (
    decode_runes, latin_to_rune, rune_to_prime, to_wiki_reading,
    gematria_prime_sum, gematria_word_sums, rune_atbash, euler_totient
)

decode_runes("ᚹᛖᛚᚳᚩᛗᛖ")         # -> "WELCOME"
gematria_prime_sum("ᚹᛖᛚᚳᚩᛗᛖ")   # -> 317 (sum of prime values)
rune_atbash("ᚠᚢᚦ")                # -> Atbash inverted runes
euler_totient(3301)               # -> 3300
```

#### `kasiski.py` — Vigenère Solvers & Keystreams
Named for Friedrich Kasiski, who first published a general method for breaking the Vigenère cipher via key-length analysis.

Supports:
1. **Modulo-29 Rune Vigenère**: `rune_vigenere_decode`, `rune_vigenere_encode`, `rune_index_of_coincidence` (with `InterrupterConfig` and `f_skip` support, matching known solved pages such as Page 0 and Page 56).
2. **Keystream generators & stream ciphers**: `generate_primes`, `generate_fibonacci`, `generate_prime_totients`, `prime_totient_stream_decode`, `prime_totient_stream_encode`.
3. **Classical A-Z (mod 26)**: `clean`, `vigenere_decode`, `vigenere_encode`, `index_of_coincidence`, `crack_caesar_shift`, `friedman_test`.
4. **Scoring Bridges**: `GATEKEEPER_THRESHOLD`, `score_unigram`, `score_composite_runes`.

```python
from ciphers.kasiski import (
    rune_vigenere_decode, rune_vigenere_encode,
    generate_primes, generate_fibonacci, rune_index_of_coincidence
)

# Decode runes with keyword key
rune_vigenere_decode("ᚢᛠᛝᛋᛇᚠᚳ᛫ᛁᚱᚢᚹᛉᛗᚠᚦ", key="DIVINITY")

# Decode runes with prime keystream
primes = generate_primes(30)
rune_vigenere_decode(ciphertext_runes, key=primes)
```

#### `al_kindi.py` — Statistical Cryptanalysis & Plausibility Gate
Named for Al-Kindi, the 9th-century polymath who invented frequency analysis. Filters out noise, anagrams, and motivated false positives:
- **Distributional & N-gram Scoring**: `chi_squared_score`, `reduced_chi_squared`, `kl_divergence_english`, `chi_squared_p_value`, `ngram_score`, `english_word_ratio`
- **Gatekeepers & Ranking**: `is_plausible_english`, `rank_candidates`, `analyze_runic_lexical_coverage`, `doublet_rate_plausibility`, `is_plausible_runic`

```python
from ciphers.al_kindi import is_plausible_english, rank_candidates

passed, metrics = is_plausible_english("WELCOME PILGRIMS ON THE SACRED PATH")
# metrics -> {'passed': True, 'kl_divergence': ..., 'chi_squared': ..., 'ngram_score': ..., 'word_ratio': 1.0, 'verdict': 'PLAUSIBLE'}
```

### Extended $\text{GF}(29)$ Solvers, Statistical Suites & Native Acceleration

- **Cascade & Core Solvers**:
  - `taxonomy.py`: `crack_liber_primus` (supports `interrupter_mode`), `triage_cipher` (Chao-Shen + double-rune suppression), `consensus_key_length_estimation`, `compute_t_table`, `solve_separable_key`, `align_columns_mic`, `hill_climbing_coupled`, `solve_periodic_bigram_exact`, `solve_interrupter_bigram_exact`, `solve_f_skip_periodic_exact`, `viterbi_f_skip_decode`, `viterbi_f_skip_decode_topk`, `score_dictionary_keys_t_table`, `drag_crib`, `sweep_deterministic_streams`, `sweep_affine_mod29`, `cross_page_running_key_scan`, `berlekamp_massey_gf29`, `mod_inverse_gf29`, `surrogate_shuffle_test`, `SurrogateTestResult`, `StreamHashBank`
  - `solved_pages.py`: `CanonicalSolvedPage`, `SOLVED_PAGES_REGISTRY`, `resolve_solved_page`, `resolve_solved_chunk`, `solve_page`, `verify_all_solved_pages`, `extract_runes_from_file`, `load_chunk_transcript`, `load_solved_page_transcript`
  - `solvers_ext.py`: `solve_stream_selective_fskip`, `sweep_autokey_z29` (plaintext/ciphertext autokey + `interrupter_mode`), `sweep_transposition_z29`, `solve_masc_z29`, `sweep_progressive_and_word_reset_z29`
  - `interrupter.py`: `InterruptMode`, `FehuTriggerDomain`, `InterrupterConfig`, `canonical_key_shifts`, `divinity_shifts`, `firfumferenfe_shifts`, `validate_canonical_alphabet`, `rune_vigenere_decode_dynamic`, `rune_vigenere_encode_dynamic`, `rune_vigenere_decode_f_skip`, `rune_vigenere_encode_f_skip`, `verify_f_skip_alignment`, `resolve_canonical_f_skip_positions`, `analyze_f_skip_periodicity`
  - `running_key.py`: `DecodedString`, `text_to_rune_indices`, `running_key_decrypt`, `running_key_encrypt`, `scan_keystream`, `scan_reference_file`, `scan_reference_directory`, `log_running_key_attempt_to_ledger` (`interrupter_mode="PLAINTEXT_PAUSE"` / `"NONE"`)
  - `affine.py`: `shift`, `affine_map`, `compose`, `canonical`, `apply`, `invert`, `closure`
  - `difference.py`: `to_differences`, `from_differences`, `is_keystream_delta_valid`, `prime_factors_mult`, `mobius`, `liouville`, `carmichael_lambda`, `sum_divisors`, `count_divisors`, `omega_distinct`, `omega_total`, `generate_sequence`, `sequence_fingerprint`
  - `lagcoinc.py`: `coincidence_by_lag_numpy`, `coincidence_by_lag_pure`, `coincidence_by_lag`, `mean_columnar_ioc`, `passes_sinkov_columnar_ioc_gate`
  - `lexicon.py`: `get_sacred_canonical_words`, `load_corpus_vocabulary`, `generate_philosophical_phrases`, `load_reference_text_vocabulary`, `load_wordlist_vocabulary`, `get_master_dictionary`, `get_master_dictionary_set`, `get_extended_dictionary`, `get_extended_dictionary_set`, `word_to_rune_indices`, `word_to_prime_mod29`, `dedupe_words_by_runes`, `generate_cyclic_rotations`, `generate_all_key_variants`
  - `telemetry.py`: `PhaseStatus`, `PhaseEvent`, `CalcStepEvent`, `CandidateEvent`, `CandidateUpdateEvent`, `TelemetryEmitter`
- **Algebraic, Spectral & Beam Solvers**:
  - `hill29.py`: `f29_rref`, `F29Ext2`, `F29Ext3`, `projective_rows_f29`, `f29_matrix_det_inv`, `sweep_hill_ciphertext_only`, `solve_hill_known_plaintext`, `linear_complexity_profile_f29`
  - `spectral_sbox.py`: `generate_affine_inverse_maps`, `generate_power_affine_maps`, `generate_mobius_bijections`, `mattson_solomon_f29`, `profile_z29_bijection`, `compute_ddt_z29`, `compute_lat_f29`, `analyze_permutation_s29`, `sweep_nonlinear_z29`
  - `spectral_masc.py`: `SparseNgramLM`, `GeneralizedSkipKneserNeyLM`, `spectral_vc_partition`, `build_high_order_z29_lm`, `build_glm_z29_lm`, `sinkhorn_knopp_log`, `hungarian_linear_assignment`, `project_affinity_bijection`, `solve_masc_beam_search`, `azdecrypt_structural_diagnostics`, `solve_hafer_ambiguous_shift`
  - `skip_beam.py`: `FstRule`, `simulate_anti_repeat_cipher`, `decode_skip_aware_beam`, `unified_fst_sweep`, `plant_and_recover_benchmark`
  - `transposition_2d.py`: `period_p_repeating_bigram_scan`, `lag_repulsion_and_bigram_ic_scan`, `sweep_2d_routes_z29`, `multichannel_dft_periodogram`, `lag_mutual_information`, `recurrence_radon_projection`
  - `falsify.py`: `playfair_parity_test`, `absent_symbol_depletion_test`, `quasigroup_doublet_slot_test`, `simulate_chaocipher29`, `decrypt_chaocipher29`, `simulate_isotopic_quasigroup`, `decrypt_isotopic_quasigroup`, `compare_dynamic_fingerprints`, `run_free_falsification_suite`
  - `isomorph.py`: `canonical_pattern`, `isomorph_scan`, `drag_crib_fuzzy`
  - `depth_align.py`: `build_english_diff_llr_table`, `align_depth_pair`, `scan_multi_page_depth`
  - `quagmire_gromark.py`: `build_mixed_alphabet`, `quagmire_encrypt`, `quagmire_decrypt`, `gromark_expand_keystream`, `gromark_encrypt`, `gromark_decrypt`, `solve_quagmire_z29`, `solve_gromark_z29`
  - `prng_sweep.py`: `gen_mt19937_py`, `gen_glibc_lcg`, `gen_glibc_random_type3`, `gen_java_random`, `gen_rc4_bytes`, `build_cicada_seed_bank`, `sweep_prng_hypotheses`, `annihilation_scan`
  - `homophonic.py`: `em_hmm_signal_test`, `homophonic_gibbs_solve`
  - `exact_cpsat.py` *(optional extra `.[exact]` / `ortools`)*: `OptionalDependencyError`, `is_cpsat_available`, `solve_exact_cpsat`
  - `book_xor.py`: `BookIndex`, `AnchorWordLattice`, `multi_stream_combine`, `xor_depth_crib_drag`, `shake_xof_keystream`
  - `lattice29.py`: `lll_reduce_exact`, `babai_nearest_plane`, `coppersmith_univariate_small_roots`, `gematria_subset_sum`, `find_gematria_linear_relations`, `detect_truncated_lcg_mod29`
  - `segmentation.py`: `segment_latin_viterbi`, `segment_runes_viterbi`
  - `hash_hunt.py`: `generate_normalization_lattice`, `check_candidate_bytes`, `scan_local_text`, `scan_local_file`
  - `keymap.py`: `map_mod`, `map_reject`, `map_base29`, `screen`, `screen_byte_source`
- **Statistical Rigor, Cryptography & Steganalysis**:
  - `unicity.py`: `DEFAULT_LANGUAGE_ENTROPY_BITS`, `redundancy`, `unicity_distance`, `max_periodic_key_length`, `max_unconstrained_periodic_key_length`, `estimate_keyspace_entropy_bits`, `classify_unicity`, `identifiability_report`
  - `sprt.py`: `bigram_llr_table`, `sprt`
  - `eprocess.py`: `BettingMCResult`, `betainc`, `binomial_mixture_wealth`, `sequential_mc_betting`, `anytime_besag_clifford_pvalue`, `ulr_besag_clifford_evalue`, `besag_clifford_e_process`, `fit_gpd_exceedances`, `gpd_tail_pvalue`
  - `nist_f29.py`: `igamc`, `norm_ppf`, `exact_binomial_pvalue`, `exact_double_rune_suppression_pvalue`, `nist_binary_overlay_suite`, `f29_matrix_rank_exact_binomial`, `f29_spectral_blue_noise_test`, `second_level_uniformity_suite`, `voynich_positional_entropy_diagnostics`
  - `oracle_eval.py`: `canonical_punctuation_normalize`, `build_futhorc_2rune_english_set`, `conditional_word_length_prefilter`, `evaluate_multiregister_oracle`, `transcription_uncertainty_score`, `calibrated_control_gap`, `split_half_table_generalization_gap`
  - `fingerprint.py`: `doublet_rate`, `doublet_z`, `ioc_n`, `diff_hist`, `fingerprint`, `simulate`, `boundary_preserving_word_shuffle`, `compare_fingerprints`
  - `layout.py`: `LayoutStream`, `MIResult`, `get_page_corpus_path`, `extract_layout_stream`, `compute_discrete_mutual_information`, `estimate_mutual_information`, `analyze_all_features`, `calibrate_solved_pages`
  - `entropy.py`: `detect_alphabet_size`, `shannon_entropy`, `miller_madow_entropy`, `chao_shen_entropy`, `normalized_entropy`, `sliding_window_entropy_naive`, `sliding_window_entropy`, `is_high_entropy`, `index_of_coincidence`, `extract_signal_features`
- **Bounded Opt-In P3 Cryptanalysis**:
  - `algebraic.py`: `HARD_MAX_DEGREE`, `HARD_MAX_MONOMIALS`, `HARD_MAX_TIMEOUT`, `parse_algebraic_input`, `build_macaulay_matrix_f29`, `export_ideal_sage`, `solve_xl_f29`
  - `rsa_audit.py`: `HARD_MAX_STEPS`, `HARD_MAX_KEYS`, `HARD_MAX_MODULUS_BITS`, `parse_rsa_audit_input`, `wiener_attack`, `fermat_factor`, `pollard_rho_brent`, `pollard_p_minus_1`, `batch_gcd`, `audit_rsa_keys`
  - `ecc_stream.py`: `DEFAULT_ECC_PRIME`, `HARD_MAX_STEPS`, `HARD_MAX_PRIME_BITS`, `is_probable_prime_bpsw`, `tonelli_shanks`, `EllipticCurveFp`, `miller_weil_pairing`, `check_mov_embedding_degree`, `sweep_ecc_keystreams`
  - `container.py`: `shannon_entropy_bytes`, `walk_jpeg`, `walk_png`, `walk_gif`, `walk_zip`, `walk_pdf`, `scan_polyglot_signatures`, `inspect_container_bytes`, `inspect_container_file`, `extract_lossless_pixels`, `lsb_plane_autocorrelation`, `pov_chi_squared_test`
  - `provenance.py`: `inspect_jpeg_structure`, `provenance_gate`
  - `stego_dct.py` (`stego_dct_native.c`): `UnsupportedJpegModeError`, `encode_minimal_baseline_jpeg`, `extract_jpeg_dct_coeffs_pure_python`, `extract_jpeg_dct_coeffs`, `embed_outguess02_simulated`, `fridrich_outguess02_blockiness`, `jpeg_pov_chi2_jsteg`, `jpeg_f5_shrinkage_test`, `extract_text_stego_channels`, `detect_incompatible_jpeg_blocks`
  - `opsec.py`: `inspect_pgp_text`, `verify_cicada_message`, `inspect_file_headers`
  - `zimmermann.py`: `crc24`, `dearmor`, `parse_keys`, `parse_signature`, `parse_cleartext`, `verify_cleartext`, `verify_detached`
- **Hardware Acceleration**:
  - `metal_accel.py` (`metal_engine.m`): `compile_metal_dylib`, `is_metal_available`, `get_metal_device_info`, `metal_score_keys_batch`, `metal_sweep_2words`, `metal_sweep_3words`, `metal_surrogate_shuffles`, `benchmark_metal_throughput`, `metal_scan_running_key`
  - `ane_engine.py`: `is_ane_available`, `get_ane_device_info`, `compute_ane_embeddings`, `score_candidate_naturalness_neural`, `load_alice_bijective_model`, `predict_alice_affinity`
  - `native_accel.py` (`native_engine.c`): `compile_native_dylib`, `is_native_available`, `native_rk_scan_z29`, `native_sliding_entropy_bytes`, `native_sliding_entropy_text`, `native_score_z29_batch`, `native_score_trigram_batch`, `native_masc_sa_kernel`
  - `rust_accel.py` (`../trithemius_rs/`): `get_rust_status`, `is_rust_available`, `train_rust_ngram_lm`, `rust_score_with_abort`, `rust_solve_masc_beam`, `rust_decode_skip_beam`, `rust_viterbi_f_skip`, `rust_viterbi_f_skip_topk`, `rust_f29_rref`, `rust_f29_batch_rank`

## Invariants
- **Canonical 29-Rune Alphabet ($\text{GF}(29)$)**: `agrippa.RUNE_TABLE` is the single source of truth mapping Futhorc runes to indices `0..28` and primes `2..109`. Keys must be converted to rune shift indices (`_key_to_shifts`, `text_to_rune_indices`) before periodic indexing or rotation—never slice or cyclically rotate Latin key strings, which splits digraphs (`TH`, `ING`, `EO`, `OE`, `AE`, `IA`, `IO`, `EA`).
- **Orthography Separation**: `agrippa.decode_runes` always emits the canonical transliteration (`ᛡ` $\to$ `IA`). `agrippa.to_wiki_reading` and `al_kindi._wiki_reading` apply `FUTHORC_VARIANT_MAP` strictly at the presentation and statistical-scoring layers, never in the cipher/index layer.
- **Pure-Python / NumPy Fallback**: All hardware-accelerated paths (`metal_accel.py`, `native_accel.py`, `rust_accel.py`, `ane_engine.py`, `stego_dct_native.c`) must degrade cleanly to pure-Python or NumPy implementations when disabled via `TRITHEMIUS_NO_METAL`, `TRITHEMIUS_NO_NATIVE`, `TRITHEMIUS_NO_RUST`, or when `.dylib`/CoreML/ONNX backends are unavailable.
- **Native Engine Thread Safety & ABI**: `native_engine.c` maintains zero mutable global/static state for safe concurrent `ctypes.CDLL` invocation, and `metal_accel.py` / `native_accel.py` validate `*_engine_abi_version()` on load.
- **RFC 4880 Constant-Time Verification**: `zimmermann.py` verifies v4 RSA PKCS#1 v1.5 signatures using full-block reconstruction and `hmac.compare_digest`, rejects non-v4 or non-RSA packets, and flags SHA-1 signatures with `weak_hash=True`.

## Side Effects
- **Corpus & Lexicon Disk Reads**: `al_kindi.py`, `lexicon.py`, `layout.py`, `segmentation.py`, `solved_pages.py`, and `running_key.py` read local files from `corpus/` or caller-supplied paths (no network requests).
- **Optional SQLite Ledger Persistence**: `taxonomy.py`, `running_key.py`, `layout.py`, and `lexicon.py` optionally invoke `agents.ledger` helpers when present (gated by `defer_ledger_writes` or explicit logging calls).
- **On-Demand Native Compilation & `ctypes.CDLL` Loading**: `native_accel.py`, `metal_accel.py`, and `stego_dct.py` invoke `clang` via `subprocess.run` to compile `native_engine.c`, `metal_engine.m`, and `stego_dct_native.c` into `.dylib` files in `ciphers/` atomically via temporary file + `os.replace` when missing or stale, unless disabled by `TRITHEMIUS_NO_NATIVE` / `TRITHEMIUS_NO_METAL`.
- **Environment Variable Controls**: Behavior is modulated by `TRITHEMIUS_NO_METAL`, `TRITHEMIUS_NO_NATIVE`, `TRITHEMIUS_NO_RUST`, `TRITHEMIUS_LEGACY_CHI2` (`al_kindi.py`), and `TOKENIZERS_PARALLELISM` (`ane_engine.py`).
- **Offline Neural Model Loading**: `ane_engine.py` loads pre-cached local ONNX/CoreML models (`TOKENIZERS_PARALLELISM=false`) with zero network calls.

## Verification
- Run: `./venv/bin/python -m pytest`
