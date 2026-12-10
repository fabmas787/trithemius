# trithemius_rs/src

## Overview
Native Rust implementation of the `trithemius_rs` PyO3 extension module, providing GF(29) (*Gematria Primus*) language-model scoring and cryptanalytic beam/Viterbi decoders for the Trithemius workstation.

## Interface
- `lib.rs` (`#[pymodule] fn trithemius_rs`): Exposes `abi_version() -> u32` (returns `2`), `RustNgramLM`, `rust_solve_masc_beam_search`, `rust_decode_skip_aware_beam`, `rust_viterbi_f_skip_decode`, `rust_viterbi_f_skip_decode_topk`, `rust_f29_rref`, and `rust_f29_batch_rank` to Python.
- `f29_rref.rs`: Dense `u8` GF(29) RREF (`rust_f29_rref` with deadline/cancel polling) and Rayon-parallel batch rank (`rust_f29_batch_rank`).
- `ngram_lm.rs` (`#[pyclass] pub struct RustNgramLM`): Packed base-29 Stupid Backoff N-gram language model (`order` 2–6, `0 < alpha <= 1`) with `train`, `step_logp`, `score_sequence`, `score_with_abort`, and `score_batch_par`.
- `masc_beam.rs` (`rust_solve_masc_beam_search`): Monoalphabetic substitution cipher (MASC) beam search over `u32` assignment bitmasks with 2-opt local refinement (`eval_2opt_score`) and optional `RustNgramLM` rescoring, returning `(cancelled, Vec<(Vec<u8>, Vec<(u8, u8)>, f64)>)`.
- `skip_beam.rs` (`rust_decode_skip_aware_beam`): Skip-aware beam decoder supporting 3 decryption modes (`mode_code` 0/1/2), periodic or non-periodic keystreams, optional strict rejection checks, and unigram/bigram/trigram scoring, returning `(decoded, skips, total_skips, norm_score, cancelled)`.
- `viterbi_fskip.rs`: Legacy `rust_viterbi_f_skip_decode` and generalized `rust_viterbi_f_skip_decode_topk` (`trigger_mask`, `allow_reset`, `allow_double_advance`, `top_k <= 32`, `cancel_event`, 256 MB memory guard).

## Invariants
- All modules operate over modulus `M = 29`; input rune and key-shift indices are normalized via `% 29`.
- `RustNgramLM::train` requires `base_unigram_logp.len() == 29` and positive finite `alpha` (raising `PyValueError` otherwise), clamps `order` to `2..=6` so packed base-29 keys fit in `u32` (`29^6 = 594,823,321 < 2^32`), and prunes order `>= 5` (`k >= 4`) tables exceeding `250,000` entries to counts `>= 2`.
- `rust_solve_masc_beam_search` requires `u_logp.len() == 29`, `b_logp.len() == 841`, unique symbols in `sym_order`, and full symbol coverage of `seq` in `sym_order` (raising `PyValueError` otherwise). Returns `(false, [])` when `seq.len() < 6`, `sym_order` is empty or `> 29`, or `beam_width == 0`.
- `rust_decode_skip_aware_beam` requires `mode_code` in `0..=2`, `max_skip <= u16::MAX`, `u_tbl.len() == 29`, `b_tbl.len() == 841`, and optional `t_tbl.len() == 24389` (raising `PyValueError` otherwise).
- `rust_viterbi_f_skip_decode` requires `u_tbl.len() == 29` and `b_tbl.len() == 841` (raising `PyValueError` otherwise), and restricts skip transitions (`SKIP_BIT = 1 << 31`) to cipher index `0`.

## Side Effects
- Releases the Python GIL (`py.allow_threads`) during training, batch scoring, beam expansion/2-opt refinement, and Viterbi dynamic programming.
- Dispatches parallel work onto the global Rayon thread pool in `RustNgramLM::score_batch_par` and `rust_solve_masc_beam_search` (when `beam.len() >= 64`).
- Invokes Python `cancel_event.is_set()` with the GIL held in `rust_solve_masc_beam_search` and `rust_decode_skip_aware_beam` when `cancel_event` is supplied.
- Performs no disk I/O, network I/O, or persistent state mutations.

## Verification
- Run: `cargo test --manifest-path trithemius_rs/Cargo.toml`
- Run: `./venv/bin/python -m pytest`
