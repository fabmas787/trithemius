# trithemius_rs

## Overview
Rust `cdylib` PyO3 extension crate (`maturin` build backend, `abi3-py310` ABI, `pyo3`, `rustc-hash`, `rayon`) providing accelerated GF(29) N-gram language modeling and cryptanalytic decoders for the Trithemius workstation.

## Subdirectories & Boundaries
- `src`: [src/README.md](./src/README.md) - PyO3 ABI v2 module entrypoint (`trithemius_rs`), `RustNgramLM` (`score_with_abort`), MASC beam search (`rust_solve_masc_beam_search`), skip-aware beam decoder (`rust_decode_skip_aware_beam`), generalized Viterbi F-skip decoder (`rust_viterbi_f_skip_decode`, `rust_viterbi_f_skip_decode_topk`), and GF(29) linear algebra (`rust_f29_rref`, `rust_f29_batch_rank`).
