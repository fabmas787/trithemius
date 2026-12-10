"""
Tier-2C Rust Hot-Path Interface (PyO3/maturin extension `trithemius_rs`).
Pure ciphers/ module (zero imports from agents/ or workstation/).

Provides GIL-free, rayon-parallelized native kernels for packed-u32 N-gram
language modeling, MASC beam search + 2-opt polish, skip-aware FST beam
decoding, exact F-skip / trigger-mask list-Viterbi decoding, and GF(29)
linear algebra (RREF and batch rank), with transparent pure-Python fallbacks
when TRITHEMIUS_NO_RUST=1 or the extension is unavailable.
"""

from __future__ import annotations

import logging
import os
import threading
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

logger = logging.getLogger("rust_accel")
if not any(isinstance(h, logging.NullHandler) for h in logger.handlers):
    logger.addHandler(logging.NullHandler())

M = 29
_EXPECTED_RUST_ABI = 2

_MOD: Optional[Any] = None
_LOAD_ATTEMPTED = False
_LOAD_LOCK = threading.Lock()
_LAST_STATUS = "uninitialized"
_FLAT_TRIGRAM_CACHE: Optional[Tuple[Any, List[float]]] = None
_CACHE_LOCK = threading.Lock()


def _is_disabled() -> bool:
    return os.environ.get("TRITHEMIUS_NO_RUST", "") in ("1", "true", "TRUE")


def _load_rust_mod() -> Optional[Any]:
    """Lazily import `trithemius_rs` and verify its ABI version."""
    global _MOD, _LOAD_ATTEMPTED, _LAST_STATUS
    if _is_disabled():
        _LAST_STATUS = "disabled (TRITHEMIUS_NO_RUST=1)"
        return None
    if _MOD is not None:
        return _MOD
    if _LOAD_ATTEMPTED:
        return None

    with _LOAD_LOCK:
        if _MOD is not None:
            return _MOD
        if _LOAD_ATTEMPTED:
            return None
        try:
            import trithemius_rs  # type: ignore[import-not-found]

            abi_fn = getattr(trithemius_rs, "abi_version", None)
            if abi_fn is None or int(abi_fn()) != _EXPECTED_RUST_ABI:
                logger.debug("trithemius_rs ABI mismatch; falling back to Python")
                _LAST_STATUS = "abi_mismatch (python fallback)"
                _LOAD_ATTEMPTED = True
                return None
            _MOD = trithemius_rs
            _LAST_STATUS = f"active (ABI v{_EXPECTED_RUST_ABI})"
            return _MOD
        except Exception as exc:
            logger.debug(f"trithemius_rs unavailable: {exc}")
            _LAST_STATUS = "unavailable (python fallback)"
            _LOAD_ATTEMPTED = True
            return None


def is_rust_available() -> bool:
    """Return True if trithemius_rs is loaded, enabled, and ABI-compatible."""
    return _load_rust_mod() is not None


def get_rust_status() -> str:
    """Return human-readable status string for trithemius_rs acceleration."""
    _load_rust_mod()
    return _LAST_STATUS


def _flatten_u(u_tbl: Sequence[float]) -> List[float]:
    return [float(x) for x in u_tbl]


def _flatten_b(b_tbl: Sequence[Sequence[float]]) -> List[float]:
    out: List[float] = []
    for row in b_tbl:
        out.extend(float(x) for x in row)
    return out


def _flatten_t(t_tbl: Any) -> Optional[List[float]]:
    global _FLAT_TRIGRAM_CACHE
    if t_tbl is None:
        return None
    cacheable = isinstance(t_tbl, tuple) or (
        hasattr(t_tbl, "flags") and not getattr(t_tbl.flags, "writeable", True)
    )
    if cacheable:
        with _CACHE_LOCK:
            if _FLAT_TRIGRAM_CACHE is not None and _FLAT_TRIGRAM_CACHE[0] is t_tbl:
                return _FLAT_TRIGRAM_CACHE[1]
    if hasattr(t_tbl, "ravel") and hasattr(t_tbl, "tolist"):
        flat = [float(x) for x in t_tbl.ravel().tolist()]
    elif hasattr(t_tbl, "tolist"):
        flat = [float(x) for row in t_tbl.tolist() for col in row for x in col]
    else:
        flat = [float(x) for row in t_tbl for col in row for x in col]
    if cacheable:
        with _CACHE_LOCK:
            _FLAT_TRIGRAM_CACHE = (t_tbl, flat)
    return flat


def train_rust_ngram_lm(
    weighted_seqs: Sequence[Tuple[Sequence[int], int]],
    order: int,
    alpha: float,
    base_unigram_logp: Sequence[float],
) -> Optional[Any]:
    """Train a packed u32 RustNgramLM instance, or return None if unavailable."""
    mod = _load_rust_mod()
    if mod is None:
        return None
    try:
        seqs_u8 = [([int(x) % M for x in seq], max(0, int(w))) for seq, w in weighted_seqs]
        base_u = _flatten_u(base_unigram_logp)
        return mod.RustNgramLM.train(seqs_u8, int(order), float(alpha), base_u)
    except Exception as exc:
        logger.debug(f"train_rust_ngram_lm fallback: {exc}")
        return None


def rust_score_with_abort(
    rust_lm: Any,
    indices: Sequence[int],
    best_score: float,
) -> Optional[Tuple[bool, Optional[float]]]:
    """
    Call RustNgramLM.score_with_abort via capability probing.
    Returns (supported_and_completed, score_or_none_if_aborted), or None if unavailable.
    """
    if _is_disabled() or rust_lm is None:
        return None
    fn = getattr(rust_lm, "score_with_abort", None)
    if fn is None:
        return None
    try:
        idx_u8 = [int(x) % M for x in indices]
        val = fn(idx_u8, float(best_score))
        return True, (float(val) if val is not None else None)
    except Exception as exc:
        logger.debug(f"rust_score_with_abort fallback: {exc}")
        return None


def rust_solve_masc_beam(
    seq: Sequence[int],
    sym_order: Sequence[int],
    c_vowels: Iterable[int],
    u_logp: Sequence[float],
    b_logp: Sequence[Sequence[float]],
    beam_width: int,
    early_abort: bool,
    rust_lm: Optional[Any] = None,
    cancel_event: Any = None,
) -> Optional[Tuple[bool, List[Tuple[List[int], Dict[int, int], float]]]]:
    """Run Rust MASC beam search + 2-opt polish + LM rescoring."""
    mod = _load_rust_mod()
    if mod is None:
        return None
    try:
        c_vowels_mask = 0
        for v in c_vowels:
            c_vowels_mask |= 1 << (int(v) % M)
        seq_u8 = [int(x) % M for x in seq]
        sym_u8 = [int(x) % M for x in sym_order]
        u_flat = _flatten_u(u_logp)
        b_flat = _flatten_b(b_logp)
        lm_arg = rust_lm if (rust_lm is not None and isinstance(rust_lm, mod.RustNgramLM)) else None
        cancelled, raw_cands = mod.rust_solve_masc_beam_search(
            seq_u8,
            sym_u8,
            c_vowels_mask,
            u_flat,
            b_flat,
            int(beam_width),
            bool(early_abort),
            lm_arg,
            cancel_event,
        )
        cands: List[Tuple[List[int], Dict[int, int], float]] = []
        for dec_u8, pairs, lm_sc in raw_cands:
            cands.append((list(dec_u8), {int(c): int(p) for c, p in pairs}, float(lm_sc)))
        return bool(cancelled), cands
    except Exception as exc:
        logger.debug(f"rust_solve_masc_beam fallback: {exc}")
        return None


def rust_decode_skip_beam(
    cipher: Sequence[int],
    keystream: Sequence[int],
    beam_width: int,
    max_skip: int,
    skip_penalty: float,
    lm_order: int,
    mode: str,
    skip_model: str,
    periodic: bool,
    u_tbl: Sequence[float],
    b_tbl: Sequence[Sequence[float]],
    t_tbl: Any = None,
    cancel_event: Any = None,
) -> Optional[Tuple[List[int], List[int], int, float, bool]]:
    """Run Rust skip-aware beam / Viterbi decoder."""
    mod = _load_rust_mod()
    if mod is None:
        return None
    mode_map = {"sub": 0, "add": 1, "beaufort": 2}
    if mode not in mode_map:
        return None
    if skip_model not in ("strict_rejection", "unconstrained"):
        return None
    try:
        c_u8 = [int(x) % M for x in cipher]
        k_u8 = [int(x) % M for x in keystream]
        u_flat = _flatten_u(u_tbl)
        b_flat = _flatten_b(b_tbl)
        t_flat = _flatten_t(t_tbl) if lm_order >= 3 else None
        dec, skips, total_skips, norm_sc, cancelled = mod.rust_decode_skip_aware_beam(
            c_u8,
            k_u8,
            int(beam_width),
            int(max_skip),
            float(skip_penalty),
            int(lm_order),
            mode_map[mode],
            skip_model == "strict_rejection",
            bool(periodic),
            u_flat,
            b_flat,
            t_flat,
            cancel_event,
        )
        return list(dec), list(skips), int(total_skips), float(norm_sc), bool(cancelled)
    except Exception as exc:
        logger.debug(f"rust_decode_skip_beam fallback: {exc}")
        return None


def rust_viterbi_f_skip(
    indices: Sequence[int],
    key_shifts: Sequence[int],
    u_tbl: Sequence[float],
    b_tbl: Sequence[Sequence[float]],
) -> Optional[Tuple[List[int], Set[int], float]]:
    """Run Rust exact O(n * p) F-skip Viterbi decoder."""
    mod = _load_rust_mod()
    if mod is None:
        return None
    try:
        idx_u8 = [int(x) % M for x in indices]
        ks_u8 = [int(x) % M for x in key_shifts]
        u_flat = _flatten_u(u_tbl)
        b_flat = _flatten_b(b_tbl)
        dec, skips, best_sc = mod.rust_viterbi_f_skip_decode(idx_u8, ks_u8, u_flat, b_flat)
        return list(dec), set(int(s) for s in skips), float(best_sc)
    except Exception as exc:
        logger.debug(f"rust_viterbi_f_skip fallback: {exc}")
        return None


def rust_viterbi_f_skip_topk(
    indices: Sequence[int],
    key_shifts: Sequence[int],
    u_tbl: Sequence[float],
    b_tbl: Sequence[Sequence[float]],
    trigger_mask: int = 1,
    allow_reset: bool = False,
    allow_double_advance: bool = False,
    top_k: int = 1,
    cancel_event: Any = None,
) -> Optional[Tuple[List[Tuple[List[int], Set[int], float]], bool]]:
    """Run Rust generalized trigger-mask list-Viterbi decoder with cancellation."""
    mod = _load_rust_mod()
    if mod is None:
        return None
    fn = getattr(mod, "rust_viterbi_f_skip_decode_topk", None)
    if fn is None:
        return None
    try:
        idx_u8 = [int(x) % M for x in indices]
        ks_u8 = [int(x) % M for x in key_shifts]
        u_flat = _flatten_u(u_tbl)
        b_flat = _flatten_b(b_tbl)
        raw_paths, cancelled = fn(
            idx_u8,
            ks_u8,
            u_flat,
            b_flat,
            int(trigger_mask) & 0xFFFFFFFF,
            bool(allow_reset),
            bool(allow_double_advance),
            int(top_k),
            cancel_event,
        )
        paths = [(list(dec), set(int(s) for s in ints), float(sc)) for dec, ints, sc in raw_paths]
        return paths, bool(cancelled)
    except Exception as exc:
        logger.debug(f"rust_viterbi_f_skip_topk fallback: {exc}")
        return None


def rust_f29_rref(
    rows: Sequence[Sequence[int]],
    cancel_event: Any = None,
    timeout_ms: Optional[int] = None,
) -> Optional[Tuple[List[List[int]], int]]:
    """Run Rust dense GF(29) RREF solver if available."""
    mod = _load_rust_mod()
    if mod is None:
        return None
    fn = getattr(mod, "rust_f29_rref", None)
    if fn is None:
        return None
    try:
        rows_u8 = [[int(x) % M for x in r] for r in rows]
        rref_rows, rank = fn(rows_u8, cancel_event, timeout_ms)
        return [list(r) for r in rref_rows], int(rank)
    except (InterruptedError, TimeoutError):
        raise
    except Exception as exc:
        logger.debug(f"rust_f29_rref fallback: {exc}")
        return None


def rust_f29_batch_rank(matrices: Sequence[Sequence[Sequence[int]]]) -> Optional[List[int]]:
    """Run Rust batch GF(29) matrix rank computation if available."""
    mod = _load_rust_mod()
    if mod is None:
        return None
    fn = getattr(mod, "rust_f29_batch_rank", None)
    if fn is None:
        return None
    try:
        mats_u8 = [[[int(x) % M for x in r] for r in m] for m in matrices]
        return [int(rk) for rk in fn(mats_u8)]
    except Exception as exc:
        logger.debug(f"rust_f29_batch_rank fallback: {exc}")
        return None
