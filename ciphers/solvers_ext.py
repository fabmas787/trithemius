"""
Extended Cryptanalysis Solvers (P2-A.4 & P2-B.2 - P2-B.5).

Provides NumPy- and C99-accelerated solvers for:
1. Selective Fehu-skip (ᚠ == 0) exact O(n * #Fehu) DP over running-key streams.
2. Vectorized Plaintext-Autokey and Ciphertext-Autokey sweeps in GF(29).
3. Columnar transposition (exhaustive w=2..7, keyword w=8..12), Rail-Fence,
   and global/block/word-segment reversal sweeps.
4. Keyword-derived and simulated-annealing Monoalphabetic Substitution (MASC) in GF(29).
5. Trithemius progressive shifts (per-rune and per-block) and Word-Reset / Word-Step
   sweeps on word boundaries in Vigenère and Beaufort.
"""

from __future__ import annotations

import itertools
import math
import sys
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

try:
    import numpy as np
except ImportError:
    np = None  # type: ignore[assignment]

from ciphers.agrippa import decode_runes, index_to_rune
from ciphers.lexicon import word_to_rune_indices
from ciphers.native_accel import (
    is_native_available,
    native_masc_sa_kernel,
    native_score_z29_batch,
)

M = 29


def _require_numpy(fn_name: str) -> Any:
    """Return numpy module or raise a clear ImportError when numpy is unavailable."""
    if np is None:
        raise ImportError(f"numpy is required for {fn_name}")
    return np


def _is_cancelled(cancel_event: Any) -> bool:
    """Return True if a threading/multiprocessing cancel event has been signaled."""
    return cancel_event is not None and cancel_event.is_set()


def _get_logp_arrays(
    unigram_logp: Optional[Sequence[float]] = None,
    bigram_logp: Optional[Any] = None,
    trigram_logp: Optional[Any] = None,
) -> Tuple[np.ndarray, np.ndarray, Optional[np.ndarray]]:
    """Normalize unigram (29,), bigram (29, 29), and optional trigram (29, 29, 29) tables."""
    _require_numpy("_get_logp_arrays")
    tax_mod = sys.modules.get("ciphers.taxonomy")
    if tax_mod is None and (unigram_logp is None or bigram_logp is None):
        try:
            import ciphers.taxonomy as tax_mod
        except ImportError:
            tax_mod = None
    if unigram_logp is None and tax_mod is not None:
        unigram_logp = getattr(tax_mod, "RUNIC_UNIGRAM_LOGP", None)
    if bigram_logp is None and tax_mod is not None:
        bigram_logp = getattr(tax_mod, "RUNIC_BIGRAM_LOGP", None)

    uniform_lp = -math.log(M)
    if unigram_logp is None:
        u_arr = np.full(M, uniform_lp, dtype=np.float64)
    else:
        u_arr = np.asarray(unigram_logp, dtype=np.float64).reshape(M)

    if bigram_logp is None:
        b_arr = np.full((M, M), uniform_lp, dtype=np.float64)
    else:
        b_arr = np.asarray(bigram_logp, dtype=np.float64).reshape(M, M)

    t_arr: Optional[np.ndarray] = None
    if trigram_logp is not None:
        t_arr = np.asarray(trigram_logp, dtype=np.float64).reshape(M, M, M)

    return u_arr, b_arr, t_arr


def _batch_score_z29(
    candidates_np: np.ndarray,
    unigram_arr: np.ndarray,
    bigram_arr: np.ndarray,
) -> np.ndarray:
    """Score a (B, N) uint8 matrix using C99 native_score_z29_batch with NumPy fallback."""
    if candidates_np.size == 0:
        return np.empty(0, dtype=np.float64)
    if candidates_np.ndim == 1:
        candidates_np = candidates_np[np.newaxis, :]

    b_count, seq_len = candidates_np.shape
    if seq_len == 0:
        return np.full(b_count, -999.0, dtype=np.float64)

    c_u8 = np.ascontiguousarray(candidates_np, dtype=np.uint8)
    native_res = native_score_z29_batch(
        c_u8,
        seq_len,
        b_count,
        unigram_arr,
        bigram_arr.ravel(),
    )
    if native_res is not None:
        return np.asarray(native_res, dtype=np.float64)

    u_mean = unigram_arr[c_u8].mean(axis=1)
    if seq_len == 1:
        return u_mean
    b_mean = bigram_arr[c_u8[:, :-1], c_u8[:, 1:]].mean(axis=1)
    return 0.3 * u_mean + 0.7 * b_mean


def _shifts_to_latin(shifts: Sequence[int]) -> str:
    """Convert Z29 shifts to uppercase Latin transliteration."""
    if not shifts:
        return ""
    runes = "".join(index_to_rune(int(s) % M) for s in shifts)
    return decode_runes(runes, preserve_punctuation=False)


def _dedup_word_shifts(words: Sequence[str], min_len: int = 1, max_len: int = 24) -> List[Tuple[str, List[int]]]:
    """Convert words to unique Z29 shift tuples while preserving first-seen word label."""
    seen: set[Tuple[int, ...]] = set()
    out: List[Tuple[str, List[int]]] = []
    for w in words:
        if not w:
            continue
        shifts = word_to_rune_indices(w)
        if min_len <= len(shifts) <= max_len:
            t = tuple(shifts)
            if t not in seen:
                seen.add(t)
                out.append((str(w), shifts))
    return out


def _decrypt_scalar(c: int, k: int, mode: str) -> int:
    """Decrypt single Z29 symbol under sub, add, or beaufort."""
    if mode == "sub":
        return (c - k) % M
    if mode == "add":
        return (c + k) % M
    if mode == "beaufort":
        return (k - c) % M
    raise ValueError(f"Unsupported mode: {mode!r}")


def _decrypt_matrix(c_arr: np.ndarray, k_mat: np.ndarray, mode: str) -> np.ndarray:
    """Vectorized Z29 decryption for ciphertext (N,) or (B, N) against key matrix (B, N)."""
    if mode == "sub":
        return ((c_arr - k_mat) % M).astype(np.uint8)
    if mode == "add":
        return ((c_arr + k_mat) % M).astype(np.uint8)
    if mode == "beaufort":
        return ((k_mat - c_arr) % M).astype(np.uint8)
    raise ValueError(f"Unsupported mode: {mode!r}")


# =============================================================================
# 1. Selective Fehu-Skip (O(n * #Fehu) DP) over Deterministic Streams
# =============================================================================

def _dp_stream_selective_fskip(
    c_list: List[int],
    stream: Sequence[int],
    offset: int,
    mode: str,
    u_arr: np.ndarray,
    b_arr: np.ndarray,
) -> Tuple[List[int], List[int], float]:
    """Exact O(n * #Fehu) DP over (skip_count, prev_was_skip) for a single stream offset."""
    n = len(c_list)
    if n == 0:
        return [], [], -999.0

    # State key: (s, prev_was_skip) -> (best_score, prev_p, back_key)
    # prev_was_skip is True iff c_{i-1} == 0 and it was passed through as 0 without advancing stream.
    states: Dict[Tuple[int, bool], Tuple[float, int]] = {}
    back: List[Dict[Tuple[int, bool], Tuple[bool, Optional[Tuple[int, bool]]]]] = [{} for _ in range(n)]

    c0 = c_list[0]
    k0 = int(stream[offset]) % M
    if c0 != 0:
        p0 = _decrypt_scalar(c0, k0, mode)
        states[(0, False)] = (0.4 * float(u_arr[p0]), p0)
        back[0][(0, False)] = (False, None)
    else:
        states[(1, True)] = (0.4 * float(u_arr[0]), 0)
        back[0][(1, True)] = (True, None)
        p0_ns = _decrypt_scalar(0, k0, mode)
        states[(0, False)] = (0.4 * float(u_arr[p0_ns]), p0_ns)
        back[0][(0, False)] = (False, None)

    for i in range(1, n):
        ci = c_list[i]
        nxt: Dict[Tuple[int, bool], Tuple[float, int]] = {}
        nxt_back: Dict[Tuple[int, bool], Tuple[bool, Optional[Tuple[int, bool]]]] = {}
        for st_prev, (sc, prev_p) in states.items():
            s_prev, _ = st_prev
            k_pos = offset + i - s_prev
            if k_pos >= len(stream):
                continue
            ki = int(stream[k_pos]) % M
            b_row = b_arr[prev_p]

            if ci != 0:
                pi = _decrypt_scalar(ci, ki, mode)
                nsc = sc + 0.6 * float(b_row[pi]) + 0.4 * float(u_arr[pi])
                st_new = (s_prev, False)
                cur = nxt.get(st_new)
                if cur is None or nsc > cur[0]:
                    nxt[st_new] = (nsc, pi)
                    nxt_back[st_new] = (False, st_prev)
            else:
                # Pass-through Fehu (0) without advancing stream pointer
                nsc_s = sc + 0.6 * float(b_row[0]) + 0.4 * float(u_arr[0])
                st_s = (s_prev + 1, True)
                cur_s = nxt.get(st_s)
                if cur_s is None or nsc_s > cur_s[0]:
                    nxt[st_s] = (nsc_s, 0)
                    nxt_back[st_s] = (True, st_prev)

                # Normal decryption advancing stream pointer
                pi_ns = _decrypt_scalar(0, ki, mode)
                nsc_ns = sc + 0.6 * float(b_row[pi_ns]) + 0.4 * float(u_arr[pi_ns])
                st_ns = (s_prev, False)
                cur_ns = nxt.get(st_ns)
                if cur_ns is None or nsc_ns > cur_ns[0]:
                    nxt[st_ns] = (nsc_ns, pi_ns)
                    nxt_back[st_ns] = (False, st_prev)

        states = nxt
        back[i] = nxt_back
        if not states:
            return list(c_list), [], -999.0

    best_st = max(states, key=lambda st: states[st][0])
    best_sc = states[best_st][0] / n

    dec = [0] * n
    skips: List[int] = []
    curr: Optional[Tuple[int, bool]] = best_st
    for i in range(n - 1, -1, -1):
        assert curr is not None
        is_skip, prev_st = back[i][curr]
        if is_skip:
            dec[i] = 0
            skips.append(i)
        else:
            s_cur = curr[0]
            ki = int(stream[offset + i - s_cur]) % M
            dec[i] = _decrypt_scalar(c_list[i], ki, mode)
        curr = prev_st

    skips.reverse()
    return dec, skips, round(best_sc, 4)


def solve_stream_selective_fskip(
    indices: Sequence[int],
    stream: Sequence[int],
    max_offset: int = 200,
    mode: str = "sub",
    bigram_logp: Optional[Any] = None,
    unigram_logp: Optional[Sequence[float]] = None,
    cancel_event: Any = None,
) -> List[Dict[str, Any]]:
    """
    Exact O(n * #Fehu) DP over state (i, s) for arbitrary subset of cleartext Fehu (0)
    pass-throughs across offsets 0..min(max_offset, len(stream)-n) and modes (sub, add, beaufort).
    Uses batched NumPy/C99 prefiltering so large max_offset values (200..4000) stay fast,
    while always running exact DP on offsets 0..min(60, max_offset) plus top prefiltered offsets.
    """
    _require_numpy("solve_stream_selective_fskip")
    n = len(indices)
    if n == 0 or len(stream) < n or max_offset < 0:
        return []
    if _is_cancelled(cancel_event):
        return []

    u_arr, b_arr, _ = _get_logp_arrays(unigram_logp, bigram_logp)
    c_list = [int(x) % M for x in indices]
    c_np = np.asarray(c_list, dtype=np.int16)
    s_np = np.asarray(stream, dtype=np.int16) % M

    upper = min(int(max_offset), len(s_np) - n)
    if upper < 0:
        return []

    modes_to_run = ("sub", "add", "beaufort") if mode == "all" else (mode,)
    num_offsets = upper + 1
    always_limit = min(20, upper)

    results: List[Dict[str, Any]] = []
    for cur_mode in modes_to_run:
        if _is_cancelled(cancel_event):
            break

        if num_offsets <= 24:
            dp_offsets = list(range(num_offsets))
        else:
            # Batched prefilter: evaluate both no-skip and greedy-Fehu-skip across all offsets
            off_vec = np.arange(num_offsets, dtype=np.int32)[:, None]
            pos_vec = np.arange(n, dtype=np.int32)[None, :]

            k_noskip = s_np[off_vec + pos_vec]
            cand_noskip = _decrypt_matrix(c_np[None, :], k_noskip, cur_mode)
            sc_noskip = _batch_score_z29(cand_noskip, u_arr, b_arr)

            if 0 in c_list:
                # Greedy skip: stream advances only on c_i != 0
                non_zero = (c_np != 0).astype(np.int32)
                k_pos_greedy = np.cumsum(non_zero) - non_zero
                k_greedy = s_np[off_vec + k_pos_greedy[None, :]]
                cand_greedy = _decrypt_matrix(c_np[None, :], k_greedy, cur_mode)
                cand_greedy[:, c_np == 0] = 0
                sc_greedy = _batch_score_z29(cand_greedy, u_arr, b_arr)
                combined_sc = np.maximum(sc_noskip, sc_greedy)
            else:
                combined_sc = sc_noskip

            top_k = min(10, num_offsets)
            top_idx = np.argpartition(combined_sc, -top_k)[-top_k:]
            dp_set = set(range(always_limit + 1))
            for x in top_idx:
                xi = int(x)
                if xi > 20 and float(combined_sc[xi]) < -4.60:
                    continue
                for delta in range(-1, 4):
                    cand_off = xi + delta
                    if 0 <= cand_off <= upper:
                        dp_set.add(cand_off)
            dp_offsets = sorted(dp_set)

        for off in dp_offsets:
            if _is_cancelled(cancel_event):
                break
            dec, skips, sc = _dp_stream_selective_fskip(c_list, s_np, off, cur_mode, u_arr, b_arr)
            results.append({
                "method": "STREAM_SELECTIVE_FSKIP",
                "offset": off,
                "mode": cur_mode,
                "score": sc,
                "dec_indices": dec,
                "skip_indices": skips,
            })

    results.sort(key=lambda r: -r["score"])
    return results[:25]


# =============================================================================
# 2. Vectorized Plaintext-Autokey & Ciphertext-Autokey Sweeps in GF(29)
# =============================================================================

def sweep_autokey_z29(
    indices: Sequence[int],
    primer_words: Sequence[str],
    score_fn: Callable[[Sequence[int]], float],
    modes: Sequence[str] = ("sub", "add", "beaufort"),
    cancel_event: Any = None,
) -> List[Dict[str, Any]]:
    """
    Vectorized Plaintext-Autokey (K_i = P_{i-L}) and Ciphertext-Autokey (K_i = C_{i-L})
    grouped by primer length L, batch-scored with native_score_z29_batch and re-ranked
    with score_fn on top survivors.
    """
    _require_numpy("sweep_autokey_z29")
    n = len(indices)
    if n < 2 or not primer_words:
        return []
    if _is_cancelled(cancel_event):
        return []

    u_arr, b_arr, _ = _get_logp_arrays()
    c_np = np.asarray([int(x) % M for x in indices], dtype=np.int16)

    # Group deduplicated primers by length L (only L < n can autokey)
    buckets: Dict[int, List[Tuple[str, List[int]]]] = {}
    for word, shifts in _dedup_word_shifts(primer_words, min_len=1, max_len=max(1, n - 1)):
        buckets.setdefault(len(shifts), []).append((word, shifts))

    if not buckets:
        return []

    # Keep top candidates across all buckets/modes before calling Python score_fn
    pool: List[Tuple[float, str, str, str, List[int], np.ndarray]] = []

    for L, items in buckets.items():
        if _is_cancelled(cancel_event):
            break
        words = [it[0] for it in items]
        primers = np.asarray([it[1] for it in items], dtype=np.int16)  # (B, L)
        b_count = len(words)

        for mode in modes:
            if _is_cancelled(cancel_event):
                break

            # --- Plaintext-Autokey: blockwise in chunks of size L ---
            p_plain = np.empty((b_count, n), dtype=np.int16)
            p_plain[:, :L] = _decrypt_matrix(c_np[None, :L], primers, mode).astype(np.int16)
            for t in range(L, n, L):
                end = min(n, t + L)
                span = end - t
                prev_p = p_plain[:, t - L : t - L + span]
                p_plain[:, t:end] = _decrypt_matrix(c_np[None, t:end], prev_p, mode).astype(np.int16)

            sc_plain = _batch_score_z29(p_plain.astype(np.uint8), u_arr, b_arr)
            keep_k = min(8, b_count)
            top_p_idx = np.argpartition(sc_plain, -keep_k)[-keep_k:]
            for idx in top_p_idx:
                i = int(idx)
                pool.append((
                    float(sc_plain[i]),
                    "PLAINTEXT_AUTOKEY",
                    mode,
                    words[i],
                    items[i][1],
                    p_plain[i].astype(np.uint8),
                ))

            # --- Ciphertext-Autokey: K_i = C_{i-L} for i >= L ---
            p_cipher = np.empty((b_count, n), dtype=np.uint8)
            p_cipher[:, :L] = _decrypt_matrix(c_np[None, :L], primers, mode)
            if n > L:
                tail = _decrypt_matrix(c_np[None, L:], c_np[None, :-L], mode)
                p_cipher[:, L:] = np.broadcast_to(tail, (b_count, n - L))

            sc_cipher = _batch_score_z29(p_cipher, u_arr, b_arr)
            top_c_idx = np.argpartition(sc_cipher, -keep_k)[-keep_k:]
            for idx in top_c_idx:
                i = int(idx)
                pool.append((
                    float(sc_cipher[i]),
                    "CIPHERTEXT_AUTOKEY",
                    mode,
                    words[i],
                    items[i][1],
                    p_cipher[i],
                ))

    if not pool:
        return []

    pool.sort(key=lambda x: -x[0])
    survivors = pool[:48]
    results: List[Dict[str, Any]] = []
    for _, method, mode, primer, shifts, dec_np in survivors:
        if _is_cancelled(cancel_event):
            break
        dec_list = dec_np.tolist()
        sc = float(score_fn(dec_list))
        results.append({
            "method": method,
            "mode": mode,
            "primer": primer,
            "key_shifts": list(shifts),
            "dec_indices": dec_list,
            "score": round(sc, 4),
        })

    results.sort(key=lambda r: -r["score"])
    return results[:15]


# =============================================================================
# 3. Transposition Sweeps (Columnar, Rail-Fence, Reversals)
# =============================================================================

def _columnar_gather_indices(n: int, w: int, perms: List[Tuple[int, ...]]) -> np.ndarray:
    """
    Build gather index matrix of shape (len(perms), n) such that
    plaintext = ciphertext[gather_idx] for columnar transposition of width w.
    """
    rows = (n + w - 1) // w
    rem = n % w
    col_lens = [rows if (rem == 0 or col < rem) else (rows - 1) for col in range(w)]

    gather = np.empty((len(perms), n), dtype=np.int32)
    for p_idx, perm in enumerate(perms):
        pos = 0
        for col in perm:
            clen = col_lens[col]
            for r in range(clen):
                gather[p_idx, r * w + col] = pos + r
            pos += clen
    return gather


def _keyword_to_perm(word: str) -> Optional[Tuple[int, ...]]:
    """Convert keyword to column permutation using Futhorc rune order (ties broken left-to-right)."""
    shifts = word_to_rune_indices(word)
    if not shifts:
        return None
    order = sorted(range(len(shifts)), key=lambda i: (shifts[i], i))
    return tuple(order)


def _rail_fence_decrypt_indices(n: int, rails: int, phase: int) -> np.ndarray:
    """Return gather indices for Rail-Fence decryption with given rail count and phase."""
    cycle = 2 * (rails - 1)
    buckets: List[List[int]] = [[] for _ in range(rails)]
    for i in range(n):
        t = (i + phase) % cycle
        r = t if t < rails else cycle - t
        buckets[r].append(i)

    gather = np.empty(n, dtype=np.int32)
    c_pos = 0
    for r in range(rails):
        for p_pos in buckets[r]:
            gather[p_pos] = c_pos
            c_pos += 1
    return gather


def sweep_transposition_z29(
    indices: Sequence[int],
    word_list: Sequence[str],
    score_fn: Callable[[Sequence[int]], float],
    word_bounds: Optional[Sequence[int]] = None,
    cancel_event: Any = None,
) -> List[Dict[str, Any]]:
    """
    Sweep Columnar transposition (exhaustive w=2..7 + keyword-ordered w=8..12),
    Rail-Fence (r=2..12 across phase offsets), and global/block/word-segment reversals.
    """
    _require_numpy("sweep_transposition_z29")
    n = len(indices)
    if n < 4:
        return []
    if _is_cancelled(cancel_event):
        return []

    u_arr, b_arr, _ = _get_logp_arrays()
    c_np = np.asarray([int(x) % M for x in indices], dtype=np.uint8)
    pool: List[Tuple[float, str, str, int, np.ndarray]] = []

    # 1. Columnar transposition: exhaustive w in 2..7
    for w in range(2, min(8, n)):
        if _is_cancelled(cancel_event):
            break
        perms = list(itertools.permutations(range(w)))
        gather = _columnar_gather_indices(n, w, perms)
        cands = c_np[gather]
        scores = _batch_score_z29(cands, u_arr, b_arr)
        keep_k = min(6, len(perms))
        top_idx = np.argpartition(scores, -keep_k)[-keep_k:]
        for idx in top_idx:
            i = int(idx)
            perm_str = ",".join(str(x) for x in perms[i])
            pool.append((float(scores[i]), "COLUMNAR_TRANSPOSITION", perm_str, w, cands[i]))

    # 2. Columnar transposition: keyword-ordered w in 8..12
    kw_by_w: Dict[int, Dict[Tuple[int, ...], str]] = {}
    for w_str in word_list:
        perm = _keyword_to_perm(w_str)
        if perm is not None and 8 <= len(perm) <= min(12, n - 1):
            w_map = kw_by_w.setdefault(len(perm), {})
            if perm not in w_map:
                w_map[perm] = str(w_str)

    for w, p_map in kw_by_w.items():
        if _is_cancelled(cancel_event):
            break
        perms = list(p_map.keys())
        gather = _columnar_gather_indices(n, w, perms)
        cands = c_np[gather]
        scores = _batch_score_z29(cands, u_arr, b_arr)
        keep_k = min(6, len(perms))
        top_idx = np.argpartition(scores, -keep_k)[-keep_k:]
        for idx in top_idx:
            i = int(idx)
            perm = perms[i]
            label = f"{p_map[perm]} ({','.join(str(x) for x in perm)})"
            pool.append((float(scores[i]), "COLUMNAR_TRANSPOSITION", label, w, cands[i]))

    # 3. Rail-Fence: r in 2..12 across phase offsets
    rf_cands: List[np.ndarray] = []
    rf_meta: List[Tuple[str, int]] = []
    for r in range(2, min(13, n)):
        if _is_cancelled(cancel_event):
            break
        cycle = 2 * (r - 1)
        for phase in range(cycle):
            gather = _rail_fence_decrypt_indices(n, r, phase)
            rf_cands.append(c_np[gather])
            rf_meta.append((f"rails={r},phase={phase}", r))

    if rf_cands and not _is_cancelled(cancel_event):
        rf_mat = np.stack(rf_cands, axis=0)
        rf_scores = _batch_score_z29(rf_mat, u_arr, b_arr)
        keep_k = min(8, len(rf_cands))
        top_idx = np.argpartition(rf_scores, -keep_k)[-keep_k:]
        for idx in top_idx:
            i = int(idx)
            label, r_val = rf_meta[i]
            pool.append((float(rf_scores[i]), "RAIL_FENCE", label, r_val, rf_mat[i]))

    # 4. Global reversal, regular block reversal, and word-segment reversal
    rev_cands: List[Tuple[str, str, int, np.ndarray]] = [
        ("GLOBAL_REVERSAL", "REVERSE", n, c_np[::-1].copy()),
    ]
    for b_size in range(2, min(17, n // 2 + 1)):
        arr = c_np.copy()
        for start in range(0, n, b_size):
            end = min(n, start + b_size)
            arr[start:end] = arr[start:end][::-1]
        rev_cands.append(("BLOCK_REVERSAL", f"block={b_size}", b_size, arr))

    if word_bounds:
        splits = [0] + sorted({int(b) for b in word_bounds if 0 < int(b) < n}) + [n]
        arr_w = c_np.copy()
        for a, b in zip(splits[:-1], splits[1:]):
            arr_w[a:b] = arr_w[a:b][::-1]
        rev_cands.append(("WORD_SEGMENT_REVERSAL", f"words={len(splits) - 1}", len(splits) - 1, arr_w))

    if rev_cands and not _is_cancelled(cancel_event):
        rev_mat = np.stack([x[3] for x in rev_cands], axis=0)
        rev_scores = _batch_score_z29(rev_mat, u_arr, b_arr)
        for i, (method, key_latin, period, arr) in enumerate(rev_cands):
            pool.append((float(rev_scores[i]), method, key_latin, period, arr))

    if not pool:
        return []

    pool.sort(key=lambda x: -x[0])
    results: List[Dict[str, Any]] = []
    for _, method, key_latin, period, dec_np in pool[:40]:
        if _is_cancelled(cancel_event):
            break
        dec_list = dec_np.tolist()
        sc = float(score_fn(dec_list))
        results.append({
            "method": method,
            "key_latin": key_latin,
            "period": period,
            "dec_indices": dec_list,
            "score": round(sc, 4),
        })

    results.sort(key=lambda r: -r["score"])
    return results[:15]


# =============================================================================
# 4. Keyword-Derived & Simulated Annealing MASC in GF(29)
# =============================================================================

def _build_keyword_masc_maps(keyword_list: Sequence[str]) -> List[Tuple[str, np.ndarray]]:
    """Build forward and reversed keyword-derived Z29 decryption maps (c -> p)."""
    seen: set[bytes] = set()
    maps: List[Tuple[str, np.ndarray]] = []
    for word in keyword_list:
        shifts = word_to_rune_indices(word)
        if not shifts:
            continue
        uniq: List[int] = []
        used = [False] * M
        for s in shifts:
            if not used[s]:
                used[s] = True
                uniq.append(s)
        rest_fwd = [i for i in range(M) if not used[i]]
        rest_rev = list(reversed(rest_fwd))

        for suffix, alpha in (("FWD", uniq + rest_fwd), ("REV", uniq + rest_rev)):
            # alpha[p] = c  =>  dec_map[c] = p
            dec_map = np.empty(M, dtype=np.uint8)
            for p_idx, c_idx in enumerate(alpha):
                dec_map[c_idx] = p_idx
            raw = dec_map.tobytes()
            if raw not in seen:
                seen.add(raw)
                maps.append((f"{word}_{suffix}", dec_map))
    return maps


def _masc_sa_delta(
    cur_map: np.ndarray,
    a: int,
    b: int,
    c_uni: np.ndarray,
    c_bi: np.ndarray,
    u_arr: np.ndarray,
    b_arr: np.ndarray,
    w_u: float,
    w_b: float,
    w_t: float,
    other_mask: np.ndarray,
    tri_c1: Optional[np.ndarray] = None,
    tri_c2: Optional[np.ndarray] = None,
    tri_c3: Optional[np.ndarray] = None,
    tri_w: Optional[np.ndarray] = None,
    t_arr: Optional[np.ndarray] = None,
    tri_adj_idx: Optional[List[np.ndarray]] = None,
) -> float:
    """Compute O(29 + deg_tri) objective delta for swapping cur_map[a] and cur_map[b]."""
    pa = int(cur_map[a])
    pb = int(cur_map[b])

    du = float(
        c_uni[a] * (u_arr[pb] - u_arr[pa])
        + c_uni[b] * (u_arr[pa] - u_arr[pb])
    )

    other_mask[a] = False
    other_mask[b] = False
    pk = cur_map[other_mask]
    db = float(
        np.dot(c_bi[a, other_mask], b_arr[pb, pk] - b_arr[pa, pk])
        + np.dot(c_bi[b, other_mask], b_arr[pa, pk] - b_arr[pb, pk])
        + np.dot(c_bi[other_mask, a], b_arr[pk, pb] - b_arr[pk, pa])
        + np.dot(c_bi[other_mask, b], b_arr[pk, pa] - b_arr[pk, pb])
        + c_bi[a, a] * (b_arr[pb, pb] - b_arr[pa, pa])
        + c_bi[b, b] * (b_arr[pa, pa] - b_arr[pb, pb])
        + c_bi[a, b] * (b_arr[pb, pa] - b_arr[pa, pb])
        + c_bi[b, a] * (b_arr[pa, pb] - b_arr[pb, pa])
    )
    other_mask[a] = True
    other_mask[b] = True

    dt = 0.0
    if (
        w_t != 0.0
        and t_arr is not None
        and tri_adj_idx is not None
        and tri_c1 is not None
        and tri_c2 is not None
        and tri_c3 is not None
        and tri_w is not None
    ):
        t_idx = np.union1d(tri_adj_idx[a], tri_adj_idx[b])
        if t_idx.size > 0:
            c1, c2, c3 = tri_c1[t_idx], tri_c2[t_idx], tri_c3[t_idx]
            o1, o2, o3 = cur_map[c1], cur_map[c2], cur_map[c3]
            cur_map[a], cur_map[b] = pb, pa
            n1, n2, n3 = cur_map[c1], cur_map[c2], cur_map[c3]
            cur_map[a], cur_map[b] = pa, pb
            dt = float(np.dot(tri_w[t_idx], t_arr[n1, n2, n3] - t_arr[o1, o2, o3]))

    return w_u * du + w_b * db + w_t * dt


def solve_masc_z29(
    indices: Sequence[int],
    keyword_list: Sequence[str],
    unigram_logp: Sequence[float],
    bigram_logp: Any,
    trigram_logp: Optional[Any] = None,
    score_fn: Optional[Callable[[Sequence[int]], float]] = None,
    restarts: int = 6,
    steps: int = 2500,
    seed: int = 3301,
    entropy_reg: float = 0.15,
    cancel_event: Any = None,
) -> List[Dict[str, Any]]:
    """
    Test keyword-derived monoalphabetic substitution alphabets (forward/reversed, tier=1),
    plus NumPy-accelerated simulated annealing over 29-symbol permutations (tier=2).
    """
    _require_numpy("solve_masc_z29")
    n = len(indices)
    if n < 2:
        return []
    if _is_cancelled(cancel_event):
        return []

    u_arr, b_arr, t_arr = _get_logp_arrays(unigram_logp, bigram_logp, trigram_logp)
    c_np = np.asarray([int(x) % M for x in indices], dtype=np.uint8)
    results: List[Dict[str, Any]] = []

    # --- Tier 1: Keyword-derived MASC ---
    kw_maps = _build_keyword_masc_maps(keyword_list)
    if kw_maps:
        map_mat = np.stack([m[1] for m in kw_maps], axis=0)  # (K, 29)
        cands = map_mat[:, c_np]  # (K, N)
        kw_scores = _batch_score_z29(cands, u_arr, b_arr)
        keep_k = min(12, len(kw_maps))
        top_idx = np.argpartition(kw_scores, -keep_k)[-keep_k:]
        for idx in top_idx:
            if _is_cancelled(cancel_event):
                break
            i = int(idx)
            label, dec_map = kw_maps[i]
            dec_list = cands[i].tolist()
            sc = float(score_fn(dec_list)) if score_fn is not None else float(kw_scores[i])
            results.append({
                "method": "MASC_KEYWORD",
                "key_latin": label,
                "key_shifts": dec_map.tolist(),
                "dec_indices": dec_list,
                "score": round(sc, 4),
                "tier": 1,
            })

    # --- Tier 2: Simulated Annealing / Hill-Climbing over Z29 Permutations ---
    if restarts > 0 and steps > 0 and not _is_cancelled(cancel_event):
        c_uni = np.bincount(c_np, minlength=M).astype(np.float64) / n
        c_bi = np.zeros((M, M), dtype=np.float64)
        np.add.at(c_bi, (c_np[:-1], c_np[1:]), 1.0)
        c_bi /= max(1, n - 1)

        if t_arr is not None and n >= 3:
            tri_keys = (
                c_np[:-2].astype(np.int32) * (M * M)
                + c_np[1:-1].astype(np.int32) * M
                + c_np[2:].astype(np.int32)
            )
            uniq_tri, tri_cnt = np.unique(tri_keys, return_counts=True)
            tri_c1 = (uniq_tri // (M * M)).astype(np.uint8)
            tri_c2 = ((uniq_tri // M) % M).astype(np.uint8)
            tri_c3 = (uniq_tri % M).astype(np.uint8)
            tri_w = tri_cnt.astype(np.float64) / (n - 2)
            w_u, w_b, w_t = 0.25, 0.45, 0.30
        else:
            tri_c1 = tri_c2 = tri_c3 = tri_w = None
            w_u, w_b, w_t = 0.30, 0.70, 0.0

        h_target = min(4.18, 4.18 - 28.0 / (2.0 * max(1, n) * math.log(2.0)))

        def _obj(dmap: np.ndarray) -> float:
            val = w_u * float(np.dot(c_uni, u_arr[dmap]))
            val += w_b * float(np.sum(c_bi * b_arr[dmap[:, None], dmap[None, :]]))
            if t_arr is not None and tri_c1 is not None:
                val += w_t * float(np.dot(tri_w, t_arr[dmap[tri_c1], dmap[tri_c2], dmap[tri_c3]]))
            if entropy_reg > 0.0:
                p_emp = np.zeros(M, dtype=np.float64)
                np.add.at(p_emp, dmap, c_uni)
                nz = p_emp > 0.0
                h_emp = -float(np.sum(p_emp[nz] * np.log2(p_emp[nz])))
                val -= entropy_reg * max(0.0, h_target - h_emp)
            return val

        rng = np.random.default_rng(seed)
        # Initialize first restart by frequency rank matching, others random
        cipher_rank = np.argsort(-c_uni)
        plain_rank = np.argsort(-u_arr)
        freq_init = np.empty(M, dtype=np.uint8)
        freq_init[cipher_rank] = plain_rank.astype(np.uint8)

        sa_candidates: List[Tuple[float, np.ndarray]] = []
        t_start = 0.15
        t_end = 0.002
        use_native = is_native_available()
        other_mask = np.ones(M, dtype=bool)
        tri_adj_idx: Optional[List[np.ndarray]] = None

        for r in range(restarts):
            if _is_cancelled(cancel_event):
                break
            cur_map = freq_init.copy() if r == 0 else rng.permutation(M).astype(np.uint8)
            restart_seed = int(rng.integers(0, 2**63 - 1))

            if use_native:
                native_out = native_masc_sa_kernel(
                    c_uni,
                    c_bi.ravel(),
                    tri_c1 if tri_c1 is not None else np.empty(0, dtype=np.uint8),
                    tri_c2 if tri_c2 is not None else np.empty(0, dtype=np.uint8),
                    tri_c3 if tri_c3 is not None else np.empty(0, dtype=np.uint8),
                    tri_w if tri_w is not None else np.empty(0, dtype=np.float64),
                    u_arr,
                    b_arr.ravel(),
                    t_arr.ravel() if t_arr is not None else None,
                    w_u,
                    w_b,
                    w_t,
                    entropy_reg,
                    h_target,
                    cur_map,
                    steps,
                    t_start,
                    t_end,
                    restart_seed,
                )
                if native_out is not None:
                    best_val, best_map_list = native_out
                    sa_candidates.append((best_val, np.asarray(best_map_list, dtype=np.uint8)))
                    continue

            if tri_adj_idx is None and t_arr is not None and tri_c1 is not None:
                tri_adj_idx = [
                    np.flatnonzero((tri_c1 == s) | (tri_c2 == s) | (tri_c3 == s))
                    for s in range(M)
                ]

            cur_val = _obj(cur_map)
            best_map = cur_map.copy()
            best_val = cur_val
            accepted_count = 0

            for step in range(steps):
                a = int(rng.integers(0, M))
                b = int(rng.integers(0, M - 1))
                if b >= a:
                    b += 1

                delta = _masc_sa_delta(
                    cur_map,
                    a,
                    b,
                    c_uni,
                    c_bi,
                    u_arr,
                    b_arr,
                    w_u,
                    w_b,
                    w_t,
                    other_mask,
                    tri_c1,
                    tri_c2,
                    tri_c3,
                    tri_w,
                    t_arr,
                    tri_adj_idx,
                )

                if delta >= 0.0:
                    accept = True
                else:
                    temp = t_start * ((t_end / t_start) ** (step / max(1, steps - 1)))
                    accept = bool(rng.random() < math.exp(delta / temp))

                if accept:
                    cur_map[a], cur_map[b] = cur_map[b], cur_map[a]
                    cur_val += delta
                    accepted_count += 1
                    if (accepted_count & 1023) == 0:
                        cur_val = _obj(cur_map)
                    if cur_val > best_val:
                        best_val = cur_val
                        best_map = cur_map.copy()

            sa_candidates.append((best_val, best_map))

        sa_candidates.sort(key=lambda x: -x[0])
        seen_maps: set[bytes] = set()
        for _, dmap in sa_candidates[:4]:
            raw = dmap.tobytes()
            if raw in seen_maps:
                continue
            seen_maps.add(raw)
            dec_list = dmap[c_np].tolist()
            sc = float(score_fn(dec_list)) if score_fn is not None else float(_obj(dmap))
            results.append({
                "method": "MASC_SIMULATED_ANNEALING",
                "key_latin": _shifts_to_latin(dmap.tolist()),
                "key_shifts": dmap.tolist(),
                "dec_indices": dec_list,
                "score": round(sc, 4),
                "tier": 2,
            })

    results.sort(key=lambda r: -r["score"])
    return results[:15]


# =============================================================================
# 5. Trithemius Progressive Shifts & Word-Reset / Word-Step Sweeps
# =============================================================================

def sweep_progressive_and_word_reset_z29(
    indices: Sequence[int],
    word_list: Sequence[str],
    word_bounds: Sequence[int],
    score_fn: Callable[[Sequence[int]], float],
    cancel_event: Any = None,
) -> List[Dict[str, Any]]:
    """
    Sweep:
    - Trithemius progressive shifts per-rune:  K_i = (k_{i % L} + i * d) % 29, d in 1..28
    - Trithemius progressive shifts per-block: K_i = (k_{i % L} + (i // L) * d) % 29, d in 1..28
    - Word-Reset and Word-Step on word_bounds in Vigenère (sub) and Beaufort (beaufort).
    """
    _require_numpy("sweep_progressive_and_word_reset_z29")
    n = len(indices)
    if n < 2 or not word_list:
        return []
    if _is_cancelled(cancel_event):
        return []

    u_arr, b_arr, _ = _get_logp_arrays()
    c_np = np.asarray([int(x) % M for x in indices], dtype=np.int32)
    pos_vec = np.arange(n, dtype=np.int32)
    d_vec = np.arange(1, M, dtype=np.int32)[:, None]  # (28, 1)

    buckets: Dict[int, List[Tuple[str, List[int]]]] = {}
    for word, shifts in _dedup_word_shifts(word_list, min_len=1, max_len=24):
        buckets.setdefault(len(shifts), []).append((word, shifts))

    if not buckets:
        return []

    # (batch_score, method, word, shifts, L, cipher_mode, dec_np)
    pool: List[Tuple[float, str, str, List[int], int, str, np.ndarray]] = []

    # --- Part A: Trithemius Progressive Shifts (per-rune & per-block) ---
    for L, items in buckets.items():
        if _is_cancelled(cancel_event):
            break
        words = [it[0] for it in items]
        key_mat = np.asarray([it[1] for it in items], dtype=np.int16)  # (B, L)
        base_k = key_mat[:, pos_vec % L]  # (B, N)

        per_rune_delta = (d_vec * pos_vec[None, :]) % M  # (28, N)
        per_block_delta = (d_vec * (pos_vec[None, :] // L)) % M  # (28, N)

        for prog_name, delta_mat in (
            ("TRITHEMIUS_PROGRESSIVE_RUNE", per_rune_delta),
            ("TRITHEMIUS_PROGRESSIVE_BLOCK", per_block_delta),
        ):
            for d_idx in range(M - 1):
                if _is_cancelled(cancel_event):
                    break
                d_val = d_idx + 1
                k_eff = (base_k + delta_mat[d_idx][None, :]) % M
                for cipher_mode in ("sub", "beaufort", "add"):
                    cands = _decrypt_matrix(c_np[None, :], k_eff, cipher_mode)
                    scores = _batch_score_z29(cands, u_arr, b_arr)
                    best_i = int(np.argmax(scores))
                    pool.append((
                        float(scores[best_i]),
                        prog_name,
                        f"{words[best_i]}+d{d_val}",
                        items[best_i][1],
                        L,
                        cipher_mode,
                        cands[best_i],
                    ))

    # --- Part B: Word-Reset & Word-Step on word_bounds ---
    splits = [0] + sorted({int(b) for b in word_bounds if 0 < int(b) < n}) + [n]
    word_idx_per_pos = np.zeros(n, dtype=np.int16)
    rel_pos_per_pos = np.zeros(n, dtype=np.int16)
    for w_idx, (a, b) in enumerate(zip(splits[:-1], splits[1:])):
        word_idx_per_pos[a:b] = w_idx
        rel_pos_per_pos[a:b] = np.arange(b - a, dtype=np.int16)

    for L, items in buckets.items():
        if _is_cancelled(cancel_event):
            break
        words = [it[0] for it in items]
        key_mat = np.asarray([it[1] for it in items], dtype=np.int16)  # (B, L)

        k_reset = key_mat[:, rel_pos_per_pos % L]
        k_step_rot = key_mat[:, (rel_pos_per_pos + word_idx_per_pos) % L]
        k_step_shift = (k_reset + word_idx_per_pos[None, :]) % M

        for wr_name, k_mat in (
            ("WORD_RESET", k_reset),
            ("WORD_STEP_ROT", k_step_rot),
            ("WORD_STEP_SHIFT", k_step_shift),
        ):
            for cipher_mode in ("sub", "beaufort", "add"):
                cands = _decrypt_matrix(c_np[None, :], k_mat, cipher_mode)
                scores = _batch_score_z29(cands, u_arr, b_arr)
                keep_k = min(6, len(words))
                top_idx = np.argpartition(scores, -keep_k)[-keep_k:]
                for idx in top_idx:
                    i = int(idx)
                    pool.append((
                        float(scores[i]),
                        wr_name,
                        words[i],
                        items[i][1],
                        L,
                        cipher_mode,
                        cands[i],
                    ))

    if not pool:
        return []

    pool.sort(key=lambda x: -x[0])
    results: List[Dict[str, Any]] = []
    for _, method, key_latin, shifts, period, cipher_mode, dec_np in pool[:48]:
        if _is_cancelled(cancel_event):
            break
        dec_list = dec_np.tolist()
        sc = float(score_fn(dec_list))
        results.append({
            "method": method,
            "key_latin": key_latin,
            "key_shifts": list(shifts),
            "period": period,
            "cipher_mode": cipher_mode,
            "dec_indices": dec_list,
            "score": round(sc, 4),
        })

    results.sort(key=lambda r: -r["score"])
    return results[:15]


__all__ = [
    "solve_stream_selective_fskip",
    "sweep_autokey_z29",
    "sweep_transposition_z29",
    "solve_masc_z29",
    "sweep_progressive_and_word_reset_z29",
]
