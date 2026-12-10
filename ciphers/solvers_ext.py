"""
Extended Cryptanalysis Solvers (P2-A.4 & P2-B.2 - P2-B.5).

Provides NumPy-, C99-, and pure-Python-fallback solvers for:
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
import random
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


def _is_cancelled(cancel_event: Any) -> bool:
    """Return True if a threading/multiprocessing cancel event has been signaled."""
    return cancel_event is not None and cancel_event.is_set()


def _get_logp_arrays(
    unigram_logp: Optional[Sequence[float]] = None,
    bigram_logp: Optional[Any] = None,
    trigram_logp: Optional[Any] = None,
) -> Tuple[Any, Any, Optional[Any]]:
    """Normalize unigram (29,), bigram (29, 29), and optional trigram (29, 29, 29) tables."""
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
    if np is not None:
        if unigram_logp is None:
            u_arr: Any = np.full(M, uniform_lp, dtype=np.float64)
        else:
            u_arr = np.asarray(unigram_logp, dtype=np.float64).reshape(M)

        if bigram_logp is None:
            b_arr: Any = np.full((M, M), uniform_lp, dtype=np.float64)
        else:
            b_arr = np.asarray(bigram_logp, dtype=np.float64).reshape(M, M)

        t_arr: Optional[Any] = None
        if trigram_logp is not None:
            t_arr = np.asarray(trigram_logp, dtype=np.float64).reshape(M, M, M)
        return u_arr, b_arr, t_arr

    u_py = [uniform_lp] * M if unigram_logp is None else [float(x) for x in unigram_logp]
    if bigram_logp is None:
        b_py = [[uniform_lp] * M for _ in range(M)]
    else:
        b_py = [[float(x) for x in row] for row in bigram_logp]
    t_py: Optional[List[List[List[float]]]] = None
    if trigram_logp is not None:
        t_py = [[[float(z) for z in row] for row in plane] for plane in trigram_logp]
    return u_py, b_py, t_py


def _batch_score_z29(
    candidates: Any,
    unigram_tbl: Any,
    bigram_tbl: Any,
) -> Any:
    """Score a (B, N) candidate matrix using C99 native_score_z29_batch with NumPy/Python fallback."""
    if np is not None and isinstance(candidates, np.ndarray):
        if candidates.size == 0:
            return np.empty(0, dtype=np.float64)
        if candidates.ndim == 1:
            candidates = candidates[np.newaxis, :]
        b_count, seq_len = candidates.shape
        if seq_len == 0:
            return np.full(b_count, -999.0, dtype=np.float64)
        c_u8 = np.ascontiguousarray(candidates, dtype=np.uint8)
        native_res = native_score_z29_batch(
            c_u8,
            seq_len,
            b_count,
            unigram_tbl,
            bigram_tbl.ravel(),
        )
        if native_res is not None:
            return np.asarray(native_res, dtype=np.float64)
        u_mean = unigram_tbl[c_u8].mean(axis=1)
        if seq_len == 1:
            return u_mean
        b_mean = bigram_tbl[c_u8[:, :-1], c_u8[:, 1:]].mean(axis=1)
        return 0.3 * u_mean + 0.7 * b_mean

    if not candidates:
        return []
    if isinstance(candidates[0], int):
        candidates = [candidates]
    b_count = len(candidates)
    seq_len = len(candidates[0])
    if seq_len == 0:
        return [-999.0] * b_count

    u_flat = [float(x) for x in unigram_tbl]
    b_flat = [float(x) for row in bigram_tbl for x in row]
    flat_bytes = bytearray()
    for row in candidates:
        flat_bytes.extend(int(x) % M for x in row)
    native_res = native_score_z29_batch(bytes(flat_bytes), seq_len, b_count, u_flat, b_flat)
    if native_res is not None:
        return native_res

    scores: List[float] = []
    for row in candidates:
        u_mean = math.fsum(unigram_tbl[x] for x in row) / seq_len
        if seq_len == 1:
            scores.append(u_mean)
        else:
            b_mean = math.fsum(bigram_tbl[row[i]][row[i + 1]] for i in range(seq_len - 1)) / (seq_len - 1)
            scores.append(0.3 * u_mean + 0.7 * b_mean)
    return scores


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


def _decrypt_matrix(c_seq: Any, k_mat: Any, mode: str) -> Any:
    """Z29 decryption for ciphertext (N,) or (B, N) against key matrix (B, N)."""
    if np is not None and isinstance(c_seq, np.ndarray) and isinstance(k_mat, np.ndarray):
        if mode == "sub":
            return ((c_seq - k_mat) % M).astype(np.uint8)
        if mode == "add":
            return ((c_seq + k_mat) % M).astype(np.uint8)
        if mode == "beaufort":
            return ((k_mat - c_seq) % M).astype(np.uint8)
        raise ValueError(f"Unsupported mode: {mode!r}")

    if mode not in ("sub", "add", "beaufort"):
        raise ValueError(f"Unsupported mode: {mode!r}")
    return [[_decrypt_scalar(c_seq[j], k_row[j], mode) for j in range(len(c_seq))] for k_row in k_mat]


# =============================================================================
# 1. Selective Fehu-Skip (O(n * #Fehu) DP) over Deterministic Streams
# =============================================================================

def _dp_stream_selective_fskip(
    c_list: List[int],
    stream: Sequence[int],
    offset: int,
    mode: str,
    u_tbl: Any,
    b_tbl: Any,
) -> Tuple[List[int], List[int], float]:
    """Exact O(n * #Fehu) DP over (skip_count, prev_was_skip) for a single stream offset."""
    n = len(c_list)
    if n == 0:
        return [], [], -999.0

    states: Dict[Tuple[int, bool], Tuple[float, int]] = {}
    back: List[Dict[Tuple[int, bool], Tuple[bool, Optional[Tuple[int, bool]]]]] = [{} for _ in range(n)]

    c0 = c_list[0]
    k0 = int(stream[offset]) % M
    if c0 != 0:
        p0 = _decrypt_scalar(c0, k0, mode)
        states[(0, False)] = (0.4 * float(u_tbl[p0]), p0)
        back[0][(0, False)] = (False, None)
    else:
        states[(1, True)] = (0.4 * float(u_tbl[0]), 0)
        back[0][(1, True)] = (True, None)
        p0_ns = _decrypt_scalar(0, k0, mode)
        states[(0, False)] = (0.4 * float(u_tbl[p0_ns]), p0_ns)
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
            b_row = b_tbl[prev_p]

            if ci != 0:
                pi = _decrypt_scalar(ci, ki, mode)
                nsc = sc + 0.6 * float(b_row[pi]) + 0.4 * float(u_tbl[pi])
                st_new = (s_prev, False)
                cur = nxt.get(st_new)
                if cur is None or nsc > cur[0]:
                    nxt[st_new] = (nsc, pi)
                    nxt_back[st_new] = (False, st_prev)
            else:
                nsc_s = sc + 0.6 * float(b_row[0]) + 0.4 * float(u_tbl[0])
                st_s = (s_prev + 1, True)
                cur_s = nxt.get(st_s)
                if cur_s is None or nsc_s > cur_s[0]:
                    nxt[st_s] = (nsc_s, 0)
                    nxt_back[st_s] = (True, st_prev)

                pi_ns = _decrypt_scalar(0, ki, mode)
                nsc_ns = sc + 0.6 * float(b_row[pi_ns]) + 0.4 * float(u_tbl[pi_ns])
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
    """
    n = len(indices)
    if n == 0 or len(stream) < n or max_offset < 0:
        return []
    if _is_cancelled(cancel_event):
        return []

    u_tbl, b_tbl, _ = _get_logp_arrays(unigram_logp, bigram_logp)
    c_list = [int(x) % M for x in indices]
    s_list = [int(x) % M for x in stream]
    upper = min(int(max_offset), len(s_list) - n)
    if upper < 0:
        return []

    modes_to_run = ("sub", "add", "beaufort") if mode == "all" else (mode,)
    num_offsets = upper + 1
    always_limit = min(20, upper)
    use_np = np is not None
    c_np = np.asarray(c_list, dtype=np.int16) if use_np else None
    s_seq: Any = np.asarray(s_list, dtype=np.int16) if use_np else s_list

    results: List[Dict[str, Any]] = []
    for cur_mode in modes_to_run:
        if _is_cancelled(cancel_event):
            break

        if num_offsets <= 24:
            dp_offsets = list(range(num_offsets))
        elif use_np and c_np is not None:
            off_vec = np.arange(num_offsets, dtype=np.int32)[:, None]
            pos_vec = np.arange(n, dtype=np.int32)[None, :]
            k_noskip = s_seq[off_vec + pos_vec]
            cand_noskip = _decrypt_matrix(c_np[None, :], k_noskip, cur_mode)
            sc_noskip = _batch_score_z29(cand_noskip, u_tbl, b_tbl)

            if 0 in c_list:
                non_zero = (c_np != 0).astype(np.int32)
                k_pos_greedy = np.cumsum(non_zero) - non_zero
                k_greedy = s_seq[off_vec + k_pos_greedy[None, :]]
                cand_greedy = _decrypt_matrix(c_np[None, :], k_greedy, cur_mode)
                cand_greedy[:, c_np == 0] = 0
                sc_greedy = _batch_score_z29(cand_greedy, u_tbl, b_tbl)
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
        else:
            k_noskip_py = [s_list[off : off + n] for off in range(num_offsets)]
            cand_noskip_py = _decrypt_matrix(c_list, k_noskip_py, cur_mode)
            sc_noskip_py = _batch_score_z29(cand_noskip_py, u_tbl, b_tbl)
            if 0 in c_list:
                k_pos_greedy_py: List[int] = []
                acc = 0
                for val in c_list:
                    k_pos_greedy_py.append(acc)
                    if val != 0:
                        acc += 1
                k_greedy_py = [[s_list[off + kp] for kp in k_pos_greedy_py] for off in range(num_offsets)]
                cand_greedy_py = _decrypt_matrix(c_list, k_greedy_py, cur_mode)
                for row in cand_greedy_py:
                    for idx_c, cv in enumerate(c_list):
                        if cv == 0:
                            row[idx_c] = 0
                sc_greedy_py = _batch_score_z29(cand_greedy_py, u_tbl, b_tbl)
                combined_py = [max(a, b) for a, b in zip(sc_noskip_py, sc_greedy_py)]
            else:
                combined_py = list(sc_noskip_py)

            top_k = min(10, num_offsets)
            top_idx_py = sorted(range(num_offsets), key=lambda idx: -combined_py[idx])[:top_k]
            dp_set = set(range(always_limit + 1))
            for xi in top_idx_py:
                if xi > 20 and float(combined_py[xi]) < -4.60:
                    continue
                for delta in range(-1, 4):
                    cand_off = xi + delta
                    if 0 <= cand_off <= upper:
                        dp_set.add(cand_off)
            dp_offsets = sorted(dp_set)

        for off in dp_offsets:
            if _is_cancelled(cancel_event):
                break
            dec, skips, sc = _dp_stream_selective_fskip(c_list, s_seq, off, cur_mode, u_tbl, b_tbl)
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
    interrupter_mode: str = "NONE",
    cancel_event: Any = None,
) -> List[Dict[str, Any]]:
    """
    Plaintext-Autokey (K_i = P_{i-L}) and Ciphertext-Autokey (K_i = C_{i-L})
    grouped by primer length L, batch-scored with native_score_z29_batch and re-ranked
    with score_fn (plus optional RustNgramLM.score_batch_par) on top survivors.
    """
    n = len(indices)
    if n < 2 or not primer_words:
        return []
    if _is_cancelled(cancel_event):
        return []

    u_tbl, b_tbl, _ = _get_logp_arrays()
    c_list = [int(x) % M for x in indices]
    use_np = np is not None
    c_np = np.asarray(c_list, dtype=np.int16) if use_np else None

    buckets: Dict[int, List[Tuple[str, List[int]]]] = {}
    for word, shifts in _dedup_word_shifts(primer_words, min_len=1, max_len=max(1, n - 1)):
        buckets.setdefault(len(shifts), []).append((word, shifts))
    if not buckets:
        return []

    pool: List[Tuple[float, str, str, str, List[int], List[int]]] = []

    for L, items in buckets.items():
        if _is_cancelled(cancel_event):
            break
        words = [it[0] for it in items]
        b_count = len(words)

        if use_np and c_np is not None:
            primers = np.asarray([it[1] for it in items], dtype=np.int16)
            for mode in modes:
                if _is_cancelled(cancel_event):
                    break

                p_plain = np.empty((b_count, n), dtype=np.int16)
                p_plain[:, :L] = _decrypt_matrix(c_np[None, :L], primers, mode).astype(np.int16)
                for t in range(L, n, L):
                    end = min(n, t + L)
                    span = end - t
                    prev_p = p_plain[:, t - L : t - L + span]
                    p_plain[:, t:end] = _decrypt_matrix(c_np[None, t:end], prev_p, mode).astype(np.int16)

                sc_plain = _batch_score_z29(p_plain.astype(np.uint8), u_tbl, b_tbl)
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
                        p_plain[i].tolist(),
                    ))

                p_cipher = np.empty((b_count, n), dtype=np.uint8)
                p_cipher[:, :L] = _decrypt_matrix(c_np[None, :L], primers, mode)
                if n > L:
                    tail = _decrypt_matrix(c_np[None, L:], c_np[None, :-L], mode)
                    p_cipher[:, L:] = np.broadcast_to(tail, (b_count, n - L))

                sc_cipher = _batch_score_z29(p_cipher, u_tbl, b_tbl)
                top_c_idx = np.argpartition(sc_cipher, -keep_k)[-keep_k:]
                for idx in top_c_idx:
                    i = int(idx)
                    pool.append((
                        float(sc_cipher[i]),
                        "CIPHERTEXT_AUTOKEY",
                        mode,
                        words[i],
                        items[i][1],
                        p_cipher[i].tolist(),
                    ))
        else:
            primers_py = [it[1] for it in items]
            for mode in modes:
                if _is_cancelled(cancel_event):
                    break
                p_plain_py: List[List[int]] = []
                for pr in primers_py:
                    row = [_decrypt_scalar(c_list[t], pr[t], mode) for t in range(L)]
                    for t in range(L, n):
                        row.append(_decrypt_scalar(c_list[t], row[t - L], mode))
                    p_plain_py.append(row)

                sc_plain_py = _batch_score_z29(p_plain_py, u_tbl, b_tbl)
                keep_k = min(8, b_count)
                for i in sorted(range(b_count), key=lambda idx: -sc_plain_py[idx])[:keep_k]:
                    pool.append((
                        float(sc_plain_py[i]),
                        "PLAINTEXT_AUTOKEY",
                        mode,
                        words[i],
                        items[i][1],
                        p_plain_py[i],
                    ))

                tail_py = [_decrypt_scalar(c_list[t], c_list[t - L], mode) for t in range(L, n)]
                p_cipher_py = [
                    [_decrypt_scalar(c_list[t], pr[t], mode) for t in range(L)] + tail_py
                    for pr in primers_py
                ]
                sc_cipher_py = _batch_score_z29(p_cipher_py, u_tbl, b_tbl)
                for i in sorted(range(b_count), key=lambda idx: -sc_cipher_py[idx])[:keep_k]:
                    pool.append((
                        float(sc_cipher_py[i]),
                        "CIPHERTEXT_AUTOKEY",
                        mode,
                        words[i],
                        items[i][1],
                        p_cipher_py[i],
                    ))

    if not pool:
        return []

    pool.sort(key=lambda x: -x[0])
    survivors = pool[:48]
    c_imode = str(interrupter_mode or "NONE").strip().upper()

    rust_par_scores: Optional[List[float]] = None
    try:
        from ciphers.rust_accel import is_rust_available

        if is_rust_available() and survivors:
            from ciphers.spectral_masc import build_high_order_z29_lm

            lm_obj = build_high_order_z29_lm(order=5, cache_dir=None)
            rust_lm = getattr(lm_obj, "_rust_lm", None)
            if rust_lm is not None and hasattr(rust_lm, "score_batch_par"):
                rust_par_scores = [float(v) for v in rust_lm.score_batch_par([s[5] for s in survivors])]
    except Exception:
        rust_par_scores = None

    results: List[Dict[str, Any]] = []
    for idx_s, (_, method, mode, primer, shifts, dec_list) in enumerate(survivors):
        if _is_cancelled(cancel_event):
            break
        sc = float(score_fn(dec_list))
        entry: Dict[str, Any] = {
            "method": method,
            "mode": mode,
            "primer": primer,
            "key_shifts": list(shifts),
            "dec_indices": dec_list,
            "score": round(sc, 4),
            "interrupter_mode": c_imode,
        }
        if rust_par_scores is not None:
            entry["rust_lm_score"] = round(rust_par_scores[idx_s], 4)
        results.append(entry)

    results.sort(key=lambda r: -r["score"])
    return results[:15]


# =============================================================================
# 3. Transposition Sweeps (Columnar, Rail-Fence, Reversals)
# =============================================================================

def _columnar_gather_indices(n: int, w: int, perms: List[Tuple[int, ...]]) -> Any:
    """
    Build gather index matrix of shape (len(perms), n) such that
    plaintext = ciphertext[gather_idx] for columnar transposition of width w.
    """
    rows = (n + w - 1) // w
    rem = n % w
    col_lens = [rows if (rem == 0 or col < rem) else (rows - 1) for col in range(w)]

    if np is not None:
        gather = np.empty((len(perms), n), dtype=np.int32)
        for p_idx, perm in enumerate(perms):
            pos = 0
            for col in perm:
                clen = col_lens[col]
                for r in range(clen):
                    gather[p_idx, r * w + col] = pos + r
                pos += clen
        return gather

    gather_py: List[List[int]] = []
    for perm in perms:
        row_g = [0] * n
        pos = 0
        for col in perm:
            clen = col_lens[col]
            for r in range(clen):
                row_g[r * w + col] = pos + r
            pos += clen
        gather_py.append(row_g)
    return gather_py


def _keyword_to_perm(word: str) -> Optional[Tuple[int, ...]]:
    """Convert keyword to column permutation using Futhorc rune order (ties broken left-to-right)."""
    shifts = word_to_rune_indices(word)
    if not shifts:
        return None
    order = sorted(range(len(shifts)), key=lambda i: (shifts[i], i))
    return tuple(order)


def _rail_fence_decrypt_indices(n: int, rails: int, phase: int) -> Any:
    """Return gather indices for Rail-Fence decryption with given rail count and phase."""
    cycle = 2 * (rails - 1)
    buckets: List[List[int]] = [[] for _ in range(rails)]
    for i in range(n):
        t = (i + phase) % cycle
        r = t if t < rails else cycle - t
        buckets[r].append(i)

    gather_py = [0] * n
    c_pos = 0
    for r in range(rails):
        for p_pos in buckets[r]:
            gather_py[p_pos] = c_pos
            c_pos += 1
    if np is not None:
        return np.asarray(gather_py, dtype=np.int32)
    return gather_py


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
    n = len(indices)
    if n < 4:
        return []
    if _is_cancelled(cancel_event):
        return []

    u_tbl, b_tbl, _ = _get_logp_arrays()
    c_list = [int(x) % M for x in indices]
    use_np = np is not None
    c_np = np.asarray(c_list, dtype=np.uint8) if use_np else None
    pool: List[Tuple[float, str, str, int, List[int]]] = []

    def _eval_batch(cand_mat: Any) -> List[float]:
        sc = _batch_score_z29(cand_mat, u_tbl, b_tbl)
        return sc.tolist() if use_np and isinstance(sc, np.ndarray) else list(sc)

    # 1. Columnar transposition: exhaustive w in 2..7
    for w in range(2, min(8, n)):
        if _is_cancelled(cancel_event):
            break
        perms = list(itertools.permutations(range(w)))
        gather = _columnar_gather_indices(n, w, perms)
        cands: Any = c_np[gather] if (use_np and c_np is not None) else [[c_list[g] for g in row] for row in gather]
        scores = _eval_batch(cands)
        keep_k = min(6, len(perms))
        for i in sorted(range(len(perms)), key=lambda idx: -scores[idx])[:keep_k]:
            perm_str = ",".join(str(x) for x in perms[i])
            dec_row = cands[i].tolist() if use_np and isinstance(cands, np.ndarray) else cands[i]
            pool.append((float(scores[i]), "COLUMNAR_TRANSPOSITION", perm_str, w, dec_row))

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
        cands = c_np[gather] if (use_np and c_np is not None) else [[c_list[g] for g in row] for row in gather]
        scores = _eval_batch(cands)
        keep_k = min(6, len(perms))
        for i in sorted(range(len(perms)), key=lambda idx: -scores[idx])[:keep_k]:
            perm = perms[i]
            label = f"{p_map[perm]} ({','.join(str(x) for x in perm)})"
            dec_row = cands[i].tolist() if use_np and isinstance(cands, np.ndarray) else cands[i]
            pool.append((float(scores[i]), "COLUMNAR_TRANSPOSITION", label, w, dec_row))

    # 3. Rail-Fence: r in 2..12 across phase offsets
    rf_cands: List[Any] = []
    rf_meta: List[Tuple[str, int]] = []
    for r in range(2, min(13, n)):
        if _is_cancelled(cancel_event):
            break
        cycle = 2 * (r - 1)
        for phase in range(cycle):
            gather = _rail_fence_decrypt_indices(n, r, phase)
            row = c_np[gather] if (use_np and c_np is not None) else [c_list[g] for g in gather]
            rf_cands.append(row)
            rf_meta.append((f"rails={r},phase={phase}", r))

    if rf_cands and not _is_cancelled(cancel_event):
        rf_mat = np.stack(rf_cands, axis=0) if use_np else rf_cands
        rf_scores = _eval_batch(rf_mat)
        keep_k = min(8, len(rf_cands))
        for i in sorted(range(len(rf_cands)), key=lambda idx: -rf_scores[idx])[:keep_k]:
            label, r_val = rf_meta[i]
            dec_row = rf_mat[i].tolist() if use_np and isinstance(rf_mat, np.ndarray) else rf_mat[i]
            pool.append((float(rf_scores[i]), "RAIL_FENCE", label, r_val, dec_row))

    # 4. Global reversal, regular block reversal, and word-segment reversal
    rev_cands: List[Tuple[str, str, int, List[int]]] = [
        ("GLOBAL_REVERSAL", "REVERSE", n, c_list[::-1]),
    ]
    for b_size in range(2, min(17, n // 2 + 1)):
        arr = list(c_list)
        for start in range(0, n, b_size):
            end = min(n, start + b_size)
            arr[start:end] = arr[start:end][::-1]
        rev_cands.append(("BLOCK_REVERSAL", f"block={b_size}", b_size, arr))

    if word_bounds:
        splits = [0] + sorted({int(b) for b in word_bounds if 0 < int(b) < n}) + [n]
        arr_w = list(c_list)
        for a, b in zip(splits[:-1], splits[1:]):
            arr_w[a:b] = arr_w[a:b][::-1]
        rev_cands.append(("WORD_SEGMENT_REVERSAL", f"words={len(splits) - 1}", len(splits) - 1, arr_w))

    if rev_cands and not _is_cancelled(cancel_event):
        rev_mat = np.asarray([x[3] for x in rev_cands], dtype=np.uint8) if use_np else [x[3] for x in rev_cands]
        rev_scores = _eval_batch(rev_mat)
        for i, (method, key_latin, period, arr) in enumerate(rev_cands):
            pool.append((float(rev_scores[i]), method, key_latin, period, arr))

    if not pool:
        return []

    pool.sort(key=lambda x: -x[0])
    results: List[Dict[str, Any]] = []
    for _, method, key_latin, period, dec_list in pool[:40]:
        if _is_cancelled(cancel_event):
            break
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

def _build_keyword_masc_maps(keyword_list: Sequence[str]) -> List[Tuple[str, Any]]:
    """Build forward and reversed keyword-derived Z29 decryption maps (c -> p)."""
    seen: set[bytes] = set()
    maps: List[Tuple[str, Any]] = []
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
            dec_py = [0] * M
            for p_idx, c_idx in enumerate(alpha):
                dec_py[c_idx] = p_idx
            raw = bytes(dec_py)
            if raw not in seen:
                seen.add(raw)
                dec_val: Any = np.asarray(dec_py, dtype=np.uint8) if np is not None else dec_py
                maps.append((f"{word}_{suffix}", dec_val))
    return maps


def _masc_sa_delta(
    cur_map: Any,
    a: int,
    b: int,
    c_uni: Any,
    c_bi: Any,
    u_arr: Any,
    b_arr: Any,
    w_u: float,
    w_b: float,
    w_t: float,
    other_mask: Any,
    tri_c1: Optional[Any] = None,
    tri_c2: Optional[Any] = None,
    tri_c3: Optional[Any] = None,
    tri_w: Optional[Any] = None,
    t_arr: Optional[Any] = None,
    tri_adj_idx: Optional[List[Any]] = None,
) -> float:
    """Compute O(29 + deg_tri) objective delta for swapping cur_map[a] and cur_map[b]."""
    pa = int(cur_map[a])
    pb = int(cur_map[b])

    du = float(
        c_uni[a] * (u_arr[pb] - u_arr[pa])
        + c_uni[b] * (u_arr[pa] - u_arr[pb])
    )

    if np is not None and isinstance(cur_map, np.ndarray):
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

    db_terms: List[float] = [
        c_bi[a][a] * (b_arr[pb][pb] - b_arr[pa][pa]),
        c_bi[b][b] * (b_arr[pa][pa] - b_arr[pb][pb]),
        c_bi[a][b] * (b_arr[pb][pa] - b_arr[pa][pb]),
        c_bi[b][a] * (b_arr[pa][pb] - b_arr[pb][pa]),
    ]
    for k in range(M):
        if k == a or k == b:
            continue
        pk = int(cur_map[k])
        db_terms.append(c_bi[a][k] * (b_arr[pb][pk] - b_arr[pa][pk]))
        db_terms.append(c_bi[b][k] * (b_arr[pa][pk] - b_arr[pb][pk]))
        db_terms.append(c_bi[k][a] * (b_arr[pk][pb] - b_arr[pk][pa]))
        db_terms.append(c_bi[k][b] * (b_arr[pk][pa] - b_arr[pk][pb]))
    db = math.fsum(db_terms)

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
        t_idx_set = set(tri_adj_idx[a]) | set(tri_adj_idx[b])
        if t_idx_set:
            dt_terms: List[float] = []
            for ti in t_idx_set:
                x1, x2, x3 = tri_c1[ti], tri_c2[ti], tri_c3[ti]
                old_v = t_arr[cur_map[x1]][cur_map[x2]][cur_map[x3]]
                cur_map[a], cur_map[b] = pb, pa
                new_v = t_arr[cur_map[x1]][cur_map[x2]][cur_map[x3]]
                cur_map[a], cur_map[b] = pa, pb
                dt_terms.append(tri_w[ti] * (new_v - old_v))
            dt = math.fsum(dt_terms)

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
    plus C99/NumPy/pure-Python simulated annealing over 29-symbol permutations (tier=2).
    """
    n = len(indices)
    if n < 2:
        return []
    if _is_cancelled(cancel_event):
        return []

    u_tbl, b_tbl, t_tbl = _get_logp_arrays(unigram_logp, bigram_logp, trigram_logp)
    c_list = [int(x) % M for x in indices]
    use_np = np is not None
    c_np = np.asarray(c_list, dtype=np.uint8) if use_np else None
    results: List[Dict[str, Any]] = []

    # --- Tier 1: Keyword-derived MASC ---
    kw_maps = _build_keyword_masc_maps(keyword_list)
    if kw_maps:
        if use_np and c_np is not None:
            map_mat = np.stack([m[1] for m in kw_maps], axis=0)
            cands = map_mat[:, c_np]
            kw_scores = _batch_score_z29(cands, u_tbl, b_tbl)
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
        else:
            cands_py = [[m[1][cv] for cv in c_list] for m in kw_maps]
            kw_scores_py = _batch_score_z29(cands_py, u_tbl, b_tbl)
            keep_k = min(12, len(kw_maps))
            for i in sorted(range(len(kw_maps)), key=lambda idx: -kw_scores_py[idx])[:keep_k]:
                if _is_cancelled(cancel_event):
                    break
                label, dec_map = kw_maps[i]
                dec_list = cands_py[i]
                sc = float(score_fn(dec_list)) if score_fn is not None else float(kw_scores_py[i])
                results.append({
                    "method": "MASC_KEYWORD",
                    "key_latin": label,
                    "key_shifts": list(dec_map),
                    "dec_indices": dec_list,
                    "score": round(sc, 4),
                    "tier": 1,
                })

    # --- Tier 2: Simulated Annealing / Hill-Climbing over Z29 Permutations ---
    if restarts > 0 and steps > 0 and not _is_cancelled(cancel_event):
        c_uni_py = [0.0] * M
        for cv in c_list:
            c_uni_py[cv] += 1.0 / n
        c_bi_py = [[0.0] * M for _ in range(M)]
        denom_bi = float(max(1, n - 1))
        for i in range(n - 1):
            c_bi_py[c_list[i]][c_list[i + 1]] += 1.0 / denom_bi

        if t_tbl is not None and n >= 3:
            tri_counts: Dict[Tuple[int, int, int], int] = {}
            for i in range(n - 2):
                key = (c_list[i], c_list[i + 1], c_list[i + 2])
                tri_counts[key] = tri_counts.get(key, 0) + 1
            tri_items = sorted(tri_counts.items())
            tri_c1_py = [k[0] for k, _ in tri_items]
            tri_c2_py = [k[1] for k, _ in tri_items]
            tri_c3_py = [k[2] for k, _ in tri_items]
            tri_w_py = [cnt / float(n - 2) for _, cnt in tri_items]
            w_u, w_b, w_t = 0.25, 0.45, 0.30
        else:
            tri_c1_py = tri_c2_py = tri_c3_py = []
            tri_w_py = []
            w_u, w_b, w_t = 0.30, 0.70, 0.0

        h_target = min(4.18, 4.18 - 28.0 / (2.0 * max(1, n) * math.log(2.0)))

        # Unify RNG across NumPy and pure-Python backends
        rng = random.Random(seed)
        cipher_rank = sorted(range(M), key=lambda idx: (-c_uni_py[idx], idx))
        u_flat_py = [float(u_tbl[i]) for i in range(M)]
        plain_rank = sorted(range(M), key=lambda idx: (-u_flat_py[idx], idx))
        freq_init_py = [0] * M
        for cr, pr in zip(cipher_rank, plain_rank):
            freq_init_py[cr] = pr

        b_flat_py = [float(b_tbl[r][c]) for r in range(M) for c in range(M)]
        c_bi_flat_py = [c_bi_py[r][c] for r in range(M) for c in range(M)]
        t_flat_py = (
            [float(t_tbl[i][j][k]) for i in range(M) for j in range(M) for k in range(M)]
            if t_tbl is not None
            else None
        )

        if use_np:
            c_uni_np = np.asarray(c_uni_py, dtype=np.float64)
            c_bi_np = np.asarray(c_bi_py, dtype=np.float64)
            tri_c1_np = np.asarray(tri_c1_py, dtype=np.uint8) if tri_c1_py else None
            tri_c2_np = np.asarray(tri_c2_py, dtype=np.uint8) if tri_c2_py else None
            tri_c3_np = np.asarray(tri_c3_py, dtype=np.uint8) if tri_c3_py else None
            tri_w_np = np.asarray(tri_w_py, dtype=np.float64) if tri_w_py else None
            other_mask = np.ones(M, dtype=bool)
            tri_adj_idx_np = (
                [np.flatnonzero((tri_c1_np == s) | (tri_c2_np == s) | (tri_c3_np == s)) for s in range(M)]
                if (t_tbl is not None and tri_c1_np is not None)
                else None
            )

        def _obj_py(dmap: Sequence[int]) -> float:
            val = w_u * math.fsum(c_uni_py[i] * u_flat_py[dmap[i]] for i in range(M))
            val += w_b * math.fsum(
                c_bi_py[r][c] * b_tbl[dmap[r]][dmap[c]]
                for r in range(M)
                for c in range(M)
                if c_bi_py[r][c] != 0.0
            )
            if t_tbl is not None and tri_w_py:
                val += w_t * math.fsum(
                    tri_w_py[ti] * t_tbl[dmap[tri_c1_py[ti]]][dmap[tri_c2_py[ti]]][dmap[tri_c3_py[ti]]]
                    for ti in range(len(tri_w_py))
                )
            if entropy_reg > 0.0:
                p_emp = [0.0] * M
                for ci in range(M):
                    p_emp[dmap[ci]] += c_uni_py[ci]
                h_emp = -math.fsum(p * math.log2(p) for p in p_emp if p > 0.0)
                val -= entropy_reg * max(0.0, h_target - h_emp)
            return val

        tri_adj_idx_py = (
            [
                [ti for ti in range(len(tri_w_py)) if tri_c1_py[ti] == s or tri_c2_py[ti] == s or tri_c3_py[ti] == s]
                for s in range(M)
            ]
            if (t_tbl is not None and tri_w_py)
            else None
        )

        sa_candidates: List[Tuple[float, List[int]]] = []
        t_start = 0.15
        t_end = 0.002
        use_native = is_native_available()

        for r in range(restarts):
            if _is_cancelled(cancel_event):
                break
            if r == 0:
                cur_map_py = list(freq_init_py)
            else:
                cur_map_py = list(range(M))
                rng.shuffle(cur_map_py)
            restart_seed = rng.randrange(0, 2**63 - 1)

            if use_native:
                native_out = native_masc_sa_kernel(
                    c_uni_py,
                    c_bi_flat_py,
                    tri_c1_py,
                    tri_c2_py,
                    tri_c3_py,
                    tri_w_py,
                    u_flat_py,
                    b_flat_py,
                    t_flat_py,
                    w_u,
                    w_b,
                    w_t,
                    entropy_reg,
                    h_target,
                    cur_map_py,
                    steps,
                    t_start,
                    t_end,
                    restart_seed,
                )
                if native_out is not None:
                    best_val, best_map_list = native_out
                    sa_candidates.append((best_val, best_map_list))
                    continue

            if use_np:
                cur_map_arr = np.asarray(cur_map_py, dtype=np.uint8)
                cur_val = _obj_py(cur_map_arr.tolist())
                best_map_list = cur_map_arr.tolist()
                best_val = cur_val
                accepted_count = 0
                for step in range(steps):
                    a = rng.randrange(M)
                    b = rng.randrange(M - 1)
                    if b >= a:
                        b += 1
                    delta = _masc_sa_delta(
                        cur_map_arr,
                        a,
                        b,
                        c_uni_np,
                        c_bi_np,
                        u_tbl,
                        b_tbl,
                        w_u,
                        w_b,
                        w_t,
                        other_mask,
                        tri_c1_np,
                        tri_c2_np,
                        tri_c3_np,
                        tri_w_np,
                        t_tbl,
                        tri_adj_idx_np,
                    )
                    if delta >= 0.0:
                        accept = True
                    else:
                        temp = t_start * ((t_end / t_start) ** (step / max(1, steps - 1)))
                        accept = rng.random() < math.exp(delta / temp)
                    if accept:
                        cur_map_arr[a], cur_map_arr[b] = cur_map_arr[b], cur_map_arr[a]
                        cur_val += delta
                        accepted_count += 1
                        if (accepted_count & 1023) == 0:
                            cur_val = _obj_py(cur_map_arr.tolist())
                        if cur_val > best_val:
                            best_val = cur_val
                            best_map_list = cur_map_arr.tolist()
                sa_candidates.append((best_val, best_map_list))
            else:
                cur_val = _obj_py(cur_map_py)
                best_map_list = list(cur_map_py)
                best_val = cur_val
                accepted_count = 0
                for step in range(steps):
                    a = rng.randrange(M)
                    b = rng.randrange(M - 1)
                    if b >= a:
                        b += 1
                    delta = _masc_sa_delta(
                        cur_map_py,
                        a,
                        b,
                        c_uni_py,
                        c_bi_py,
                        u_tbl,
                        b_tbl,
                        w_u,
                        w_b,
                        w_t,
                        None,
                        tri_c1_py,
                        tri_c2_py,
                        tri_c3_py,
                        tri_w_py,
                        t_tbl,
                        tri_adj_idx_py,
                    )
                    if delta >= 0.0:
                        accept = True
                    else:
                        temp = t_start * ((t_end / t_start) ** (step / max(1, steps - 1)))
                        accept = rng.random() < math.exp(delta / temp)
                    if accept:
                        cur_map_py[a], cur_map_py[b] = cur_map_py[b], cur_map_py[a]
                        cur_val += delta
                        accepted_count += 1
                        if (accepted_count & 1023) == 0:
                            cur_val = _obj_py(cur_map_py)
                        if cur_val > best_val:
                            best_val = cur_val
                            best_map_list = list(cur_map_py)
                sa_candidates.append((best_val, best_map_list))

        sa_candidates.sort(key=lambda x: -x[0])
        seen_maps: set[bytes] = set()
        for _, dmap_list in sa_candidates[:4]:
            raw = bytes(dmap_list)
            if raw in seen_maps:
                continue
            seen_maps.add(raw)
            dec_list = [dmap_list[cv] for cv in c_list]
            sc = float(score_fn(dec_list)) if score_fn is not None else float(_obj_py(dmap_list))
            results.append({
                "method": "MASC_SIMULATED_ANNEALING",
                "key_latin": _shifts_to_latin(dmap_list),
                "key_shifts": dmap_list,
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
    n = len(indices)
    if n < 2 or not word_list:
        return []
    if _is_cancelled(cancel_event):
        return []

    u_tbl, b_tbl, _ = _get_logp_arrays()
    c_list = [int(x) % M for x in indices]
    use_np = np is not None
    c_np = np.asarray(c_list, dtype=np.int32) if use_np else None

    buckets: Dict[int, List[Tuple[str, List[int]]]] = {}
    for word, shifts in _dedup_word_shifts(word_list, min_len=1, max_len=24):
        buckets.setdefault(len(shifts), []).append((word, shifts))
    if not buckets:
        return []

    pool: List[Tuple[float, str, str, List[int], int, str, List[int]]] = []

    if use_np and c_np is not None:
        pos_vec = np.arange(n, dtype=np.int32)
        d_vec = np.arange(1, M, dtype=np.int32)[:, None]

        for L, items in buckets.items():
            if _is_cancelled(cancel_event):
                break
            words = [it[0] for it in items]
            key_mat = np.asarray([it[1] for it in items], dtype=np.int16)
            base_k = key_mat[:, pos_vec % L]

            per_rune_delta = (d_vec * pos_vec[None, :]) % M
            per_block_delta = (d_vec * (pos_vec[None, :] // L)) % M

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
                        scores = _batch_score_z29(cands, u_tbl, b_tbl)
                        best_i = int(np.argmax(scores))
                        pool.append((
                            float(scores[best_i]),
                            prog_name,
                            f"{words[best_i]}+d{d_val}",
                            items[best_i][1],
                            L,
                            cipher_mode,
                            cands[best_i].tolist(),
                        ))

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
            key_mat = np.asarray([it[1] for it in items], dtype=np.int16)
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
                    scores = _batch_score_z29(cands, u_tbl, b_tbl)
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
                            cands[i].tolist(),
                        ))
    else:
        for L, items in buckets.items():
            if _is_cancelled(cancel_event):
                break
            words = [it[0] for it in items]
            shifts_list = [it[1] for it in items]
            base_k_py = [[sh[pos % L] for pos in range(n)] for sh in shifts_list]

            for prog_name, is_block in (
                ("TRITHEMIUS_PROGRESSIVE_RUNE", False),
                ("TRITHEMIUS_PROGRESSIVE_BLOCK", True),
            ):
                for d_val in range(1, M):
                    if _is_cancelled(cancel_event):
                        break
                    deltas = [((pos // L) * d_val) % M if is_block else (pos * d_val) % M for pos in range(n)]
                    k_eff_py = [[(bk[pos] + deltas[pos]) % M for pos in range(n)] for bk in base_k_py]
                    for cipher_mode in ("sub", "beaufort", "add"):
                        cands_py = _decrypt_matrix(c_list, k_eff_py, cipher_mode)
                        scores_py = _batch_score_z29(cands_py, u_tbl, b_tbl)
                        best_i = max(range(len(scores_py)), key=lambda idx: scores_py[idx])
                        pool.append((
                            float(scores_py[best_i]),
                            prog_name,
                            f"{words[best_i]}+d{d_val}",
                            shifts_list[best_i],
                            L,
                            cipher_mode,
                            cands_py[best_i],
                        ))

        splits = [0] + sorted({int(b) for b in word_bounds if 0 < int(b) < n}) + [n]
        word_idx_py = [0] * n
        rel_pos_py = [0] * n
        for w_idx, (a, b) in enumerate(zip(splits[:-1], splits[1:])):
            for pos in range(a, b):
                word_idx_py[pos] = w_idx
                rel_pos_py[pos] = pos - a

        for L, items in buckets.items():
            if _is_cancelled(cancel_event):
                break
            words = [it[0] for it in items]
            shifts_list = [it[1] for it in items]
            k_reset_py = [[sh[rel_pos_py[pos] % L] for pos in range(n)] for sh in shifts_list]
            k_step_rot_py = [[sh[(rel_pos_py[pos] + word_idx_py[pos]) % L] for pos in range(n)] for sh in shifts_list]
            k_step_shift_py = [[(kr[pos] + word_idx_py[pos]) % M for pos in range(n)] for kr in k_reset_py]

            for wr_name, k_mat_py in (
                ("WORD_RESET", k_reset_py),
                ("WORD_STEP_ROT", k_step_rot_py),
                ("WORD_STEP_SHIFT", k_step_shift_py),
            ):
                for cipher_mode in ("sub", "beaufort", "add"):
                    cands_py = _decrypt_matrix(c_list, k_mat_py, cipher_mode)
                    scores_py = _batch_score_z29(cands_py, u_tbl, b_tbl)
                    keep_k = min(6, len(words))
                    for i in sorted(range(len(words)), key=lambda idx: -scores_py[idx])[:keep_k]:
                        pool.append((
                            float(scores_py[i]),
                            wr_name,
                            words[i],
                            shifts_list[i],
                            L,
                            cipher_mode,
                            cands_py[i],
                        ))

    if not pool:
        return []

    pool.sort(key=lambda x: -x[0])
    results: List[Dict[str, Any]] = []
    for _, method, key_latin, shifts, period, cipher_mode, dec_list in pool[:48]:
        if _is_cancelled(cancel_event):
            break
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
