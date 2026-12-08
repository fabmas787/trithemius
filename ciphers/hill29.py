"""
Ciphertext-Only Projective Hill Solver (GL_d(F_29), d=2..4), Known-Plaintext Hill/Affine,
and Single-Pass O(N^2) Berlekamp-Massey Linear Complexity Profiler over GF(29).
"""

from __future__ import annotations

import functools
import itertools
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

try:
    import numpy as np
except ImportError:
    np = None  # type: ignore[assignment]

M = 29


def _require_numpy(fn_name: str) -> Any:
    """Return numpy module or raise a clear ImportError when numpy is unavailable."""
    if np is None:
        raise ImportError(f"numpy is required for {fn_name}")
    return np


@functools.lru_cache(maxsize=8)
def projective_rows_f29(dim: int) -> np.ndarray:
    """
    Generate canonical projective row representatives in P^{dim-1}(F_29)
    with first non-zero coordinate normalized to 1:
    - dim=2: 30 vectors
    - dim=3: 871 vectors
    - dim=4: 25,260 vectors
    """
    _require_numpy("projective_rows_f29")
    if dim < 1:
        raise ValueError("dim must be >= 1")
    rows: List[Tuple[int, ...]] = []
    for leading_zeros in range(dim):
        prefix = (0,) * leading_zeros + (1,)
        tail_len = dim - leading_zeros - 1
        for tail in itertools.product(range(M), repeat=tail_len):
            rows.append(prefix + tail)
    return np.asarray(rows, dtype=np.int16)


def f29_matrix_det_inv(mat: Sequence[Sequence[int]]) -> Tuple[int, Optional[np.ndarray]]:
    """Compute exact determinant mod 29 and Gauss-Jordan inverse over GF(29) if invertible."""
    _require_numpy("f29_matrix_det_inv")
    from ciphers.taxonomy import mod_inverse_gf29

    d = len(mat)
    if d == 0 or any(len(row) != d for row in mat):
        raise ValueError("Matrix must be non-empty and square")

    aug = [[int(mat[r][c]) % M for c in range(d)] + [1 if r == c else 0 for c in range(d)] for r in range(d)]
    det = 1

    for col in range(d):
        pivot = None
        for r in range(col, d):
            if aug[r][col] % M != 0:
                pivot = r
                break
        if pivot is None:
            return 0, None
        if pivot != col:
            aug[col], aug[pivot] = aug[pivot], aug[col]
            det = (-det) % M

        piv_val = aug[col][col] % M
        det = (det * piv_val) % M
        inv_piv = mod_inverse_gf29(piv_val)
        aug[col] = [(v * inv_piv) % M for v in aug[col]]

        for r in range(d):
            if r == col:
                continue
            factor = aug[r][col] % M
            if factor != 0:
                row_piv = aug[col]
                aug[r] = [(aug[r][c] - factor * row_piv[c]) % M for c in range(2 * d)]

    inv_mat = np.asarray([row[d:] for row in aug], dtype=np.int64) % M
    return det % M, inv_mat


def _rank_f29(rows: Sequence[Sequence[int]], dim: int) -> int:
    """Compute exact row rank over GF(29)."""
    from ciphers.taxonomy import mod_inverse_gf29

    mat = [[int(x) % M for x in r] for r in rows]
    rank = 0
    for col in range(dim):
        piv = None
        for r in range(rank, len(mat)):
            if mat[r][col] != 0:
                piv = r
                break
        if piv is None:
            continue
        mat[rank], mat[piv] = mat[piv], mat[rank]
        inv_p = mod_inverse_gf29(mat[rank][col])
        mat[rank] = [(v * inv_p) % M for v in mat[rank]]
        for r in range(rank + 1, len(mat)):
            f = mat[r][col]
            if f != 0:
                mat[r] = [(mat[r][c] - f * mat[rank][c]) % M for c in range(dim)]
        rank += 1
    return rank


@functools.lru_cache(maxsize=1)
def _get_scoring_tables() -> Tuple[np.ndarray, np.ndarray]:
    _require_numpy("_get_scoring_tables")
    from ciphers.taxonomy import RUNIC_BIGRAM_LOGP, RUNIC_UNIGRAM_LOGP

    return (
        np.asarray(RUNIC_UNIGRAM_LOGP, dtype=np.float64),
        np.asarray(RUNIC_BIGRAM_LOGP, dtype=np.float64),
    )


def _assemble_hill_cycles_beam(
    col_rows: np.ndarray,
    col_vecs: np.ndarray,
    col_u_scores: np.ndarray,
    dim: int,
    b_np: np.ndarray,
    beam_width: int = 64,
) -> List[Tuple[float, Tuple[int, ...]]]:
    """
    Directed bigram graph beam assembly of d linearly independent rows in O(M^2 * beam_width),
    avoiding O(M^d) brute-force enumeration for d >= 3.
    """
    m_cols, n_blocks = col_vecs.shape
    if m_cols < dim or n_blocks == 0:
        return []

    w_in = np.zeros((m_cols, m_cols), dtype=np.float64)
    w_wrap = np.zeros((m_cols, m_cols), dtype=np.float64)
    for u in range(m_cols):
        y_u = col_vecs[u]
        w_in[u] = b_np[y_u[None, :], col_vecs].mean(axis=1)
        if n_blocks > 1:
            w_wrap[u] = b_np[y_u[None, :-1], col_vecs[:, 1:]].mean(axis=1)

    beam: List[Tuple[float, Tuple[int, ...]]] = [
        (float(col_u_scores[u]), (u,)) for u in range(m_cols)
    ]
    beam.sort(key=lambda x: -x[0])
    beam = beam[:beam_width]

    for step in range(1, dim):
        nxt: Dict[Tuple[int, ...], float] = {}
        is_last = step == dim - 1
        for sc_so_far, path in beam:
            last_u = path[-1]
            used = set(path)
            for v in range(m_cols):
                if v in used:
                    continue
                new_path = path + (v,)
                if _rank_f29(col_rows[list(new_path)], dim) < len(new_path):
                    continue
                new_sc = sc_so_far + float(w_in[last_u, v]) + float(col_u_scores[v]) * 0.25
                if is_last:
                    new_sc += float(w_wrap[v, path[0]])
                prev_best = nxt.get(new_path)
                if prev_best is None or new_sc > prev_best:
                    nxt[new_path] = new_sc
        ranked = sorted(((sc, p) for p, sc in nxt.items()), key=lambda x: -x[0])
        beam = ranked[:beam_width]
        if not beam:
            break

    return beam


def sweep_hill_ciphertext_only(
    cipher: Sequence[int],
    dim: int = 2,
    top_rows: int = 40,
    allow_affine: bool = True,
    phase_offsets: Sequence[int] = (0,),
    chunk_size: int = 2048,
    top_k: int = 5,
    cancel_event: Optional[threading.Event] = None,
    progress_callback: Optional[Callable[[Any], None]] = None,
) -> Dict[str, Any]:
    """
    Ciphertext-only projective Hill / Affine Hill solver over GF(29).
    Stage 1: Projective IoC ranking across P^{dim-1}(F_29) (invariant to scalar & affine shift).
    Stage 2: Recover scalar lambda in 1..28 and shift v in 0..28 on top projective rows.
    Stage 3: Directed bigram graph assembly into invertible K^{-1} in GL_dim(F_29).
    """
    _require_numpy("sweep_hill_ciphertext_only")
    from ciphers.taxonomy import score_composite_runes

    n = len(cipher)
    if dim < 2 or n < dim * 3:
        return {"candidates": [], "n_tested_hypotheses": 0, "dim": dim, "cancelled": False}

    u_np, b_np = _get_scoring_tables()
    c_arr = np.asarray([int(x) % M for x in cipher], dtype=np.int16)
    proj = projective_rows_f29(dim)
    n_proj = len(proj)
    scalars = np.arange(1, M, dtype=np.int16)[:, None]
    shifts = np.arange(M, dtype=np.int16)[:, None]

    candidates: List[Dict[str, Any]] = []
    n_tested = 0
    cancelled = False
    last_emit = time.monotonic()

    for phase in phase_offsets:
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            break
        usable = ((n - phase) // dim) * dim
        if usable < dim * 3:
            continue

        blocks = c_arr[phase : phase + usable].reshape(-1, dim)
        n_blocks = len(blocks)
        denom = float(n_blocks * (n_blocks - 1))

        # Stage 1: Chunked projective IoC screening
        all_iocs = np.empty(n_proj, dtype=np.float64)
        for start in range(0, n_proj, chunk_size):
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                break
            if progress_callback is not None:
                now = time.monotonic()
                if now - last_emit >= 0.10:
                    last_emit = now
                    try:
                        progress_callback({"phase": f"hill29_d{dim}", "completed": start, "total": n_proj})
                    except Exception:
                        pass
            end = min(n_proj, start + chunk_size)
            proj_chunk = proj[start:end]
            y_mat = (proj_chunk @ blocks.T) % M  # (C, n_blocks)
            coinc = np.zeros(end - start, dtype=np.float64)
            for s in range(M):
                cnt = (y_mat == s).sum(axis=1, dtype=np.float64)
                coinc += cnt * (cnt - 1.0)
            all_iocs[start:end] = coinc / denom
            n_tested += end - start

        if cancelled:
            break

        keep_r = min(top_rows, n_proj)
        top_idx = np.argpartition(all_iocs, -keep_r)[-keep_r:]
        top_idx = top_idx[np.argsort(-all_iocs[top_idx])]

        # Stage 2: Scalar + optional affine unigram recovery on top projective rows
        col_rows: List[np.ndarray] = []
        col_vecs: List[np.ndarray] = []
        col_shifts: List[int] = []
        col_u_scores: List[float] = []

        for r_idx in top_idx:
            r_vec = proj[int(r_idx)]
            y_base = (blocks @ r_vec) % M  # (n_blocks,)
            scaled = (scalars * y_base[None, :]) % M  # (28, n_blocks)
            if allow_affine:
                # (28, 29, n_blocks)
                cand_all = (scaled[:, None, :] + shifts[None, :, :]) % M
                sc_mat = u_np[cand_all].mean(axis=2)  # (28, 29)
                flat_b = int(np.argmax(sc_mat))
                s_i, v_i = divmod(flat_b, M)
                best_sc = float(sc_mat[s_i, v_i])
                n_tested += 28 * 29
            else:
                sc_vec = u_np[scaled].mean(axis=1)
                s_i = int(np.argmax(sc_vec))
                v_i = 0
                best_sc = float(sc_vec[s_i])
                n_tested += 28

            lam = int(s_i + 1)
            eff_row = (lam * r_vec) % M
            col_rows.append(eff_row)
            col_vecs.append(((eff_row @ blocks.T) + v_i) % M)
            col_shifts.append(v_i)
            col_u_scores.append(best_sc)

        if len(col_rows) < dim:
            continue

        row_mat = np.asarray(col_rows, dtype=np.int64)
        vec_mat = np.asarray(col_vecs, dtype=np.int64)
        u_sc_arr = np.asarray(col_u_scores, dtype=np.float64)

        # Stage 3: Directed bigram graph assembly
        assembled = _assemble_hill_cycles_beam(row_mat, vec_mat, u_sc_arr, dim, b_np)
        n_tested += len(assembled)

        for _, path in assembled[: max(10, top_k * 2)]:
            k_inv = row_mat[list(path)]
            det_inv, k_enc = f29_matrix_det_inv(k_inv.tolist())
            if det_inv == 0 or k_enc is None:
                continue
            b_dec = np.asarray([col_shifts[u] for u in path], dtype=np.int64)
            v_enc = (-k_enc @ b_dec) % M
            dec_blocks = vec_mat[list(path)].T.ravel().tolist()
            sc = float(score_composite_runes(dec_blocks))
            candidates.append(
                {
                    "method": f"HILL_F29_D{dim}" if not allow_affine else f"AFFINE_HILL_F29_D{dim}",
                    "dim": dim,
                    "phase": phase,
                    "key_matrix": k_enc.tolist(),
                    "inv_matrix": k_inv.tolist(),
                    "affine_vector": v_enc.tolist(),
                    "dec_shift_vector": b_dec.tolist(),
                    "dec_indices": dec_blocks,
                    "score": round(sc, 4),
                }
            )

    candidates.sort(key=lambda x: -x["score"])
    return {
        "candidates": candidates[:top_k],
        "n_tested_hypotheses": n_tested,
        "dim": dim,
        "cancelled": cancelled,
    }


def solve_hill_known_plaintext(
    cipher: Sequence[int],
    crib: Sequence[int],
    dim: int = 2,
    allow_affine: bool = False,
) -> List[Dict[str, Any]]:
    """
    Known-plaintext solver for Hill (C = K*P mod 29) and Affine Hill (C = K*P + v mod 29)
    via exact Gaussian elimination over GF(29).
    """
    _require_numpy("solve_hill_known_plaintext")
    n_c = len(cipher)
    n_p = len(crib)
    min_blocks = (dim + 1) if allow_affine else dim
    if dim < 1 or n_c < dim * min_blocks or n_p < dim * min_blocks:
        return []

    c_arr = np.asarray([int(x) % M for x in cipher], dtype=np.int64)
    p_arr = np.asarray([int(x) % M for x in crib], dtype=np.int64)
    hits: List[Dict[str, Any]] = []

    for pos in range(n_c - n_p + 1):
        # Trim crib span to whole dim-blocks starting at pos
        n_blocks = n_p // dim
        if n_blocks < min_blocks:
            continue
        c_blk = c_arr[pos : pos + n_blocks * dim].reshape(n_blocks, dim)
        p_blk = p_arr[: n_blocks * dim].reshape(n_blocks, dim)

        if not allow_affine:
            anchor_c = np.zeros(dim, dtype=np.int64)
            anchor_p = np.zeros(dim, dtype=np.int64)
            diff_c = c_blk
            diff_p = p_blk
        else:
            anchor_c = c_blk[0]
            anchor_p = p_blk[0]
            diff_c = (c_blk[1:] - anchor_c) % M
            diff_p = (p_blk[1:] - anchor_p) % M

        # Find dim linearly independent plaintext blocks
        chosen: List[int] = []
        for idx in range(len(diff_p)):
            if _rank_f29([diff_p[j].tolist() for j in chosen] + [diff_p[idx].tolist()], dim) > len(chosen):
                chosen.append(idx)
                if len(chosen) == dim:
                    break
        if len(chosen) < dim:
            continue

        p_mat = diff_p[chosen].T  # (dim, dim), columns = plaintext vectors
        c_mat = diff_c[chosen].T  # (dim, dim), columns = ciphertext vectors
        det_p, p_inv = f29_matrix_det_inv(p_mat.tolist())
        if det_p == 0 or p_inv is None:
            continue

        k_mat = (c_mat @ p_inv) % M
        det_k, k_inv = f29_matrix_det_inv(k_mat.tolist())
        if det_k == 0 or k_inv is None:
            continue

        v_vec = ((anchor_c - (k_mat @ anchor_p)) % M) if allow_affine else np.zeros(dim, dtype=np.int64)

        # Verify all crib blocks exactly
        pred_c = ((p_blk @ k_mat.T) + v_vec[None, :]) % M
        if not np.array_equal(pred_c, c_blk):
            continue

        phase = pos % dim
        usable = ((n_c - phase) // dim) * dim
        full_c = c_arr[phase : phase + usable].reshape(-1, dim)
        full_dec = (((full_c - v_vec[None, :]) @ k_inv.T) % M).ravel().tolist()

        hits.append(
            {
                "position": pos,
                "phase": phase,
                "dim": dim,
                "allow_affine": allow_affine,
                "key_matrix": k_mat.tolist(),
                "inv_matrix": k_inv.tolist(),
                "affine_vector": v_vec.tolist(),
                "dec_indices": full_dec,
            }
        )

    return hits


def linear_complexity_profile_f29(seq: Sequence[int]) -> Dict[str, Any]:
    """
    Single-pass online Berlekamp-Massey over GF(29) in O(N^2) time.
    Returns final linear complexity L, minimal connection polynomial C(x), and step-by-step profile L(1..N).
    """
    from ciphers.taxonomy import mod_inverse_gf29

    s = [int(x) % M for x in seq]
    n = len(s)
    if n == 0:
        return {"linear_complexity": 0, "connection_polynomial": [1], "profile": []}

    c = [1]
    b = [1]
    L = 0
    m = 1
    b_val = 1
    profile: List[int] = []

    for i in range(n):
        d = s[i]
        for j in range(1, L + 1):
            if j < len(c):
                d = (d + c[j] * s[i - j]) % M

        if d == 0:
            m += 1
        else:
            t = list(c)
            scale = (d * mod_inverse_gf29(b_val)) % M
            if len(c) < len(b) + m:
                c.extend([0] * (len(b) + m - len(c)))
            for j in range(len(b)):
                c[j + m] = (c[j + m] - scale * b[j]) % M
            if 2 * L <= i:
                L = i + 1 - L
                b = t
                b_val = d
                m = 1
            else:
                m += 1
        profile.append(L)

    return {
        "linear_complexity": L,
        "connection_polynomial": c,
        "profile": profile,
    }


__all__ = [
    "projective_rows_f29",
    "f29_matrix_det_inv",
    "sweep_hill_ciphertext_only",
    "solve_hill_known_plaintext",
    "linear_complexity_profile_f29",
]
