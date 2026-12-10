"""
Ciphertext-Only Projective Hill Solver (GL_d(F_29), d=2..4), Known-Plaintext Hill/Affine,
and Single-Pass O(N^2) Berlekamp-Massey Linear Complexity Profiler over GF(29).
"""

from __future__ import annotations

from dataclasses import dataclass
import functools
import itertools
import math
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union

try:
    import numpy as np
except ImportError:
    np = None  # type: ignore[assignment]

M = 29
_INV_F29: Tuple[int, ...] = tuple(0 if x == 0 else pow(x, M - 2, M) for x in range(M))


def _dot_mod29(a: Sequence[int], b: Sequence[int]) -> int:
    return sum(x * y for x, y in zip(a, b)) % M


def _mat_mul_mod29(a: Sequence[Sequence[int]], b: Sequence[Sequence[int]]) -> List[List[int]]:
    rows = len(a)
    cols = len(b[0]) if b else 0
    inner = len(b)
    return [
        [sum(a[r][k] * b[k][c] for k in range(inner)) % M for c in range(cols)]
        for r in range(rows)
    ]


def _mat_vec_mod29(mat: Sequence[Sequence[int]], vec: Sequence[int]) -> List[int]:
    return [sum(row[c] * vec[c] for c in range(len(vec))) % M for row in mat]


@functools.lru_cache(maxsize=8)
def projective_rows_f29(dim: int) -> Any:
    """
    Generate canonical projective row representatives in P^{dim-1}(F_29)
    with first non-zero coordinate normalized to 1:
    - dim=2: 30 vectors
    - dim=3: 871 vectors
    - dim=4: 25,260 vectors
    """
    if dim < 1:
        raise ValueError("dim must be >= 1")
    rows: List[Tuple[int, ...]] = []
    for leading_zeros in range(dim):
        prefix = (0,) * leading_zeros + (1,)
        tail_len = dim - leading_zeros - 1
        for tail in itertools.product(range(M), repeat=tail_len):
            rows.append(prefix + tail)
    if np is not None:
        return np.asarray(rows, dtype=np.int16)
    return tuple(rows)


def f29_matrix_det_inv(mat: Sequence[Sequence[int]]) -> Tuple[int, Optional[Any]]:
    """Compute exact determinant mod 29 and Gauss-Jordan inverse over GF(29) if invertible."""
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
        inv_piv = _INV_F29[piv_val]
        aug[col] = [(v * inv_piv) % M for v in aug[col]]

        for r in range(d):
            if r == col:
                continue
            factor = aug[r][col] % M
            if factor != 0:
                row_piv = aug[col]
                aug[r] = [(aug[r][c] - factor * row_piv[c]) % M for c in range(2 * d)]

    inv_rows = [[v % M for v in row[d:]] for row in aug]
    if np is not None:
        return det % M, np.asarray(inv_rows, dtype=np.int64) % M
    return det % M, inv_rows


def _rank_f29(rows: Sequence[Sequence[int]], dim: int) -> int:
    """Compute exact row rank over GF(29)."""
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
        inv_p = _INV_F29[mat[rank][col]]
        mat[rank] = [(v * inv_p) % M for v in mat[rank]]
        for r in range(rank + 1, len(mat)):
            f = mat[r][col]
            if f != 0:
                mat[r] = [(mat[r][c] - f * mat[rank][c]) % M for c in range(dim)]
        rank += 1
    return rank


def f29_rref(
    matrix: Sequence[Sequence[int]],
    cancel_event: Optional[Any] = None,
    deadline: Optional[float] = None,
) -> Tuple[List[List[int]], int]:
    """Compute exact Reduced Row Echelon Form (RREF) and rank over GF(29)."""
    if cancel_event is not None and cancel_event.is_set():
        raise InterruptedError("f29_rref cancelled")
    timeout_ms: Optional[int] = None
    if deadline is not None:
        rem = deadline - time.monotonic()
        if rem <= 0.0:
            raise TimeoutError("f29_rref timed out")
        timeout_ms = max(1, int(rem * 1000.0))

    from ciphers.rust_accel import rust_f29_rref

    rust_out = rust_f29_rref(matrix, cancel_event=cancel_event, timeout_ms=timeout_ms)
    if rust_out is not None:
        return rust_out

    if not matrix:
        return [], 0
    n_rows = len(matrix)
    n_cols = len(matrix[0])
    if n_cols == 0:
        return [[] for _ in range(n_rows)], 0

    mat = [[int(x) % M for x in row] for row in matrix]
    rank = 0
    for col in range(n_cols):
        if (col & 15) == 0:
            if cancel_event is not None and cancel_event.is_set():
                raise InterruptedError("f29_rref cancelled")
            if deadline is not None and time.monotonic() >= deadline:
                raise TimeoutError("f29_rref timed out")
        piv = None
        for r in range(rank, n_rows):
            if mat[r][col] != 0:
                piv = r
                break
        if piv is None:
            continue
        if piv != rank:
            mat[rank], mat[piv] = mat[piv], mat[rank]
        inv_p = _INV_F29[mat[rank][col]]
        if inv_p != 1:
            mat[rank] = [(v * inv_p) % M for v in mat[rank]]
        piv_row = mat[rank]
        for r in range(n_rows):
            if r == rank:
                continue
            factor = mat[r][col]
            if factor != 0:
                mat[r] = [(mat[r][c] - factor * piv_row[c]) % M for c in range(n_cols)]
        rank += 1
        if rank == n_rows:
            break
    return mat, rank


@functools.lru_cache(maxsize=1)
def _get_scoring_tables() -> Tuple[Any, Any]:
    from ciphers.taxonomy import RUNIC_BIGRAM_LOGP, RUNIC_UNIGRAM_LOGP

    if np is not None:
        return (
            np.asarray(RUNIC_UNIGRAM_LOGP, dtype=np.float64),
            np.asarray(RUNIC_BIGRAM_LOGP, dtype=np.float64),
        )
    return RUNIC_UNIGRAM_LOGP, RUNIC_BIGRAM_LOGP


def _assemble_hill_cycles_beam(
    col_rows: Any,
    col_vecs: Any,
    col_u_scores: Any,
    dim: int,
    b_tbl: Any,
    beam_width: int = 64,
) -> List[Tuple[float, Tuple[int, ...]]]:
    """
    Directed bigram graph beam assembly of d linearly independent rows in O(M^2 * beam_width),
    avoiding O(M^d) brute-force enumeration for d >= 3.
    """
    if np is not None and isinstance(col_vecs, np.ndarray):
        m_cols, n_blocks = col_vecs.shape
        if m_cols < dim or n_blocks == 0:
            return []
        w_in = np.zeros((m_cols, m_cols), dtype=np.float64)
        w_wrap = np.zeros((m_cols, m_cols), dtype=np.float64)
        for u in range(m_cols):
            y_u = col_vecs[u]
            w_in[u] = b_tbl[y_u[None, :], col_vecs].mean(axis=1)
            if n_blocks > 1:
                w_wrap[u] = b_tbl[y_u[None, :-1], col_vecs[:, 1:]].mean(axis=1)
        w_in_list = w_in.tolist()
        w_wrap_list = w_wrap.tolist()
        col_rows_list = col_rows.tolist()
    else:
        m_cols = len(col_vecs)
        n_blocks = len(col_vecs[0]) if m_cols else 0
        if m_cols < dim or n_blocks == 0:
            return []
        w_in_list = [[0.0] * m_cols for _ in range(m_cols)]
        w_wrap_list = [[0.0] * m_cols for _ in range(m_cols)]
        for u in range(m_cols):
            y_u = col_vecs[u]
            for v in range(m_cols):
                y_v = col_vecs[v]
                w_in_list[u][v] = math.fsum(b_tbl[y_u[k]][y_v[k]] for k in range(n_blocks)) / n_blocks
                if n_blocks > 1:
                    w_wrap_list[u][v] = math.fsum(
                        b_tbl[y_u[k]][y_v[k + 1]] for k in range(n_blocks - 1)
                    ) / (n_blocks - 1)
        col_rows_list = [list(r) for r in col_rows]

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
                if _rank_f29([col_rows_list[idx] for idx in new_path], dim) < len(new_path):
                    continue
                new_sc = sc_so_far + float(w_in_list[last_u][v]) + float(col_u_scores[v]) * 0.25
                if is_last:
                    new_sc += float(w_wrap_list[v][path[0]])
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
    from ciphers.taxonomy import score_composite_runes

    n = len(cipher)
    if dim < 2 or n < dim * 3:
        return {"candidates": [], "n_tested_hypotheses": 0, "dim": dim, "cancelled": False}

    u_tbl, b_tbl = _get_scoring_tables()
    c_list = [int(x) % M for x in cipher]
    proj = projective_rows_f29(dim)
    n_proj = len(proj)
    use_np = np is not None
    if use_np:
        c_arr = np.asarray(c_list, dtype=np.int16)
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

        n_blocks = usable // dim
        denom = float(n_blocks * (n_blocks - 1))

        if use_np:
            blocks = c_arr[phase : phase + usable].reshape(-1, dim)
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
                y_mat = (proj_chunk @ blocks.T) % M
                coinc = np.zeros(end - start, dtype=np.float64)
                for s in range(M):
                    cnt = (y_mat == s).sum(axis=1, dtype=np.float64)
                    coinc += cnt * (cnt - 1.0)
                all_iocs[start:end] = coinc / denom
                n_tested += end - start

            if cancelled:
                break

            keep_r = min(top_rows, n_proj)
            top_idx_arr = np.argpartition(all_iocs, -keep_r)[-keep_r:]
            top_idx = [int(x) for x in top_idx_arr[np.argsort(-all_iocs[top_idx_arr])]]
        else:
            blocks_py = [c_list[phase + b * dim : phase + (b + 1) * dim] for b in range(n_blocks)]
            all_iocs_py = [0.0] * n_proj
            for r_i in range(n_proj):
                if (r_i & 511) == 0:
                    if cancel_event is not None and cancel_event.is_set():
                        cancelled = True
                        break
                    if progress_callback is not None:
                        now = time.monotonic()
                        if now - last_emit >= 0.10:
                            last_emit = now
                            try:
                                progress_callback({"phase": f"hill29_d{dim}", "completed": r_i, "total": n_proj})
                            except Exception:
                                pass
                r_vec = proj[r_i]
                counts = [0] * M
                for blk in blocks_py:
                    counts[_dot_mod29(r_vec, blk)] += 1
                coinc_v = math.fsum(c * (c - 1) for c in counts)
                all_iocs_py[r_i] = coinc_v / denom
            n_tested += n_proj
            if cancelled:
                break
            keep_r = min(top_rows, n_proj)
            top_idx = sorted(range(n_proj), key=lambda idx: (-all_iocs_py[idx], idx))[:keep_r]

        # Stage 2: Scalar + optional affine unigram recovery on top projective rows
        col_rows: List[Any] = []
        col_vecs: List[Any] = []
        col_shifts: List[int] = []
        col_u_scores: List[float] = []

        for r_idx in top_idx:
            if use_np:
                r_vec = proj[int(r_idx)]
                y_base = (blocks @ r_vec) % M
                scaled = (scalars * y_base[None, :]) % M
                if allow_affine:
                    cand_all = (scaled[:, None, :] + shifts[None, :, :]) % M
                    sc_mat = u_tbl[cand_all].mean(axis=2)
                    flat_b = int(np.argmax(sc_mat))
                    s_i, v_i = divmod(flat_b, M)
                    best_sc = float(sc_mat[s_i, v_i])
                    n_tested += 28 * 29
                else:
                    sc_vec = u_tbl[scaled].mean(axis=1)
                    s_i = int(np.argmax(sc_vec))
                    v_i = 0
                    best_sc = float(sc_vec[s_i])
                    n_tested += 28
                lam = int(s_i + 1)
                eff_row = (lam * r_vec) % M
                col_rows.append(eff_row)
                col_vecs.append(((eff_row @ blocks.T) + v_i) % M)
            else:
                r_vec_py = proj[r_idx]
                y_base_py = [_dot_mod29(r_vec_py, blk) for blk in blocks_py]
                best_sc = -1e18
                best_lam = 1
                v_i = 0
                for lam in range(1, M):
                    scaled_py = [(lam * y) % M for y in y_base_py]
                    if allow_affine:
                        for shift_v in range(M):
                            sc_v = math.fsum(u_tbl[(y + shift_v) % M] for y in scaled_py) / n_blocks
                            if sc_v > best_sc:
                                best_sc = sc_v
                                best_lam = lam
                                v_i = shift_v
                        n_tested += M
                    else:
                        sc_v = math.fsum(u_tbl[y] for y in scaled_py) / n_blocks
                        if sc_v > best_sc:
                            best_sc = sc_v
                            best_lam = lam
                        n_tested += 1
                eff_row_py = [(best_lam * x) % M for x in r_vec_py]
                col_rows.append(eff_row_py)
                col_vecs.append([(_dot_mod29(eff_row_py, blk) + v_i) % M for blk in blocks_py])

            col_shifts.append(v_i)
            col_u_scores.append(best_sc)

        if len(col_rows) < dim:
            continue

        if use_np:
            row_mat: Any = np.asarray(col_rows, dtype=np.int64)
            vec_mat: Any = np.asarray(col_vecs, dtype=np.int64)
            u_sc_arr: Any = np.asarray(col_u_scores, dtype=np.float64)
        else:
            row_mat = col_rows
            vec_mat = col_vecs
            u_sc_arr = col_u_scores

        assembled = _assemble_hill_cycles_beam(row_mat, vec_mat, u_sc_arr, dim, b_tbl)
        n_tested += len(assembled)

        for _, path in assembled[: max(10, top_k * 2)]:
            k_inv_list = [row_mat[u].tolist() if use_np else list(row_mat[u]) for u in path]
            det_inv, k_enc = f29_matrix_det_inv(k_inv_list)
            if det_inv == 0 or k_enc is None:
                continue
            b_dec_list = [col_shifts[u] for u in path]
            if use_np:
                v_enc_list = ((-k_enc @ np.asarray(b_dec_list, dtype=np.int64)) % M).tolist()
                dec_blocks = vec_mat[list(path)].T.ravel().tolist()
                k_enc_list = k_enc.tolist()
            else:
                k_enc_list = k_enc
                v_enc_list = [(-sum(row[c] * b_dec_list[c] for c in range(dim))) % M for row in k_enc_list]
                dec_blocks = [col_vecs[u][b_idx] for b_idx in range(n_blocks) for u in path]
            sc = float(score_composite_runes(dec_blocks))
            candidates.append(
                {
                    "method": f"HILL_F29_D{dim}" if not allow_affine else f"AFFINE_HILL_F29_D{dim}",
                    "dim": dim,
                    "phase": phase,
                    "key_matrix": k_enc_list,
                    "inv_matrix": k_inv_list,
                    "affine_vector": v_enc_list,
                    "dec_shift_vector": b_dec_list,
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
    n_c = len(cipher)
    n_p = len(crib)
    min_blocks = (dim + 1) if allow_affine else dim
    if dim < 1 or n_c < dim * min_blocks or n_p < dim * min_blocks:
        return []

    c_list = [int(x) % M for x in cipher]
    p_list = [int(x) % M for x in crib]
    hits: List[Dict[str, Any]] = []

    for pos in range(n_c - n_p + 1):
        n_blocks = n_p // dim
        if n_blocks < min_blocks:
            continue
        c_blk = [c_list[pos + i * dim : pos + (i + 1) * dim] for i in range(n_blocks)]
        p_blk = [p_list[i * dim : (i + 1) * dim] for i in range(n_blocks)]

        if not allow_affine:
            anchor_c = [0] * dim
            anchor_p = [0] * dim
            diff_c = c_blk
            diff_p = p_blk
        else:
            anchor_c = c_blk[0]
            anchor_p = p_blk[0]
            diff_c = [[(c_blk[r][c] - anchor_c[c]) % M for c in range(dim)] for r in range(1, n_blocks)]
            diff_p = [[(p_blk[r][c] - anchor_p[c]) % M for c in range(dim)] for r in range(1, n_blocks)]

        chosen: List[int] = []
        for idx in range(len(diff_p)):
            if _rank_f29([diff_p[j] for j in chosen] + [diff_p[idx]], dim) > len(chosen):
                chosen.append(idx)
                if len(chosen) == dim:
                    break
        if len(chosen) < dim:
            continue

        # Columns = selected plaintext/ciphertext vectors
        p_mat = [[diff_p[chosen[c]][r] for c in range(dim)] for r in range(dim)]
        c_mat = [[diff_c[chosen[c]][r] for c in range(dim)] for r in range(dim)]
        det_p, p_inv = f29_matrix_det_inv(p_mat)
        if det_p == 0 or p_inv is None:
            continue
        p_inv_list = p_inv.tolist() if np is not None and isinstance(p_inv, np.ndarray) else p_inv

        k_mat = _mat_mul_mod29(c_mat, p_inv_list)
        det_k, k_inv = f29_matrix_det_inv(k_mat)
        if det_k == 0 or k_inv is None:
            continue
        k_inv_list = k_inv.tolist() if np is not None and isinstance(k_inv, np.ndarray) else k_inv

        if allow_affine:
            kp_anchor = _mat_vec_mod29(k_mat, anchor_p)
            v_vec = [(anchor_c[r] - kp_anchor[r]) % M for r in range(dim)]
        else:
            v_vec = [0] * dim

        # Verify all crib blocks exactly
        matched = True
        for b_idx in range(n_blocks):
            pred = [(_dot_mod29(k_mat[r], p_blk[b_idx]) + v_vec[r]) % M for r in range(dim)]
            if pred != c_blk[b_idx]:
                matched = False
                break
        if not matched:
            continue

        phase = pos % dim
        usable = ((n_c - phase) // dim) * dim
        full_dec: List[int] = []
        for off in range(phase, phase + usable, dim):
            blk = [(c_list[off + r] - v_vec[r]) % M for r in range(dim)]
            full_dec.extend(_mat_vec_mod29(k_inv_list, blk))

        hits.append(
            {
                "position": pos,
                "phase": phase,
                "dim": dim,
                "allow_affine": allow_affine,
                "key_matrix": k_mat,
                "inv_matrix": k_inv_list,
                "affine_vector": v_vec,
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


def _poly_trim(p: List[int]) -> List[int]:
    out = [x % M for x in p]
    while len(out) > 1 and out[-1] == 0:
        out.pop()
    if not out:
        return [0]
    return out


def _poly_divmod(a: Sequence[int], b: Sequence[int]) -> Tuple[List[int], List[int]]:
    num = _poly_trim(list(a))
    den = _poly_trim(list(b))
    if den == [0]:
        raise ZeroDivisionError("Polynomial division by zero mod 29")
    if len(num) < len(den) or num == [0]:
        return [0], num
    deg_d = len(den) - 1
    inv_lc = _INV_F29[den[-1]]
    q = [0] * (len(num) - deg_d)
    r = list(num)
    for k in range(len(num) - 1, deg_d - 1, -1):
        coeff = (r[k] * inv_lc) % M
        if coeff != 0:
            q[k - deg_d] = coeff
            for j in range(deg_d + 1):
                r[k - deg_d + j] = (r[k - deg_d + j] - coeff * den[j]) % M
    return _poly_trim(q), _poly_trim(r)


def _poly_mul(a: Sequence[int], b: Sequence[int]) -> List[int]:
    res = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                res[i + j] = (res[i + j] + x * y) % M
    return _poly_trim(res)


def _poly_inv_mod(a: Sequence[int], mod_poly: Tuple[int, ...]) -> List[int]:
    r0, r1 = list(mod_poly), _poly_trim(list(a))
    t0, t1 = [0], [1]
    while r1 != [0]:
        q, r2 = _poly_divmod(r0, r1)
        qt1 = _poly_mul(q, t1)
        max_l = max(len(t0), len(qt1))
        t2 = [
            ((t0[i] if i < len(t0) else 0) - (qt1[i] if i < len(qt1) else 0)) % M
            for i in range(max_l)
        ]
        r0, r1 = r1, r2
        t0, t1 = t1, _poly_trim(t2)
    if len(r0) != 1 or r0[0] == 0:
        raise ZeroDivisionError("Zero element has no multiplicative inverse in extension field")
    inv_c = _INV_F29[r0[0]]
    return [(v * inv_c) % M for v in t0]


@dataclass(frozen=True)
class F29Ext2:
    """Element c0 + c1*x in F_{29^2} = F_29[x] / (x^2 - 2)."""

    c0: int
    c1: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "c0", int(self.c0) % M)
        object.__setattr__(self, "c1", int(self.c1) % M)

    def __add__(self, other: "F29Ext2") -> "F29Ext2":
        return F29Ext2(self.c0 + other.c0, self.c1 + other.c1)

    def __sub__(self, other: "F29Ext2") -> "F29Ext2":
        return F29Ext2(self.c0 - other.c0, self.c1 - other.c1)

    def __mul__(self, other: "F29Ext2") -> "F29Ext2":
        # (c0 + c1 x)(d0 + d1 x) mod (x^2 - 2)
        return F29Ext2(self.c0 * other.c0 + 2 * self.c1 * other.c1, self.c0 * other.c1 + self.c1 * other.c0)

    def inv(self) -> "F29Ext2":
        norm = (self.c0 * self.c0 - 2 * self.c1 * self.c1) % M
        if norm == 0:
            raise ZeroDivisionError("Zero element has no inverse in F29Ext2")
        inv_n = _INV_F29[norm]
        return F29Ext2(self.c0 * inv_n, -self.c1 * inv_n)


@dataclass(frozen=True)
class F29Ext3:
    """Element c0 + c1*x + c2*x^2 in F_{29^3} = F_29[x] / (x^3 + x + 4)."""

    c0: int
    c1: int = 0
    c2: int = 0

    def __post_init__(self) -> None:
        object.__setattr__(self, "c0", int(self.c0) % M)
        object.__setattr__(self, "c1", int(self.c1) % M)
        object.__setattr__(self, "c2", int(self.c2) % M)

    def __add__(self, other: "F29Ext3") -> "F29Ext3":
        return F29Ext3(self.c0 + other.c0, self.c1 + other.c1, self.c2 + other.c2)

    def __sub__(self, other: "F29Ext3") -> "F29Ext3":
        return F29Ext3(self.c0 - other.c0, self.c1 - other.c1, self.c2 - other.c2)

    def __mul__(self, other: "F29Ext3") -> "F29Ext3":
        _, rem = _poly_divmod(_poly_mul((self.c0, self.c1, self.c2), (other.c0, other.c1, other.c2)), (4, 1, 0, 1))
        return F29Ext3(
            rem[0] if len(rem) > 0 else 0,
            rem[1] if len(rem) > 1 else 0,
            rem[2] if len(rem) > 2 else 0,
        )

    def inv(self) -> "F29Ext3":
        inv_p = _poly_inv_mod((self.c0, self.c1, self.c2), (4, 1, 0, 1))
        return F29Ext3(
            inv_p[0] if len(inv_p) > 0 else 0,
            inv_p[1] if len(inv_p) > 1 else 0,
            inv_p[2] if len(inv_p) > 2 else 0,
        )


__all__ = [
    "projective_rows_f29",
    "f29_matrix_det_inv",
    "f29_rref",
    "F29Ext2",
    "F29Ext3",
    "sweep_hill_ciphertext_only",
    "solve_hill_known_plaintext",
    "linear_complexity_profile_f29",
]
