"""
Disjoint Non-Linear GF(29) S-Box Sweeps and Exact p-ary Differential/Fourier/DLCT Profiler.
Pure ciphers/ module (zero imports from agents/ or workstation/).
"""

from __future__ import annotations

import cmath
import functools
import math
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

try:
    import numpy as np
except ImportError:
    np = None  # type: ignore[assignment]

M = 29
_COPRIME_MOD_28_NONTRIVIAL: Tuple[int, ...] = (3, 5, 9, 11, 13, 15, 17, 19, 23, 25)
_COPRIME_MOD_28_ALL: Tuple[int, ...] = (1, 3, 5, 9, 11, 13, 15, 17, 19, 23, 25, 27)


@functools.lru_cache(maxsize=1)
def _inv_lut_f29() -> Any:
    """Multiplicative inverse table over GF(29) with 0 -> 0."""
    inv_list = [0 if x == 0 else pow(x, M - 2, M) for x in range(M)]
    if np is not None:
        return np.asarray(inv_list, dtype=np.int64)
    return tuple(inv_list)


@functools.lru_cache(maxsize=1)
def _zeta29_matrix() -> Any:
    """29th roots of unity power table W[k] = exp(2j*pi*k/29) for k in 0..28."""
    if np is not None:
        return np.exp(2j * np.pi * np.arange(M, dtype=np.float64) / M)
    return tuple(cmath.rect(1.0, 2.0 * math.pi * k / M) for k in range(M))


@functools.lru_cache(maxsize=1)
def generate_affine_inverse_maps() -> Tuple[Any, Tuple[Tuple[int, int], ...]]:
    """
    Exact 812 affine-inverse bijections S(x) = u * x^{-1} + a (mod 29),
    with u in F_29*, a in F_29, and 0^{-1} = 0.
    """
    inv = _inv_lut_f29()
    params: List[Tuple[int, int]] = []
    if np is not None:
        rows: List[np.ndarray] = []
        for u in range(1, M):
            ux = (u * inv) % M
            for a in range(M):
                rows.append(((ux + a) % M).astype(np.uint8))
                params.append((u, a))
        return np.stack(rows, axis=0), tuple(params)

    rows_py: List[Tuple[int, ...]] = []
    for u in range(1, M):
        ux = [(u * inv[x]) % M for x in range(M)]
        for a in range(M):
            rows_py.append(tuple((v + a) % M for v in ux))
            params.append((u, a))
    return tuple(rows_py), tuple(params)


@functools.lru_cache(maxsize=2)
def generate_power_affine_maps(
    include_trivial: bool = False,
) -> Tuple[Any, Tuple[Tuple[int, int, int], ...]]:
    """
    Strictly non-linear, non-inverse power-affine bijections S(x) = u * x^k + a (mod 29).
    By default uses k in {3,5,9,11,13,15,17,19,23,25} -> 10 * 812 = 8,120 disjoint maps.
    """
    exps = _COPRIME_MOD_28_ALL if include_trivial else _COPRIME_MOD_28_NONTRIVIAL
    params: List[Tuple[int, int, int]] = []
    if np is not None:
        x = np.arange(M, dtype=np.int64)
        rows: List[np.ndarray] = []
        for k in exps:
            xk = np.array([pow(int(xi), k, M) for xi in x], dtype=np.int64)
            for u in range(1, M):
                uxk = (u * xk) % M
                for a in range(M):
                    rows.append(((uxk + a) % M).astype(np.uint8))
                    params.append((k, u, a))
        return np.stack(rows, axis=0), tuple(params)

    rows_py: List[Tuple[int, ...]] = []
    for k in exps:
        xk = [pow(xi, k, M) for xi in range(M)]
        for u in range(1, M):
            uxk = [(u * v) % M for v in xk]
            for a in range(M):
                rows_py.append(tuple((v + a) % M for v in uxk))
                params.append((k, u, a))
    return tuple(rows_py), tuple(params)


@functools.lru_cache(maxsize=2)
def generate_mobius_bijections(
    include_degenerate_d0: bool = False,
) -> Tuple[Any, Tuple[Tuple[int, int, int], ...]]:
    """
    Canonical Möbius bijections S_{a,u,d}(x) = a + u * (x + d)^{-1} (mod 29), S(-d) = a.
    Setting include_degenerate_d0=False (d != 0) emits 22,736 maps strictly disjoint
    from generate_affine_inverse_maps(); True emits all 23,548.
    """
    inv = _inv_lut_f29()
    d_start = 0 if include_degenerate_d0 else 1
    params: List[Tuple[int, int, int]] = []
    if np is not None:
        x = np.arange(M, dtype=np.int64)
        rows: List[np.ndarray] = []
        for d in range(d_start, M):
            shifted_inv = inv[(x + d) % M]
            for u in range(1, M):
                ui = (u * shifted_inv) % M
                for a in range(M):
                    rows.append(((ui + a) % M).astype(np.uint8))
                    params.append((a, u, d))
        return np.stack(rows, axis=0), tuple(params)

    rows_py: List[Tuple[int, ...]] = []
    for d in range(d_start, M):
        shifted_inv = [inv[(xi + d) % M] for xi in range(M)]
        for u in range(1, M):
            ui = [(u * v) % M for v in shifted_inv]
            for a in range(M):
                rows_py.append(tuple((v + a) % M for v in ui))
                params.append((a, u, d))
    return tuple(rows_py), tuple(params)


def mattson_solomon_f29(sbox: Sequence[int]) -> Dict[str, Any]:
    """
    Compute exact univariate polynomial coefficients c_0..c_{28} in F_29[x]
    representing S(x) = sum_{j=0}^{28} c_j * x^j (mod 29) via Mattson-Solomon.
    """
    s = [int(v) % M for v in sbox]
    if len(s) != M:
        raise ValueError(f"Expected 29-element S-Box, got length {len(s)}")

    coeffs = [0] * M
    coeffs[0] = s[0] % M
    s_nz_sum = sum(s[1:]) % M
    coeffs[28] = (-s[0] - s_nz_sum) % M

    inv_xs = [pow(x, M - 2, M) for x in range(1, M)]
    for j in range(1, M - 1):
        acc = 0
        for idx, x_inv in enumerate(inv_xs):
            acc = (acc + s[idx + 1] * pow(x_inv, j, M)) % M
        coeffs[j] = (-acc) % M

    degree = 0
    for j in range(M - 1, -1, -1):
        if coeffs[j] != 0:
            degree = j
            break

    return {
        "coefficients": coeffs,
        "degree": degree,
        "hermite_c28_zero": coeffs[28] == 0,
    }


def compute_ddt_z29(sbox: Sequence[int]) -> Dict[str, Any]:
    """Compute exact 29x29 Difference Distribution Table (DDT) and differential uniformity."""
    s = [int(v) % M for v in sbox]
    if len(s) != M:
        raise ValueError(f"Expected 29-element S-Box, got length {len(s)}")
    ddt = [[0] * M for _ in range(M)]
    for a in range(M):
        row = ddt[a]
        for x in range(M):
            diff = (s[(x + a) % M] - s[x]) % M
            row[diff] += 1
    delta_s = max(max(row) for row in ddt[1:])
    return {"ddt": ddt, "delta_s": delta_s}


def compute_lat_f29(sbox: Sequence[int]) -> Dict[str, Any]:
    """Compute 29x29 additive character Linear Approximation Table (DFT magnitudes)."""
    s = [int(v) % M for v in sbox]
    if len(s) != M:
        raise ValueError(f"Expected 29-element S-Box, got length {len(s)}")
    zeta = _zeta29_matrix()
    if np is not None:
        s_arr = np.asarray(s, dtype=np.int64)
        x = np.arange(M, dtype=np.int64)
        exps = (x[None, :, None] * s_arr[None, None, :] - x[:, None, None] * x[None, None, :]) % M
        dft = zeta[exps].sum(axis=2)
        lat_abs = np.abs(dft)
        nontriv = lat_abs.copy()
        nontriv[0, 0] = 0.0
        max_amp = float(nontriv.max())
        return {
            "lat_magnitudes": [[round(float(v), 6) for v in row] for row in lat_abs.tolist()],
            "max_fourier_amplitude": round(max_amp, 6),
            "max_linear_correlation": round(max_amp / float(M), 6),
        }

    lat_abs_py: List[List[float]] = []
    max_amp = 0.0
    for u in range(M):
        row_amps: List[float] = []
        for v in range(M):
            re_parts = []
            im_parts = []
            for x in range(M):
                w = zeta[(v * s[x] - u * x) % M]
                re_parts.append(w.real)
                im_parts.append(w.imag)
            amp = math.hypot(math.fsum(re_parts), math.fsum(im_parts))
            row_amps.append(round(amp, 6))
            if (u != 0 or v != 0) and amp > max_amp:
                max_amp = amp
        lat_abs_py.append(row_amps)
    return {
        "lat_magnitudes": lat_abs_py,
        "max_fourier_amplitude": round(max_amp, 6),
        "max_linear_correlation": round(max_amp / float(M), 6),
    }


def analyze_permutation_s29(perm: Sequence[int]) -> Dict[str, Any]:
    """Analyze S_29 permutation cycle structure, order, parity, involution flag, and signature."""
    p = [int(v) % M for v in perm]
    if len(p) != M or len(set(p)) != M:
        raise ValueError("perm must be a bijection of {0, ..., 28}")

    visited = [False] * M
    cycles: List[List[int]] = []
    for start in range(M):
        if visited[start]:
            continue
        cyc: List[int] = []
        cur = start
        while not visited[cur]:
            visited[cur] = True
            cyc.append(cur)
            cur = p[cur]
        cycles.append(cyc)

    order = 1
    transpositions = 0
    for cyc in cycles:
        order = math.lcm(order, len(cyc))
        transpositions += len(cyc) - 1
    parity = "even" if (transpositions % 2 == 0) else "odd"
    sign = 1 if (transpositions % 2 == 0) else -1
    signature = sorted((len(c) for c in cycles), reverse=True)
    is_involution = all(len(c) <= 2 for c in cycles) and any(len(c) == 2 for c in cycles)
    return {
        "cycles": cycles,
        "num_cycles": len(cycles),
        "fixed_points": [c[0] for c in cycles if len(c) == 1],
        "order": order,
        "parity": parity,
        "sign": sign,
        "is_involution": is_involution,
        "conjugacy_signature": signature,
    }


def profile_z29_bijection(sbox: Sequence[int]) -> Dict[str, Any]:
    """
    Exact p-ary cryptographic profile of a permutation over GF(29):
    - 29x29 DDT and differential uniformity delta_S
    - 29x29 additive character DFT magnitudes and max non-trivial Fourier correlation
    - p-ary Differential-Linear Connectivity Table DLCT^(29) (arXiv:2609.15445)
    - Univariate F_29[x] polynomial degree and Hermite invariant via Mattson-Solomon
    """
    s = [int(v) % M for v in sbox]
    if len(s) != M or len(set(s)) != M:
        raise ValueError("sbox must be a bijection of {0, ..., 28}")

    if np is not None:
        s_np = np.asarray(s, dtype=np.int64)
        x = np.arange(M, dtype=np.int64)

        ddt = np.zeros((M, M), dtype=np.int64)
        diffs = (s_np[(x[None, :] + x[:, None]) % M] - s_np[None, :]) % M
        for a in range(M):
            np.add.at(ddt[a], diffs[a], 1)
        delta_s = int(ddt[1:, :].max())

        zeta = _zeta29_matrix()
        exps = (x[None, :, None] * s_np[None, None, :] - x[:, None, None] * x[None, None, :]) % M
        dft = zeta[exps].sum(axis=2)
        dft_nontriv = np.abs(dft)
        dft_nontriv[0, 0] = 0.0
        max_fourier_amp = float(dft_nontriv.max())

        t_vals = np.arange(1, M, dtype=np.int64)
        ac_exps = (x[None, :, None] * diffs[:, None, :]) % M
        ac_table = zeta[ac_exps].sum(axis=2)
        tv_idx = (x[:, None] * t_vals[None, :]) % M
        dlct_complex = ac_table[:, tv_idx].sum(axis=2) / float(M)
        dlct = np.rint(dlct_complex.real).astype(np.int64)
        dlct_nontriv_max = int(np.abs(dlct[1:, 1:]).max())
        ddt_list = ddt.tolist()
        dlct_list = dlct.tolist()
    else:
        ddt_info = compute_ddt_z29(s)
        ddt_list = ddt_info["ddt"]
        delta_s = ddt_info["delta_s"]

        lat_info = compute_lat_f29(s)
        max_fourier_amp = lat_info["max_fourier_amplitude"]

        zeta = _zeta29_matrix()
        diffs_py = [[(s[(xi + a) % M] - s[xi]) % M for xi in range(M)] for a in range(M)]
        ac_re = [[0.0] * M for _ in range(M)]
        for u in range(M):
            du = diffs_py[u]
            for w in range(M):
                ac_re[u][w] = math.fsum(zeta[(w * d_val) % M].real for d_val in du)

        dlct_list = [[0] * M for _ in range(M)]
        dlct_nontriv_max = 0
        for u in range(M):
            for v in range(M):
                val = math.fsum(ac_re[u][(t * v) % M] for t in range(1, M)) / float(M)
                ival = int(round(val))
                dlct_list[u][v] = ival
                if u > 0 and v > 0 and abs(ival) > dlct_nontriv_max:
                    dlct_nontriv_max = abs(ival)

    ms = mattson_solomon_f29(s)

    return {
        "delta_s": delta_s,
        "ddt": ddt_list,
        "max_fourier_amplitude": round(max_fourier_amp, 6),
        "max_linear_correlation": round(max_fourier_amp / float(M), 6),
        "dlct": dlct_list,
        "dlct_nontrivial_max_abs": dlct_nontriv_max,
        "polynomial_degree": ms["degree"],
        "hermite_c28_zero": ms["hermite_c28_zero"],
        "ms_coefficients": ms["coefficients"],
    }


@functools.lru_cache(maxsize=1)
def _get_scoring_arrays() -> Tuple[Any, Any, List[float], List[float], Any, Any]:
    from ciphers.taxonomy import (
        RUNIC_BIGRAM_LOGP,
        RUNIC_BIGRAM_NP,
        RUNIC_UNIGRAM_LOGP,
        RUNIC_UNIGRAM_NP,
        _BIGRAM_FLAT,
        _UNIGRAM_FLAT,
        compute_z_crit,
        score_composite_runes,
    )

    u_arr = RUNIC_UNIGRAM_NP if (np is not None and RUNIC_UNIGRAM_NP is not None) else RUNIC_UNIGRAM_LOGP
    b_arr = RUNIC_BIGRAM_NP if (np is not None and RUNIC_BIGRAM_NP is not None) else RUNIC_BIGRAM_LOGP
    return (
        u_arr,
        b_arr,
        _UNIGRAM_FLAT,
        _BIGRAM_FLAT,
        score_composite_runes,
        compute_z_crit,
    )


def _score_batch_u8(cand_u8: Any, u_tbl: Any, b_tbl: Any, u_flat: List[float], b_flat: List[float]) -> Any:
    """Score (B, N) candidate byte array via native C dylib if available, else NumPy/Python."""
    from ciphers.native_accel import is_native_available, native_score_z29_batch

    if np is not None and isinstance(cand_u8, np.ndarray):
        n_cand, seq_len = cand_u8.shape
        if is_native_available():
            native_scores = native_score_z29_batch(
                np.ascontiguousarray(cand_u8, dtype=np.uint8).tobytes(),
                seq_len,
                n_cand,
                u_flat,
                b_flat,
            )
            if native_scores is not None:
                return np.asarray(native_scores, dtype=np.float64)

        u_mean = u_tbl[cand_u8].mean(axis=1)
        if seq_len < 2:
            return u_mean
        b_mean = b_tbl[cand_u8[:, :-1], cand_u8[:, 1:]].mean(axis=1)
        return 0.35 * u_mean + 0.65 * b_mean

    n_cand = len(cand_u8)
    seq_len = len(cand_u8[0]) if n_cand else 0
    if n_cand == 0 or seq_len == 0:
        return []
    if is_native_available():
        flat_bytes = bytearray()
        for row in cand_u8:
            flat_bytes.extend(row)
        native_scores = native_score_z29_batch(
            bytes(flat_bytes),
            seq_len,
            n_cand,
            u_flat,
            b_flat,
        )
        if native_scores is not None:
            return native_scores

    scores_py: List[float] = []
    for row in cand_u8:
        u_mean = math.fsum(u_tbl[x] for x in row) / seq_len
        if seq_len < 2:
            scores_py.append(u_mean)
        else:
            b_mean = math.fsum(b_tbl[row[i]][row[i + 1]] for i in range(seq_len - 1)) / (seq_len - 1)
            scores_py.append(0.35 * u_mean + 0.65 * b_mean)
    return scores_py


def sweep_nonlinear_z29(
    cipher: Sequence[int],
    families: Sequence[str] = ("affine_inverse", "power_affine", "mobius"),
    direction: str = "decrypt_sbox",
    top_k: int = 10,
    chunk_size: int = 2048,
    cancel_event: Optional[threading.Event] = None,
    progress_callback: Optional[Callable[[Any], None]] = None,
) -> Dict[str, Any]:
    """
    Sweep disjoint non-linear GF(29) S-Box families against cipher using vectorized lookup
    and native/NumPy/Python bigram batch scoring with calibrated Z_crit(N_eff) gating.
    direction='decrypt_sbox' applies S^{-1} (decrypts c = S(p)); 'direct' applies S directly.
    """
    if not cipher:
        return {
            "candidates": [],
            "n_tested_hypotheses": 0,
            "z_crit": 4.0,
            "families": list(families),
            "cancelled": False,
        }

    c_list = [int(v) % M for v in cipher]
    use_np = np is not None
    c_arr = np.asarray(c_list, dtype=np.int64) if use_np else None
    u_tbl, b_tbl, u_flat, b_flat, score_composite_runes, compute_z_crit = _get_scoring_arrays()

    if direction not in ("decrypt_sbox", "direct"):
        raise ValueError(f"Unsupported direction: {direction!r}")

    builders = {
        "affine_inverse": generate_affine_inverse_maps,
        "power_affine": generate_power_affine_maps,
        "mobius": generate_mobius_bijections,
    }

    seen_tables: set[bytes] = set()
    heap_candidates: List[Dict[str, Any]] = []
    n_tested = 0
    cancelled = False
    last_emit = time.monotonic()

    family_batches: List[Tuple[str, Any, Tuple[Any, ...]]] = []
    for fam in families:
        if fam not in builders:
            raise ValueError(f"Unknown S-Box family: {fam!r}")
        fwd_maps, meta = builders[fam]()
        family_batches.append((fam, fwd_maps, meta))

    total_est = sum(len(b[1]) for b in family_batches)

    for fam, fwd_maps, meta in family_batches:
        if cancelled:
            break
        n_fam = len(fwd_maps)
        for start in range(0, n_fam, chunk_size):
            if cancel_event is not None and cancel_event.is_set():
                cancelled = True
                break
            if progress_callback is not None:
                now = time.monotonic()
                if now - last_emit >= 0.10:
                    last_emit = now
                    try:
                        progress_callback({"phase": "spectral_sbox", "completed": n_tested, "total": total_est})
                    except Exception:
                        pass

            end = min(n_fam, start + chunk_size)
            fwd_chunk = fwd_maps[start:end]
            meta_chunk = meta[start:end]

            if use_np:
                if direction == "decrypt_sbox":
                    eval_chunk = np.argsort(fwd_chunk, axis=1).astype(np.uint8)
                else:
                    eval_chunk = fwd_chunk.astype(np.uint8)

                keep_pos: List[int] = []
                for idx_local in range(len(eval_chunk)):
                    key_bytes = eval_chunk[idx_local].tobytes()
                    if key_bytes not in seen_tables:
                        seen_tables.add(key_bytes)
                        keep_pos.append(idx_local)
                if not keep_pos:
                    continue

                uniq_eval = eval_chunk[keep_pos]
                n_tested += len(keep_pos)
                dec_batch = uniq_eval[:, c_arr]
                scores = _score_batch_u8(dec_batch, u_tbl, b_tbl, u_flat, b_flat)

                take = min(max(top_k, 8), len(scores))
                top_local = np.argpartition(scores, -take)[-take:]
                for t_i in top_local:
                    orig_idx = keep_pos[int(t_i)]
                    heap_candidates.append(
                        {
                            "family": fam,
                            "params": meta_chunk[orig_idx],
                            "fast_score": float(scores[t_i]),
                            "fwd_sbox": fwd_chunk[orig_idx].tolist(),
                            "dec_sbox": eval_chunk[orig_idx].tolist(),
                            "dec_indices": dec_batch[t_i].tolist(),
                        }
                    )
            else:
                eval_chunk_py: List[List[int]] = []
                for row in fwd_chunk:
                    if direction == "decrypt_sbox":
                        inv_row = [0] * M
                        for x_val, y_val in enumerate(row):
                            inv_row[y_val] = x_val
                        eval_chunk_py.append(inv_row)
                    else:
                        eval_chunk_py.append(list(row))

                keep_pos = []
                for idx_local, tbl in enumerate(eval_chunk_py):
                    key_bytes = bytes(tbl)
                    if key_bytes not in seen_tables:
                        seen_tables.add(key_bytes)
                        keep_pos.append(idx_local)
                if not keep_pos:
                    continue

                n_tested += len(keep_pos)
                dec_batch_py = [[eval_chunk_py[pos][c_val] for c_val in c_list] for pos in keep_pos]
                scores_py = _score_batch_u8(dec_batch_py, u_tbl, b_tbl, u_flat, b_flat)
                take = min(max(top_k, 8), len(scores_py))
                top_local_py = sorted(range(len(scores_py)), key=lambda idx: -scores_py[idx])[:take]
                for t_i in top_local_py:
                    orig_idx = keep_pos[t_i]
                    heap_candidates.append(
                        {
                            "family": fam,
                            "params": meta_chunk[orig_idx],
                            "fast_score": float(scores_py[t_i]),
                            "fwd_sbox": list(fwd_chunk[orig_idx]),
                            "dec_sbox": list(eval_chunk_py[orig_idx]),
                            "dec_indices": dec_batch_py[t_i],
                        }
                    )

    heap_candidates.sort(key=lambda item: -item["fast_score"])
    shortlist = heap_candidates[: max(top_k * 4, 24)]
    for item in shortlist:
        comp = float(score_composite_runes(item["dec_indices"]))
        item["score"] = round(comp, 4)
        item["method"] = f"SBOX_{item['family'].upper()}"
    shortlist.sort(key=lambda item: -item["score"])

    z_crit = compute_z_crit(max(1, n_tested))
    return {
        "candidates": shortlist[:top_k],
        "n_tested_hypotheses": n_tested,
        "z_crit": round(float(z_crit), 4),
        "families": list(families),
        "direction": direction,
        "cancelled": cancelled,
    }


__all__ = [
    "generate_affine_inverse_maps",
    "generate_power_affine_maps",
    "generate_mobius_bijections",
    "mattson_solomon_f29",
    "compute_ddt_z29",
    "compute_lat_f29",
    "analyze_permutation_s29",
    "profile_z29_bijection",
    "sweep_nonlinear_z29",
]
