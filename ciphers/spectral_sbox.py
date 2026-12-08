"""
Disjoint Non-Linear GF(29) S-Box Sweeps and Exact p-ary Differential/Fourier/DLCT Profiler.
Pure ciphers/ module (zero imports from agents/ or workstation/).
"""

from __future__ import annotations

import functools
import threading
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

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
_COPRIME_MOD_28_NONTRIVIAL: Tuple[int, ...] = (3, 5, 9, 11, 13, 15, 17, 19, 23, 25)
_COPRIME_MOD_28_ALL: Tuple[int, ...] = (1, 3, 5, 9, 11, 13, 15, 17, 19, 23, 25, 27)


@functools.lru_cache(maxsize=1)
def _inv_lut_f29() -> np.ndarray:
    """Multiplicative inverse table over GF(29) with 0 -> 0."""
    _require_numpy("_inv_lut_f29")
    inv = np.zeros(M, dtype=np.int64)
    for x in range(1, M):
        inv[x] = pow(x, M - 2, M)
    return inv


@functools.lru_cache(maxsize=1)
def _zeta29_matrix() -> np.ndarray:
    """29th roots of unity power table W[k] = exp(2j*pi*k/29) for k in 0..28."""
    _require_numpy("_zeta29_matrix")
    return np.exp(2j * np.pi * np.arange(M, dtype=np.float64) / M)


@functools.lru_cache(maxsize=1)
def generate_affine_inverse_maps() -> Tuple[np.ndarray, Tuple[Tuple[int, int], ...]]:
    """
    Exact 812 affine-inverse bijections S(x) = u * x^{-1} + a (mod 29),
    with u in F_29*, a in F_29, and 0^{-1} = 0.
    """
    inv = _inv_lut_f29()
    rows: List[np.ndarray] = []
    params: List[Tuple[int, int]] = []
    for u in range(1, M):
        ux = (u * inv) % M
        for a in range(M):
            rows.append(((ux + a) % M).astype(np.uint8))
            params.append((u, a))
    return np.stack(rows, axis=0), tuple(params)


@functools.lru_cache(maxsize=2)
def generate_power_affine_maps(
    include_trivial: bool = False,
) -> Tuple[np.ndarray, Tuple[Tuple[int, int, int], ...]]:
    """
    Strictly non-linear, non-inverse power-affine bijections S(x) = u * x^k + a (mod 29).
    By default uses k in {3,5,9,11,13,15,17,19,23,25} -> 10 * 812 = 8,120 disjoint maps.
    """
    _require_numpy("generate_power_affine_maps")
    exps = _COPRIME_MOD_28_ALL if include_trivial else _COPRIME_MOD_28_NONTRIVIAL
    x = np.arange(M, dtype=np.int64)
    rows: List[np.ndarray] = []
    params: List[Tuple[int, int, int]] = []
    for k in exps:
        xk = np.array([pow(int(xi), k, M) for xi in x], dtype=np.int64)
        for u in range(1, M):
            uxk = (u * xk) % M
            for a in range(M):
                rows.append(((uxk + a) % M).astype(np.uint8))
                params.append((k, u, a))
    return np.stack(rows, axis=0), tuple(params)


@functools.lru_cache(maxsize=2)
def generate_mobius_bijections(
    include_degenerate_d0: bool = False,
) -> Tuple[np.ndarray, Tuple[Tuple[int, int, int], ...]]:
    """
    Canonical Möbius bijections S_{a,u,d}(x) = a + u * (x + d)^{-1} (mod 29), S(-d) = a.
    Setting include_degenerate_d0=False (d != 0) emits 22,736 maps strictly disjoint
    from generate_affine_inverse_maps(); True emits all 23,548.
    """
    inv = _inv_lut_f29()
    x = np.arange(M, dtype=np.int64)
    d_start = 0 if include_degenerate_d0 else 1
    rows: List[np.ndarray] = []
    params: List[Tuple[int, int, int]] = []
    for d in range(d_start, M):
        shifted_inv = inv[(x + d) % M]
        for u in range(1, M):
            ui = (u * shifted_inv) % M
            for a in range(M):
                rows.append(((ui + a) % M).astype(np.uint8))
                params.append((a, u, d))
    return np.stack(rows, axis=0), tuple(params)


def mattson_solomon_f29(sbox: Sequence[int]) -> Dict[str, Any]:
    """
    Compute exact univariate polynomial coefficients c_0..c_{28} in F_29[x]
    representing S(x) = sum_{j=0}^{28} c_j * x^j (mod 29) via Mattson-Solomon.
    """
    _require_numpy("mattson_solomon_f29")
    s = np.asarray([int(v) % M for v in sbox], dtype=np.int64)
    if s.shape != (M,):
        raise ValueError(f"Expected 29-element S-Box, got shape {s.shape}")

    coeffs = [0] * M
    coeffs[0] = int(s[0]) % M
    s_nz_sum = int(s[1:].sum()) % M
    coeffs[28] = (-int(s[0]) - s_nz_sum) % M

    xs = list(range(1, M))
    inv_xs = [pow(x, M - 2, M) for x in xs]
    for j in range(1, M - 1):
        # c_j = -sum_{x=1}^{28} S(x) * x^{-j} mod 29
        acc = 0
        for idx, x_inv in enumerate(inv_xs):
            acc = (acc + int(s[idx + 1]) * pow(x_inv, j, M)) % M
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


def profile_z29_bijection(sbox: Sequence[int]) -> Dict[str, Any]:
    """
    Exact p-ary cryptographic profile of a permutation over GF(29):
    - 29x29 DDT and differential uniformity delta_S
    - 29x29 additive character DFT magnitudes and max non-trivial Fourier correlation
    - p-ary Differential-Linear Connectivity Table DLCT^(29) (arXiv:2609.15445)
    - Univariate F_29[x] polynomial degree and Hermite invariant via Mattson-Solomon
    """
    _require_numpy("profile_z29_bijection")
    s = np.asarray([int(v) % M for v in sbox], dtype=np.int64)
    if s.shape != (M,) or len(set(s.tolist())) != M:
        raise ValueError("sbox must be a bijection of {0, ..., 28}")

    x = np.arange(M, dtype=np.int64)

    # 1. Exact 29x29 DDT
    ddt = np.zeros((M, M), dtype=np.int64)
    diffs = (s[(x[None, :] + x[:, None]) % M] - s[None, :]) % M  # (a=row, x=col)
    for a in range(M):
        np.add.at(ddt[a], diffs[a], 1)
    delta_s = int(ddt[1:, :].max())

    # 2. Additive character DFT: W[u, v] = sum_x zeta^{v*S(x) - u*x}
    zeta = _zeta29_matrix()
    u_grid = x[:, None, None]
    v_grid = x[None, :, None]
    x_grid = x[None, None, :]
    exps = (v_grid * s[None, None, :] - u_grid * x_grid) % M
    dft = zeta[exps].sum(axis=2)
    dft_abs = np.abs(dft)
    # Zero out trivial (0, 0) component
    dft_nontriv = dft_abs.copy()
    dft_nontriv[0, 0] = 0.0
    max_fourier_amp = float(dft_nontriv.max())

    # 3. p-ary DLCT^(29)(u, v) = (1/29) * sum_{t=1}^{28} AC_S(u, t*v)
    t_vals = np.arange(1, M, dtype=np.int64)
    # AC_S(u, w) for all u, w in 0..28: sum_x zeta^{w * (S(x+u) - S(x))}
    ac_exps = (x[None, :, None] * diffs[:, None, :]) % M  # (u, w, x)
    ac_table = zeta[ac_exps].sum(axis=2)  # (29, 29) complex
    # Index t*v mod 29: shape (29=v, 28=t)
    tv_idx = (x[:, None] * t_vals[None, :]) % M
    dlct_complex = ac_table[:, tv_idx].sum(axis=2) / float(M)  # (u, v)
    dlct = np.rint(dlct_complex.real).astype(np.int64)
    dlct_nontriv_max = int(np.abs(dlct[1:, 1:]).max())

    ms = mattson_solomon_f29(s)

    return {
        "delta_s": delta_s,
        "ddt": ddt.tolist(),
        "max_fourier_amplitude": round(max_fourier_amp, 6),
        "max_linear_correlation": round(max_fourier_amp / float(M), 6),
        "dlct": dlct.tolist(),
        "dlct_nontrivial_max_abs": dlct_nontriv_max,
        "polynomial_degree": ms["degree"],
        "hermite_c28_zero": ms["hermite_c28_zero"],
        "ms_coefficients": ms["coefficients"],
    }


@functools.lru_cache(maxsize=1)
def _get_scoring_arrays() -> Tuple[np.ndarray, np.ndarray, List[float], List[float], Any, Any]:
    _require_numpy("_get_scoring_arrays")
    from ciphers.taxonomy import (
        RUNIC_BIGRAM_NP,
        RUNIC_UNIGRAM_NP,
        _BIGRAM_FLAT,
        _UNIGRAM_FLAT,
        compute_z_crit,
        score_composite_runes,
    )

    return (
        RUNIC_UNIGRAM_NP,
        RUNIC_BIGRAM_NP,
        _UNIGRAM_FLAT,
        _BIGRAM_FLAT,
        score_composite_runes,
        compute_z_crit,
    )


def _score_batch_u8(cand_u8: np.ndarray, u_np: np.ndarray, b_np: np.ndarray, u_flat: List[float], b_flat: List[float]) -> np.ndarray:
    """Score (B, N) candidate byte array via native C dylib if available, else vectorized NumPy."""
    from ciphers.native_accel import is_native_available, native_score_z29_batch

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

    u_mean = u_np[cand_u8].mean(axis=1)
    if seq_len < 2:
        return u_mean
    b_mean = b_np[cand_u8[:, :-1], cand_u8[:, 1:]].mean(axis=1)
    return 0.35 * u_mean + 0.65 * b_mean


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
    and native/NumPy bigram batch scoring with calibrated Z_crit(N_eff) gating.
    direction='decrypt_sbox' applies S^{-1} (decrypts c = S(p)); 'direct' applies S directly.
    """
    _require_numpy("sweep_nonlinear_z29")
    if not cipher:
        return {
            "candidates": [],
            "n_tested_hypotheses": 0,
            "z_crit": 4.0,
            "families": list(families),
            "cancelled": False,
        }

    c_arr = np.asarray([int(v) % M for v in cipher], dtype=np.int64)
    u_np, b_np, u_flat, b_flat, score_composite_runes, compute_z_crit = _get_scoring_arrays()

    if direction not in ("decrypt_sbox", "direct"):
        raise ValueError(f"Unsupported direction: {direction!r}")

    builders = {
        "affine_inverse": generate_affine_inverse_maps,
        "power_affine": generate_power_affine_maps,
        "mobius": generate_mobius_bijections,
    }

    # Gather all requested families while enforcing zero duplicate decryption tables
    seen_tables: set[bytes] = set()
    heap_candidates: List[Dict[str, Any]] = []
    n_tested = 0
    cancelled = False
    last_emit = time.monotonic()

    family_batches: List[Tuple[str, np.ndarray, Tuple[Any, ...]]] = []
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
            if direction == "decrypt_sbox":
                eval_chunk = np.argsort(fwd_chunk, axis=1).astype(np.uint8)
            else:
                eval_chunk = fwd_chunk.astype(np.uint8)

            # Deduplicate exact tables across families cleanly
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
            dec_batch = uniq_eval[:, c_arr]  # (K, N) uint8
            scores = _score_batch_u8(dec_batch, u_np, b_np, u_flat, b_flat)

            # Retain top batch hits to merge globally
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

    # Full composite re-ranking only on compact candidate shortlist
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
    "profile_z29_bijection",
    "sweep_nonlinear_z29",
]
