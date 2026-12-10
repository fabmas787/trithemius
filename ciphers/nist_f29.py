"""
Calibrated NIST SP 800-22 Binary Overlay Suite, GF(29) Matrix Rank (Exact Binomial),
AR(1)-Corrected Blue-Noise Spectral Suite, Second-Level Uniformity / Fisher / Stouffer,
and Voynich Ensemble h_3 / Disjoint-Word Parisel / Timm-Schinner Self-Citation Diagnostics.

Zero scipy dependency (pure-Python igamc, Acklam norm_ppf, exact log-space binomial).
Pure ciphers/ module (zero imports from agents/ or workstation/).
"""

from __future__ import annotations

from collections import Counter
import math
import random
import threading
from typing import Any, Dict, List, Optional, Sequence, Tuple

try:
    import numpy as np
except ImportError:
    np = None  # type: ignore[assignment]

M = 29


def _igamc_series_p(a: float, x: float) -> float:
    gln = math.lgamma(a)
    ap = a
    term = 1.0 / a
    total = term
    for _ in range(400):
        ap += 1.0
        term *= x / ap
        total += term
        if abs(term) <= abs(total) * 1e-14:
            break
    return total * math.exp(-x + a * math.log(x) - gln)


def _igamc_cf_q(a: float, x: float) -> float:
    gln = math.lgamma(a)
    tiny = 1e-300
    b = x + 1.0 - a
    c = 1.0 / tiny
    d = 1.0 / (b if abs(b) > tiny else tiny)
    h = d
    for i in range(1, 400):
        an = -i * (i - a)
        b += 2.0
        d = an * d + b
        if abs(d) < tiny:
            d = tiny
        c = b + an / c
        if abs(c) < tiny:
            c = tiny
        d = 1.0 / d
        delta = d * c
        h *= delta
        if abs(delta - 1.0) <= 1e-14:
            break
    return math.exp(-x + a * math.log(x) - gln) * h


def igamc(a: float, x: float) -> float:
    """Regularized upper incomplete gamma Q(a, x) = Gamma(a, x) / Gamma(a) without scipy."""
    if x <= 0.0:
        return 1.0
    if a <= 0.0:
        return 0.0
    if x < a + 1.0:
        return max(0.0, min(1.0, 1.0 - _igamc_series_p(a, x)))
    return max(0.0, min(1.0, _igamc_cf_q(a, x)))


def norm_ppf(p: float) -> float:
    """Acklam's rational approximation to standard normal inverse CDF Phi^{-1}(p)."""
    p = max(1e-15, min(1.0 - 1e-15, float(p)))
    a = (
        -3.969683028665376e01,
        2.209460984245205e02,
        -2.759285104469687e02,
        1.383577518672690e02,
        -3.066479806614716e01,
        2.506628277459239e00,
    )
    b = (
        -5.447609879822406e01,
        1.615858368580409e02,
        -1.556989798598866e02,
        6.680131188771972e01,
        -1.328068155288572e01,
    )
    c = (
        -7.784894002430293e-03,
        -3.223964580411365e-01,
        -2.400758277161838e00,
        -2.549732539343734e00,
        4.374664141464968e00,
        2.938163982698783e00,
    )
    d = (
        7.784695709041462e-03,
        3.224671290700398e-01,
        2.445134137142996e00,
        3.754408661907416e00,
    )
    p_low = 0.02425
    p_high = 1.0 - p_low
    if p < p_low:
        q = math.sqrt(-2.0 * math.log(p))
        return (((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
            (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0
        )
    if p <= p_high:
        q = p - 0.5
        r = q * q
        return (((((a[0] * r + a[1]) * r + a[2]) * r + a[3]) * r + a[4]) * r + a[5]) * q / (
            ((((b[0] * r + b[1]) * r + b[2]) * r + b[3]) * r + b[4]) * r + 1.0
        )
    q = math.sqrt(-2.0 * math.log(1.0 - p))
    return -(((((c[0] * q + c[1]) * q + c[2]) * q + c[3]) * q + c[4]) * q + c[5]) / (
        (((d[0] * q + d[1]) * q + d[2]) * q + d[3]) * q + 1.0
    )


def exact_binomial_pvalue(k: int, n: int, p: float) -> float:
    """Exact log-space two-sided binomial p-value for X ~ Bin(n, p)."""
    if n <= 0:
        return 1.0
    if p <= 0.0:
        return 0.0 if k > 0 else 1.0
    if p >= 1.0:
        return 0.0 if k < n else 1.0

    lg_n1 = math.lgamma(n + 1)
    log_p = math.log(p)
    log_q = math.log(1.0 - p)

    def _log_pmf(i: int) -> float:
        return lg_n1 - math.lgamma(i + 1) - math.lgamma(n - i + 1) + i * log_p + (n - i) * log_q

    log_obs = _log_pmf(k)
    tol = log_obs + 1e-12
    total = 0.0
    for i in range(n + 1):
        lp = _log_pmf(i)
        if lp <= tol:
            total += math.exp(lp)
    return min(1.0, max(0.0, total))


def exact_double_rune_suppression_pvalue(indices: Sequence[int], n: int = 29) -> Dict[str, Any]:
    """
    Exact lower-tail Binomial(L - 1, 1 / n) CDF p-value for adjacent identical symbols C_t == C_{t+1}.
    Detects anti-repeat filtering and Autokey doublet suppression against uniform noise.
    """
    if isinstance(n, bool) or not isinstance(n, int) or n < 2:
        raise ValueError(f"n must be an integer >= 2, got {n!r}")
    seq = [int(x) % n for x in indices]
    length = len(seq)
    if length < 2:
        return {"observed_repeats": 0, "expected_repeats": 0.0, "p_value": 1.0}

    trials = length - 1
    k_obs = sum(1 for i in range(trials) if seq[i] == seq[i + 1])
    p = 1.0 / n
    expected = trials * p

    lg_n1 = math.lgamma(trials + 1)
    log_p = math.log(p)
    log_q = math.log1p(-p)
    terms = [
        math.exp(lg_n1 - math.lgamma(i + 1) - math.lgamma(trials - i + 1) + i * log_p + (trials - i) * log_q)
        for i in range(k_obs + 1)
    ]
    p_val = min(1.0, max(0.0, math.fsum(terms)))
    return {
        "observed_repeats": k_obs,
        "expected_repeats": round(expected, 6),
        "p_value": p_val,
    }


def _cusum_pvalue(bits: Sequence[int], reverse: bool = False) -> float:
    n = len(bits)
    if n < 100:
        return 1.0
    seq = bits if not reverse else bits[::-1]
    s = 0
    z = 0
    for b in seq:
        s += 1 if b else -1
        if abs(s) > z:
            z = abs(s)
    if z == 0:
        return 1.0
    sq_n = math.sqrt(n)

    def _norm_cdf(val: float) -> float:
        return 0.5 * math.erfc(-val / math.sqrt(2.0))

    k_start1 = int(math.floor((-n / z + 1.0) / 4.0))
    k_end1 = int(math.floor((n / z - 1.0) / 4.0))
    s1 = sum(
        _norm_cdf((4 * k + 1) * z / sq_n) - _norm_cdf((4 * k - 1) * z / sq_n)
        for k in range(k_start1, k_end1 + 1)
    )
    k_start2 = int(math.floor((-n / z - 3.0) / 4.0))
    k_end2 = int(math.floor((n / z - 1.0) / 4.0))
    s2 = sum(
        _norm_cdf((4 * k + 3) * z / sq_n) - _norm_cdf((4 * k + 1) * z / sq_n)
        for k in range(k_start2, k_end2 + 1)
    )
    return max(0.0, min(1.0, 1.0 - s1 + s2))


def _rank_f2(rows: List[int], width: int) -> int:
    """Exact GF(2) rank on bit-packed integer rows."""
    pivots = []
    for r in rows:
        x = r
        for col, piv in pivots:
            if (x >> col) & 1:
                x ^= piv
        if x:
            col = x.bit_length() - 1
            pivots.append((col, x))
            pivots.sort(key=lambda item: -item[0])
    return len(pivots)


def nist_binary_overlay_suite(data: bytes) -> Dict[str, Any]:
    """
    NIST SP 800-22 statistical test suite over raw byte MSB-first bitstreams
    with explicit bit-length guards and pure-Python statistical p-values.
    """
    bits = [(byte >> shift) & 1 for byte in data for shift in range(7, -1, -1)]
    n = len(bits)
    results: Dict[str, Any] = {"n_bits": n, "tests": {}}

    # 1. Frequency (Monobit) n >= 100
    if n < 100:
        results["tests"]["monobit"] = {"status": "INSUFFICIENT_BITS", "min_bits": 100}
    else:
        s_obs = abs(sum(1 if b else -1 for b in bits)) / math.sqrt(n)
        results["tests"]["monobit"] = {"status": "OK", "p_value": round(math.erfc(s_obs / math.sqrt(2.0)), 6)}

    # 2. Runs test n >= 100
    if n < 100:
        results["tests"]["runs"] = {"status": "INSUFFICIENT_BITS", "min_bits": 100}
    else:
        pi = sum(bits) / n
        if abs(pi - 0.5) >= 2.0 / math.sqrt(n):
            results["tests"]["runs"] = {"status": "PREREQ_FAILED_MONOBIT", "p_value": 0.0}
        else:
            v_obs = 1 + sum(1 for a, b in zip(bits, bits[1:]) if a != b)
            num = abs(v_obs - 2.0 * n * pi * (1.0 - pi))
            den = 2.0 * math.sqrt(2.0 * n) * pi * (1.0 - pi)
            results["tests"]["runs"] = {"status": "OK", "p_value": round(math.erfc(num / den), 6)}

    # 3. Cumulative Sums (Forward & Reverse) n >= 100
    if n < 100:
        results["tests"]["cusum"] = {"status": "INSUFFICIENT_BITS", "min_bits": 100}
    else:
        pf = _cusum_pvalue(bits, reverse=False)
        pr = _cusum_pvalue(bits, reverse=True)
        results["tests"]["cusum"] = {
            "status": "OK",
            "p_value_forward": round(pf, 6),
            "p_value_reverse": round(pr, 6),
            "p_value": round(min(pf, pr), 6),
        }

    # 4. Binary Matrix Rank (32x32 requires n >= 38,912 bits)
    if n < 38912:
        results["tests"]["binary_matrix_rank"] = {
            "status": "INSUFFICIENT_BITS",
            "min_bits": 38912,
        }
    else:
        m_size = 32
        n_mats = n // (m_size * m_size)
        f32 = f31 = f_low = 0
        for idx in range(n_mats):
            base = idx * m_size * m_size
            rows = []
            for r in range(m_size):
                row_bits = 0
                off = base + r * m_size
                for c in range(m_size):
                    row_bits = (row_bits << 1) | bits[off + c]
                rows.append(row_bits)
            rk = _rank_f2(rows, m_size)
            if rk == m_size:
                f32 += 1
            elif rk == m_size - 1:
                f31 += 1
            else:
                f_low += 1
        probs = (0.2887880952, 0.5775761902, 0.1336357146)
        counts = (f32, f31, f_low)
        chi2 = sum(((c - n_mats * pr) ** 2) / (n_mats * pr) for c, pr in zip(counts, probs))
        results["tests"]["binary_matrix_rank"] = {
            "status": "OK",
            "n_matrices": n_mats,
            "p_value": round(math.exp(-chi2 / 2.0), 6),
        }

    # 5. DFT Spectral Peak n >= 1000
    if n < 1000:
        results["tests"]["spectral_dft"] = {"status": "INSUFFICIENT_BITS", "min_bits": 1000}
    else:
        t_thresh = math.sqrt(math.log(1.0 / 0.05) * n)
        n0 = 0.95 * n / 2.0
        if np is not None:
            arr = np.where(np.asarray(bits, dtype=np.float64) > 0.5, 1.0, -1.0)
            mag = np.abs(np.fft.rfft(arr)[1 : n // 2 + 1])
            n1 = float((mag < t_thresh).sum())
        else:
            arr_py = [1.0 if float(b) > 0.5 else -1.0 for b in bits]
            half_n = n // 2
            n1 = 0.0
            for k_bin in range(1, half_n + 1):
                omega = 2.0 * math.pi * k_bin / float(n)
                re = sum(val * math.cos(omega * t) for t, val in enumerate(arr_py))
                im = -sum(val * math.sin(omega * t) for t, val in enumerate(arr_py))
                if math.hypot(re, im) < t_thresh:
                    n1 += 1.0
        d_stat = (n1 - n0) / math.sqrt(n * 0.95 * 0.05 / 4.0)
        results["tests"]["spectral_dft"] = {
            "status": "OK",
            "p_value": round(math.erfc(abs(d_stat) / math.sqrt(2.0)), 6),
        }

    # 6. Approximate Entropy (m = 2) n >= 100
    if n < 100:
        results["tests"]["approximate_entropy"] = {"status": "INSUFFICIENT_BITS", "min_bits": 100}
    else:
        def _phi(m_len: int) -> float:
            aug = bits + bits[: m_len - 1]
            c_map = Counter(tuple(aug[i : i + m_len]) for i in range(n))
            return sum((cnt / n) * math.log(cnt / n) for cnt in c_map.values() if cnt > 0)

        apen = _phi(2) - _phi(3)
        chi2 = 2.0 * n * (math.log(2.0) - apen)
        results["tests"]["approximate_entropy"] = {
            "status": "OK",
            "p_value": round(igamc(2 ** (2 - 1), chi2 / 2.0), 6),
        }

    return results


def _rank_f29_rows(mat: List[List[int]], dim: int) -> int:
    work = [row[:] for row in mat]
    rank = 0
    for col in range(dim):
        piv = -1
        for r in range(rank, len(work)):
            if work[r][col] % M != 0:
                piv = r
                break
        if piv == -1:
            continue
        work[rank], work[piv] = work[piv], work[rank]
        inv_p = pow(work[rank][col] % M, M - 2, M)
        work[rank] = [(v * inv_p) % M for v in work[rank]]
        for r in range(len(work)):
            if r != rank and work[r][col] != 0:
                f = work[r][col]
                work[r] = [(work[r][j] - f * work[rank][j]) % M for j in range(dim)]
        rank += 1
    return rank


def f29_matrix_rank_exact_binomial(runes: Sequence[int], dim: int = 4) -> Dict[str, Any]:
    """
    Non-overlapping dim x dim GF(29) matrix rank test using exact 2-class binomial test
    against P_full(d, 29) = prod_{i=1}^d (1 - 29^{-i}) (approx 0.96433 for d=4).
    """
    if isinstance(dim, bool) or not isinstance(dim, int) or dim < 1:
        raise ValueError(f"dim must be an integer >= 1, got {dim!r}")
    seq = [int(x) % M for x in runes]
    block_len = dim * dim
    n_blocks = len(seq) // block_len
    p_full = 1.0
    for i in range(1, dim + 1):
        p_full *= 1.0 - (M ** (-i))

    if n_blocks < 2:
        return {
            "status": "INSUFFICIENT_RUNES",
            "dim": dim,
            "n_matrices": n_blocks,
            "n_full_rank": 0,
            "expected_p_full": round(p_full, 6),
            "p_value": 1.0,
            "note": "Tests low-rank LFSR / degenerate linear blocks over GF(29), not full-rank Hill.",
        }

    mats = [
        [seq[idx * block_len + r * dim : idx * block_len + (r + 1) * dim] for r in range(dim)]
        for idx in range(n_blocks)
    ]
    from ciphers.rust_accel import rust_f29_batch_rank

    rust_ranks = rust_f29_batch_rank(mats)
    if rust_ranks is not None:
        n_full = sum(1 for rk in rust_ranks if rk == dim)
    else:
        n_full = sum(1 for mat in mats if _rank_f29_rows(mat, dim) == dim)

    p_val = exact_binomial_pvalue(n_full, n_blocks, p_full)
    return {
        "status": "OK",
        "dim": dim,
        "n_matrices": n_blocks,
        "n_full_rank": n_full,
        "observed_full_frac": round(n_full / n_blocks, 6),
        "expected_p_full": round(p_full, 6),
        "p_value": round(p_val, 8),
        "note": "Tests low-rank LFSR / degenerate linear blocks over GF(29), not full-rank Hill.",
    }


def _doublet_matched_permutation(seq: Sequence[int], target_doublets: int, rng: random.Random) -> List[int]:
    """
    Generate a permutation preserving the exact marginal symbol histogram AND matching the
    observed lag-1 adjacent doublet count down to <= target_doublets.
    """
    n = len(seq)
    shuf = list(seq)
    rng.shuffle(shuf)
    if n < 6:
        return shuf

    dups = [i for i in range(n - 1) if shuf[i] == shuf[i + 1]]
    attempts = 0
    max_attempts = 10 * n
    while len(dups) > target_doublets and attempts < max_attempts:
        attempts += 1
        di = dups[attempts % len(dups)]
        j = rng.randrange(n)
        if abs(j - di) <= 2:
            continue
        v_move = shuf[di + 1]
        v_swap = shuf[j]
        if v_move == v_swap:
            continue
        if v_swap == shuf[di] or (di + 2 < n and v_swap == shuf[di + 2]):
            continue
        if (j > 0 and v_move == shuf[j - 1]) or (j + 1 < n and v_move == shuf[j + 1]):
            continue
        shuf[di + 1], shuf[j] = v_swap, v_move
        dups = [i for i in range(n - 1) if shuf[i] == shuf[i + 1]]
    return shuf


def f29_spectral_blue_noise_test(
    runes: Sequence[int],
    n_perm: int = 500,
    seed: int = 3301,
    cancel_event: Optional[threading.Event] = None,
) -> Dict[str, Any]:
    """
    29-channel indicator FFT spectral test normalized by exact strictly-positive
    AR(1) blue-noise PSD S_null(omega) = (1 - rho1^2) / (1 - 2*rho1*cos(omega) + rho1^2)
    with rho_1 = (29*d1 - 1)/28, calibrated by doublet-matched permutation surrogates.
    """
    seq = [int(x) % M for x in runes]
    n = len(seq)
    if n < 32:
        return {
            "status": "INSUFFICIENT_RUNES",
            "n_runes": n,
            "p_value": 1.0,
            "rho_1": 0.0,
            "doublet_rate": 0.0,
            "cancelled": False,
        }

    doublets = sum(1 for a, b in zip(seq, seq[1:]) if a == b)
    d1 = doublets / (n - 1)
    rho1 = max(-0.92, min(0.92, (M * d1 - 1.0) / (M - 1)))

    # Frequencies 1..n//2 (excluding DC=0)
    half_n = n // 2
    if np is not None:
        k_bins = np.arange(1, half_n + 1, dtype=np.float64)
        omegas = 2.0 * np.pi * k_bins / float(n)
        raw_psd = (1.0 - rho1 * rho1) / (1.0 - 2.0 * rho1 * np.cos(omegas) + rho1 * rho1)
        s_null = raw_psd / float(raw_psd.mean())

        def _whitened_peak_ratio(arr_list: Sequence[int]) -> Tuple[float, int]:
            arr = np.asarray(arr_list, dtype=np.int64)
            # 29 indicator rows (29, N) centered around marginal means
            ind = np.zeros((M, n), dtype=np.float64)
            ind[arr, np.arange(n)] = 1.0
            ind -= ind.mean(axis=1, keepdims=True)
            fft_pow = np.sum(np.abs(np.fft.rfft(ind, axis=1)[:, 1 : half_n + 1]) ** 2, axis=0)
            whitened = fft_pow / s_null
            max_idx = int(np.argmax(whitened))
            peak_ratio = float(whitened[max_idx]) / max(1e-12, float(whitened.mean()))
            return peak_ratio, max_idx + 1
    else:
        raw_psd_py = [
            (1.0 - rho1 * rho1) / (1.0 - 2.0 * rho1 * math.cos(2.0 * math.pi * k_bin / float(n)) + rho1 * rho1)
            for k_bin in range(1, half_n + 1)
        ]
        psd_mean = sum(raw_psd_py) / len(raw_psd_py)
        s_null_py = [v / psd_mean for v in raw_psd_py]

        def _whitened_peak_ratio(arr_list: Sequence[int]) -> Tuple[float, int]:
            whitened: List[float] = []
            for idx_k in range(half_n):
                omega = 2.0 * math.pi * (idx_k + 1) / float(n)
                re = [0.0] * M
                im = [0.0] * M
                for t, sym in enumerate(arr_list):
                    theta = omega * t
                    s_idx = int(sym) % M
                    re[s_idx] += math.cos(theta)
                    im[s_idx] -= math.sin(theta)
                pow_k = sum(re[a] * re[a] + im[a] * im[a] for a in range(M))
                whitened.append(pow_k / s_null_py[idx_k])
            max_idx = max(range(len(whitened)), key=lambda i: whitened[i])
            w_mean = sum(whitened) / len(whitened)
            peak_ratio = float(whitened[max_idx]) / max(1e-12, float(w_mean))
            return peak_ratio, max_idx + 1

    obs_peak, peak_bin = _whitened_peak_ratio(seq)
    dominant_period = round(n / peak_bin, 3) if peak_bin > 0 else 0.0

    rng = random.Random(seed)
    null_peaks: List[float] = []
    cancelled = False
    for _ in range(max(10, n_perm)):
        if cancel_event is not None and cancel_event.is_set():
            cancelled = True
            break
        sur = _doublet_matched_permutation(seq, doublets, rng)
        pk, _ = _whitened_peak_ratio(sur)
        null_peaks.append(pk)

    exceed = sum(1 for pk in null_peaks if pk >= obs_peak)
    p_val = (exceed + 1.0) / (len(null_peaks) + 1.0) if null_peaks else 1.0
    return {
        "status": "OK",
        "n_runes": n,
        "doublet_rate": round(d1, 6),
        "rho_1": round(rho1, 6),
        "peak_ratio_whitened": round(obs_peak, 4),
        "peak_bin": peak_bin,
        "dominant_period_est": dominant_period,
        "p_value": round(p_val, 6),
        "n_permutations": len(null_peaks),
        "cancelled": cancelled,
    }


def second_level_uniformity_suite(
    page_pvalues: Sequence[float],
    page_lengths: Optional[Sequence[int]] = None,
    mid_p: bool = True,
    page_evalues: Optional[Sequence[float]] = None,
) -> Dict[str, Any]:
    """
    Second-level meta-analysis over per-page p-values:
    - 10-bin chi^2 NIST uniformity test (P_value_T)
    - Fisher's combined probability test
    - Length-weighted Stouffer Z test using pure-Python norm_ppf.
    """
    pvals = [max(1e-15, min(1.0 - 1e-15, float(p))) for p in page_pvalues]
    m = len(pvals)
    if m == 0:
        return {"n_pages": 0, "p_value_T": 1.0, "fisher_p": 1.0, "stouffer_z": 0.0, "stouffer_p": 1.0}

    # Optional continuity / mid-p adjustment for small discrete counts near 1.0
    adj_p = [min(1.0 - 1e-15, p * 0.999999 + 1e-9) if mid_p else p for p in pvals]

    # 10-bin uniformity test across [0, 1]
    bins = [0] * 10
    for p in adj_p:
        b = min(9, int(p * 10.0))
        bins[b] += 1
    expected = m / 10.0
    chi2_u = sum(((cnt - expected) ** 2) / max(1e-12, expected) for cnt in bins)
    p_t = igamc(9.0 / 2.0, chi2_u / 2.0)

    # Fisher combined test
    fisher_stat = -2.0 * sum(math.log(max(p, 1e-300)) for p in adj_p)
    fisher_p = igamc(float(m), fisher_stat / 2.0)

    # Length-weighted Stouffer Z (upper-tail combination: smaller p -> positive Z)
    weights = [math.sqrt(max(1.0, float(w))) for w in page_lengths] if page_lengths and len(page_lengths) == m else [1.0] * m
    zs = [-norm_ppf(p) for p in adj_p]
    denom = math.sqrt(sum(w * w for w in weights))
    stouffer_z = sum(w * z for w, z in zip(weights, zs)) / max(1e-12, denom)
    stouffer_p = 0.5 * math.erfc(stouffer_z / math.sqrt(2.0))

    result: Dict[str, Any] = {
        "n_pages": m,
        "bins": bins,
        "chi2_uniformity": round(chi2_u, 4),
        "p_value_T": round(p_t, 6),
        "fisher_stat": round(fisher_stat, 4),
        "fisher_p": round(fisher_p, 8),
        "stouffer_z": round(stouffer_z, 4),
        "stouffer_p": round(stouffer_p, 8),
    }
    if page_evalues is not None:
        from ciphers.eprocess import besag_clifford_e_process

        traj, terminal = besag_clifford_e_process(page_evalues)
        result["e_process_trajectory"] = traj
        result["e_process_terminal"] = terminal
    return result


def _cond_entropy(seq: Sequence[int], order: int) -> float:
    """Conditional entropy H(X_t | X_{t-order}..X_{t-1}) in bits/rune."""
    n = len(seq)
    if n <= order:
        return 0.0
    if order == 0:
        cnt = Counter(seq)
        return -sum((c / n) * math.log2(c / n) for c in cnt.values())
    ctx_cnt: Counter[Tuple[int, ...]] = Counter()
    full_cnt: Counter[Tuple[int, ...]] = Counter()
    for i in range(order, n):
        ctx = tuple(seq[i - order : i])
        full = tuple(seq[i - order : i + 1])
        ctx_cnt[ctx] += 1
        full_cnt[full] += 1
    tot = n - order
    h = 0.0
    for gram, c in full_cnt.items():
        ctx_c = ctx_cnt[gram[:-1]]
        h -= (c / tot) * math.log2(c / ctx_c)
    return h


def _edit_dist_le1(a: Sequence[int], b: Sequence[int]) -> bool:
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        diffs = 0
        for x, y in zip(a, b):
            if x != y:
                diffs += 1
                if diffs > 1:
                    return False
        return True
    short, long_w = (a, b) if la < lb else (b, a)
    i = j = used = 0
    while i < len(short) and j < len(long_w):
        if short[i] == long_w[j]:
            i += 1
            j += 1
        elif used == 0:
            used = 1
            j += 1
        else:
            return False
    return True


def voynich_positional_entropy_diagnostics(
    tokenized_pages: Sequence[Sequence[Sequence[int]]],
    seed: int = 3301,
    n_perm: int = 100,
) -> Dict[str, Any]:
    """
    Voynich-inspired runic structural diagnostics:
    - Per-page h1, h2 & multi-page ensemble h3 (with N >= 29^3 sample reliability flag)
    - Strict Parisel intra-word positional test (words of len >= 3 -> disjoint initial/medial/final)
    - Timm-Schinner local self-citation rate within sliding word windows.
    """
    page_stats: List[Dict[str, Any]] = []
    all_runes: List[int] = []
    all_words: List[List[int]] = []

    for p_idx, page_words in enumerate(tokenized_pages):
        words = [[int(x) % M for x in w] for w in page_words if w]
        flat = [r for w in words for r in w]
        all_runes.extend(flat)
        all_words.extend(words)
        h1 = _cond_entropy(flat, 1)
        h2 = _cond_entropy(flat, 2)
        page_stats.append(
            {
                "page_index": p_idx,
                "n_runes": len(flat),
                "n_words": len(words),
                "h0": round(_cond_entropy(flat, 0), 4),
                "h1": round(h1, 4),
                "h2": round(h2, 4),
            }
        )

    h3_ensemble = _cond_entropy(all_runes, 3)

    # Strict Parisel test: only words with len >= 3 so initial, medial, final are 100% disjoint
    words_ge3 = [w for w in all_words if len(w) >= 3]

    def _parisel_js(w_list: Sequence[Sequence[int]]) -> float:
        init_c: Counter[int] = Counter()
        med_c: Counter[int] = Counter()
        fin_c: Counter[int] = Counter()
        for w in w_list:
            init_c[w[0]] += 1
            fin_c[w[-1]] += 1
            for mid in w[1:-1]:
                med_c[mid] += 1
        dists = []
        for cnt in (init_c, med_c, fin_c):
            tot = sum(cnt.values())
            if tot == 0:
                return 0.0
            dists.append([(cnt.get(i, 0) + 0.5) / (tot + 0.5 * M) for i in range(M)])
        mean_d = [(dists[0][i] + dists[1][i] + dists[2][i]) / 3.0 for i in range(M)]
        kl_sum = 0.0
        for d in dists:
            kl_sum += sum(d[i] * math.log2(d[i] / mean_d[i]) for i in range(M))
        return kl_sum / 3.0

    obs_parisel = _parisel_js(words_ge3)
    rng = random.Random(seed)
    null_parisel: List[float] = []
    if words_ge3:
        lengths = [len(w) for w in words_ge3]
        pool = [r for w in words_ge3 for r in w]
        for _ in range(max(10, n_perm)):
            rng.shuffle(pool)
            shuf_words: List[List[int]] = []
            pos = 0
            for ln in lengths:
                shuf_words.append(pool[pos : pos + ln])
                pos += ln
            null_parisel.append(_parisel_js(shuf_words))
    mean_np = sum(null_parisel) / len(null_parisel) if null_parisel else 0.0
    var_np = sum((v - mean_np) ** 2 for v in null_parisel) / len(null_parisel) if null_parisel else 1.0
    parisel_z = (obs_parisel - mean_np) / max(math.sqrt(var_np), 1e-6)
    parisel_p = (
        (sum(1 for v in null_parisel if v >= obs_parisel) + 1.0) / (len(null_parisel) + 1.0)
        if null_parisel
        else 1.0
    )

    # Timm-Schinner local self-citation rate within sliding window of 25 previous words
    win = 25
    cited = 0
    eligible = max(0, len(all_words) - 1)
    for i in range(1, len(all_words)):
        w_cur = all_words[i]
        lo = max(0, i - win)
        # Skip exact identity or measure edit distance <= 1 against recent distinct forms
        if any(w_cur != prev_w and _edit_dist_le1(w_cur, prev_w) for prev_w in all_words[lo:i]):
            cited += 1
    self_cite_rate = cited / max(1, eligible)

    return {
        "total_runes": len(all_runes),
        "total_words": len(all_words),
        "ensemble_h3": round(h3_ensemble, 4),
        "h3_sample_reliable": len(all_runes) >= (M ** 3),
        "page_stats": page_stats,
        "parisel_words_ge3": len(words_ge3),
        "parisel_js_divergence": round(obs_parisel, 5),
        "parisel_z_score": round(parisel_z, 4),
        "parisel_p_value": round(parisel_p, 6),
        "timm_schinner_self_citation_rate": round(self_cite_rate, 5),
    }


__all__ = [
    "igamc",
    "norm_ppf",
    "exact_binomial_pvalue",
    "exact_double_rune_suppression_pvalue",
    "nist_binary_overlay_suite",
    "f29_matrix_rank_exact_binomial",
    "f29_spectral_blue_noise_test",
    "second_level_uniformity_suite",
    "voynich_positional_entropy_diagnostics",
]
