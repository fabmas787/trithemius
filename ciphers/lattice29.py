"""
Exact Rational LLL Lattice Reduction (dim <= 20 Guard), Gematria Knapsack Relations,
and Kannan-Embedding Truncated LCG Detector over GF(29) (lsb_mod29 & msb_bucket).

Pure ciphers/ module (zero imports from agents/ or workstation/).
"""

from __future__ import annotations

from fractions import Fraction
import math
from typing import Any, Dict, List, Sequence, Tuple

M = 29


def _dot_frac(u: Sequence[Fraction], v: Sequence[Fraction]) -> Fraction:
    return sum(a * b for a, b in zip(u, v))


def _gram_schmidt_exact(
    basis: Sequence[Sequence[int]],
) -> Tuple[List[List[Fraction]], List[List[Fraction]], List[Fraction]]:
    n = len(basis)
    dim = len(basis[0]) if n else 0
    ortho: List[List[Fraction]] = [[Fraction(0)] * dim for _ in range(n)]
    mu: List[List[Fraction]] = [[Fraction(0)] * n for _ in range(n)]
    norm_sq: List[Fraction] = [Fraction(0)] * n

    for i in range(n):
        vec = [Fraction(x) for x in basis[i]]
        for j in range(i):
            if norm_sq[j] > 0:
                m_ij = _dot_frac(vec, ortho[j]) / norm_sq[j]
            else:
                m_ij = Fraction(0)
            mu[i][j] = m_ij
            for d in range(dim):
                vec[d] -= m_ij * ortho[j][d]
        ortho[i] = vec
        norm_sq[i] = _dot_frac(vec, vec)
    return ortho, mu, norm_sq


def lll_reduce_exact(
    basis: Sequence[Sequence[int]],
    delta: float = 0.75,
    max_iterations: int = 10000,
) -> List[List[int]]:
    """
    Exact rational Fraction LLL basis reduction (Lenstra-Lenstra-Lovasz 1982).
    Hard safety bounds: raises ValueError if len(basis) > 20, caps loop at max_iterations.
    """
    n = len(basis)
    if n == 0:
        return []
    if n > 20:
        raise ValueError(f"lll_reduce_exact refuses basis dimension {n} > 20")
    width = len(basis[0])
    if any(len(row) != width for row in basis):
        raise ValueError("All basis rows must have identical length")

    b: List[List[int]] = [[int(x) for x in row] for row in basis]
    delta_f = Fraction(delta).limit_denominator(10000)

    _, mu, norm_sq = _gram_schmidt_exact(b)
    k = 1
    iters = 0
    while k < n and iters < max_iterations:
        iters += 1
        # Size reduction for row k against j = k-1 .. 0
        for j in range(k - 1, -1, -1):
            if abs(mu[k][j]) > Fraction(1, 2):
                q = int((mu[k][j] + Fraction(1, 2)).__floor__())
                if q != 0:
                    b[k] = [b[k][d] - q * b[j][d] for d in range(width)]
                    _, mu, norm_sq = _gram_schmidt_exact(b)

        # Lovasz condition
        rhs = (delta_f - mu[k][k - 1] * mu[k][k - 1]) * norm_sq[k - 1]
        if norm_sq[k] >= rhs:
            k += 1
        else:
            b[k], b[k - 1] = b[k - 1], b[k]
            _, mu, norm_sq = _gram_schmidt_exact(b)
            k = max(1, k - 1)

    return b


def find_gematria_linear_relations(
    values: Sequence[int],
    target: int = 0,
    weight: int = 10000,
) -> List[List[int]]:
    """
    Find short integer linear/knapsack coefficient vectors c such that sum(c_i * values_i) == target
    via exact rational LLL.
    """
    vals = [int(v) for v in values]
    n = len(vals)
    if n == 0:
        return []

    has_target = target != 0
    rows_cnt = n + (1 if has_target else 0)
    if rows_cnt > 20:
        raise ValueError(f"Too many values ({rows_cnt} > 20) for bounded LLL relation search")

    cols_cnt = rows_cnt + 1
    basis: List[List[int]] = []
    for i, val in enumerate(vals):
        row = [0] * cols_cnt
        row[i] = 1
        row[-1] = int(weight) * val
        basis.append(row)

    if has_target:
        row_t = [0] * cols_cnt
        row_t[n] = 1
        row_t[-1] = -int(weight) * int(target)
        basis.append(row_t)

    reduced = lll_reduce_exact(basis)
    hits: List[List[int]] = []
    for row in reduced:
        if row[-1] != 0:
            continue
        coeffs = row[:n]
        if not any(coeffs):
            continue
        if has_target:
            t_coeff = row[n]
            if abs(t_coeff) != 1:
                continue
            if t_coeff == -1:
                coeffs = [-c for c in coeffs]
        if sum(c * v for c, v in zip(coeffs, vals)) == target:
            hits.append(coeffs)
    return hits


def detect_truncated_lcg_mod29(
    observed_mod29: Sequence[int],
    modulus: int,
    multiplier: int,
    mode: str = "lsb_mod29",
    increment: int = 0,
) -> Dict[str, Any]:
    """
    Kannan-embedding LLL solver for truncated LCG observations under mod 29:
    - mode='lsb_mod29': y_t = s_t mod 29 (requires gcd(29, modulus) == 1)
    - mode='msb_bucket': y_t = floor(29 * s_t / modulus).
    """
    full_obs = [int(y) for y in observed_mod29]
    if mode not in ("lsb_mod29", "msb_bucket"):
        raise ValueError(f"Unsupported truncated LCG mode: {mode!r}")
    if len(full_obs) < 3:
        return {"recovered": False, "reason": "need_at_least_3_observations"}
    obs = full_obs[:19] if len(full_obs) + 1 > 20 else full_obs
    k = len(obs)

    if isinstance(modulus, bool) or not isinstance(modulus, int) or modulus <= 1:
        raise ValueError(f"modulus must be an integer > 1, got {modulus!r}")
    mod_m = int(modulus)
    a = int(multiplier) % mod_m
    c = int(increment) % mod_m

    # Precompute recurrence offsets c_t = c * sum_{j=0}^{t-1} a^j mod M and powers a^t mod M
    a_pows = [1]
    c_offs = [0]
    for _ in range(1, k):
        a_pows.append((a_pows[-1] * a) % mod_m)
        c_offs.append((c_offs[-1] * a + c) % mod_m)

    if mode == "lsb_mod29":
        if math.gcd(M, mod_m) != 1:
            raise ValueError("lsb_mod29 recovery requires gcd(29, modulus) == 1")
        inv29 = pow(M, -1, mod_m)
        h_vec = [((a_pows[t] * obs[0] + c_offs[t] - obs[t]) * inv29) % mod_m for t in range(k)]
        bound_w = max(1, mod_m // M)
    else:
        # s_t = base_t + eps_t where base_t = floor(y_t * M / 29), 0 <= eps_t <= ceil(M / 29)
        base_vals = [(y * mod_m) // M for y in obs]
        h_vec = [(a_pows[t] * base_vals[0] + c_offs[t] - base_vals[t]) % mod_m for t in range(k)]
        bound_w = max(1, (mod_m + M - 1) // M)

    # Build (k+1) x (k+1) Kannan lattice directly in modular error space e_t = (a^t e_0 + h_t) mod M
    basis: List[List[int]] = []
    basis.append([a_pows[t] for t in range(k)] + [0])
    for t in range(1, k):
        row = [0] * (k + 1)
        row[t] = mod_m
        basis.append(row)
    basis.append(list(h_vec) + [bound_w])

    reduced = lll_reduce_exact(basis)

    def _verify_s0(s0_cand: int) -> Optional[List[int]]:
        s = s0_cand % mod_m
        seq: List[int] = []
        for y in full_obs:
            obs_pred = (s % M) if mode == "lsb_mod29" else ((M * s) // mod_m)
            if obs_pred != y:
                return None
            seq.append(s)
            s = (a * s + c) % mod_m
        return seq

    for row in reduced:
        # Kannan target sits where last coordinate is +-bound_w
        if abs(row[-1]) != bound_w:
            continue
        sgn = 1 if row[-1] > 0 else -1
        e0 = (sgn * row[0]) % mod_m
        s0_cand = (obs[0] + M * e0) % mod_m if mode == "lsb_mod29" else (base_vals[0] + e0) % mod_m
        states = _verify_s0(s0_cand)
        if states is not None:
            return {
                "recovered": True,
                "mode": mode,
                "s0": states[0],
                "states": states,
                "next_prediction": (a * states[-1] + c) % mod_m,
            }

    return {"recovered": False, "mode": mode}


__all__ = [
    "lll_reduce_exact",
    "find_gematria_linear_relations",
    "detect_truncated_lcg_mod29",
]
