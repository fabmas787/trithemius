"""
Exact Rational LLL Lattice Reduction (dim <= 20 Guard), Gematria Knapsack Relations,
and Kannan-Embedding Truncated LCG Detector over GF(29) (lsb_mod29 & msb_bucket).

Pure ciphers/ module (zero imports from agents/ or workstation/).
"""

from __future__ import annotations

from fractions import Fraction
import math
from typing import Any, Dict, List, Optional, Sequence, Tuple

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


def babai_nearest_plane(
    basis: Sequence[Sequence[int]],
    target: Sequence[int],
) -> List[int]:
    """
    Babai's Nearest Plane algorithm using exact rational Gram-Schmidt.
    Returns an integer lattice vector close to target.
    """
    n = len(basis)
    if n == 0:
        return [0] * len(target)
    if n > 20:
        raise ValueError(f"babai_nearest_plane refuses basis dimension {n} > 20")
    width = len(basis[0])
    if len(target) != width:
        raise ValueError(f"target length {len(target)} != basis width {width}")

    ortho, _, norm_sq = _gram_schmidt_exact(basis)
    b = [Fraction(int(x)) for x in target]
    for i in range(n - 1, -1, -1):
        if norm_sq[i] == 0:
            continue
        mu_f = _dot_frac(b, ortho[i]) / norm_sq[i]
        c_int = int((mu_f + Fraction(1, 2)).__floor__())
        if c_int != 0:
            row_i = basis[i]
            for d in range(width):
                b[d] -= c_int * int(row_i[d])

    return [int(target[d]) - int(b[d]) for d in range(width)]


def _poly_eval_int(poly: Sequence[int], x: int) -> int:
    acc = 0
    for c in reversed(poly):
        acc = acc * x + c
    return acc


def _poly_mul_int(a: Sequence[int], b: Sequence[int]) -> List[int]:
    res = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        if x:
            for j, y in enumerate(b):
                res[i + j] += x * y
    return res


def _real_root_intervals(poly: List[int], lo: int, hi: int) -> List[Tuple[int, int]]:
    """Return monotone bracket intervals [a, b] containing all real roots of poly in [lo, hi]."""
    while len(poly) > 1 and poly[-1] == 0:
        poly.pop()
    deg = len(poly) - 1
    if deg <= 0:
        return []
    if deg == 1:
        return [(lo, hi)]
    deriv = [i * poly[i] for i in range(1, len(poly))]
    crit_pts: List[int] = [lo]
    for a, b in _real_root_intervals(deriv, lo, hi):
        # Find integer critical point or bracket midpoint where derivative changes sign
        va = _poly_eval_int(deriv, a)
        vb = _poly_eval_int(deriv, b)
        if va == 0:
            crit_pts.append(a)
        elif vb == 0:
            crit_pts.append(b)
        elif (va < 0 < vb) or (va > 0 > vb):
            l_cur, r_cur = a, b
            vl = va
            while r_cur - l_cur > 1:
                mid = (l_cur + r_cur) // 2
                vm = _poly_eval_int(deriv, mid)
                if vm == 0:
                    l_cur = r_cur = mid
                    break
                if (vl < 0 < vm) or (vl > 0 > vm):
                    r_cur = mid
                else:
                    l_cur = mid
                    vl = vm
            crit_pts.append(l_cur)
            if r_cur != l_cur:
                crit_pts.append(r_cur)
    crit_pts.append(hi)
    pts = sorted(set(crit_pts))
    return [(pts[i], pts[i + 1]) for i in range(len(pts) - 1)]


def _find_int_roots_bounded(poly: Sequence[int], bound: int) -> List[int]:
    p = list(poly)
    while len(p) > 1 and p[-1] == 0:
        p.pop()
    if len(p) <= 1 or bound < 0:
        return []
    roots: set[int] = set()
    if _poly_eval_int(p, 0) == 0:
        roots.add(0)
    if bound <= 2000:
        for r in range(-bound, bound + 1):
            if _poly_eval_int(p, r) == 0:
                roots.add(r)
        return sorted(roots)

    for a, b in _real_root_intervals(p, -bound, bound):
        va = _poly_eval_int(p, a)
        vb = _poly_eval_int(p, b)
        if va == 0:
            roots.add(a)
        if vb == 0:
            roots.add(b)
        if (va < 0 < vb) or (va > 0 > vb):
            l_cur, r_cur = a, b
            vl = va
            while l_cur <= r_cur:
                mid = (l_cur + r_cur) // 2
                vm = _poly_eval_int(p, mid)
                if vm == 0:
                    roots.add(mid)
                    break
                if (vl < 0 < vm) or (vl > 0 > vm):
                    r_cur = mid - 1
                else:
                    l_cur = mid + 1
                    vl = _poly_eval_int(p, l_cur) if l_cur <= r_cur else vl
    return sorted(roots)


def coppersmith_univariate_small_roots(
    coeffs: Sequence[int],
    modulus: int,
    root_bound: int,
    m: int = 2,
) -> List[int]:
    """
    Bounded Howgrave-Graham / Coppersmith univariate small-root finder mod `modulus`.
    `coeffs[i]` is the coefficient of x^i in ascending order.
    Enforces degree d <= 5 and lattice dimension <= 20 prior to LLL.
    """
    if isinstance(modulus, bool) or not isinstance(modulus, int) or modulus <= 1:
        raise ValueError(f"modulus must be an integer > 1, got {modulus!r}")
    if isinstance(root_bound, bool) or not isinstance(root_bound, int) or root_bound < 0:
        raise ValueError(f"root_bound must be a non-negative integer, got {root_bound!r}")
    if isinstance(m, bool) or not isinstance(m, int) or m < 1:
        raise ValueError(f"m must be a positive integer, got {m!r}")

    c = [int(v) % modulus for v in coeffs]
    while c and c[-1] == 0:
        c.pop()
    if len(c) <= 1:
        raise ValueError("Polynomial must be non-constant mod modulus")

    d = len(c) - 1
    if d > 5:
        raise ValueError(f"Polynomial degree {d} > 5 exceeds Coppersmith cap")
    lc = c[-1]
    if math.gcd(lc, modulus) != 1:
        raise ValueError("Leading coefficient must be coprime to modulus")

    inv_lc = pow(lc, -1, modulus)
    f_monic = [(v * inv_lc) % modulus for v in c]

    # Build Howgrave-Graham shift polynomials g_{i,j}(x) = N^{m-i} * x^j * f(x)^i
    # for i in 0..m-1, j in 0..d-1, plus i=m, j in 0..d-1 (when (m+1)*d <= 20).
    total_rows = (m + 1) * d
    if total_rows > 20:
        raise ValueError(f"Coppersmith lattice dimension {total_rows} > 20")

    x_scale = max(1, int(root_bound))
    f_pows: List[List[int]] = [[1]]
    for _ in range(m):
        f_pows.append(_poly_mul_int(f_pows[-1], f_monic))

    cols = total_rows
    basis: List[List[int]] = []
    for i in range(m + 1):
        n_pow = modulus ** (m - i)
        fi = f_pows[i]
        for j in range(d):
            row = [0] * cols
            for k, ck in enumerate(fi):
                col_idx = k + j
                if col_idx < cols:
                    row[col_idx] = n_pow * ck * (x_scale ** col_idx)
            basis.append(row)

    reduced = lll_reduce_exact(basis)
    found: set[int] = set()
    for row in reduced:
        # Unscale row[k] by x_scale^k; skip if non-divisible
        if any(row[k] % (x_scale ** k) != 0 for k in range(cols)):
            continue
        poly_h = [row[k] // (x_scale ** k) for k in range(cols)]
        if not any(poly_h):
            continue
        for r in _find_int_roots_bounded(poly_h, root_bound):
            if abs(r) <= root_bound and (_poly_eval_int(f_monic, r) % modulus) == 0:
                found.add(r)

    return sorted(found)


def gematria_subset_sum(weights: Sequence[int], target_sum: int) -> Optional[List[int]]:
    """
    Bounded LLL subset-sum solver (CJLOSS lattice) for Gematria weight matching.
    Capped at len(weights) <= 19 (lattice dimension <= 20).
    Returns sorted list of selected indices or None.
    """
    w = [int(x) for x in weights]
    n = len(w)
    if n > 19:
        raise ValueError(f"gematria_subset_sum refuses len(weights)={n} > 19")
    if target_sum == 0:
        return []
    if n == 0:
        return None

    scale = (math.isqrt(n + 1) + 2) * 2
    basis: List[List[int]] = []
    for i in range(n):
        row = [0] * (n + 1)
        row[i] = 2
        row[n] = scale * w[i]
        basis.append(row)
    target_row = [1] * n + [scale * int(target_sum)]
    basis.append(target_row)

    reduced = lll_reduce_exact(basis)
    for row in reduced:
        if row[-1] != 0:
            continue
        if not all(abs(v) == 1 for v in row[:n]):
            continue
        for sgn in (1, -1):
            idxs = [i for i in range(n) if (1 + sgn * row[i]) == 2]
            if idxs and sum(w[i] for i in idxs) == target_sum:
                return idxs
    return None


__all__ = [
    "lll_reduce_exact",
    "find_gematria_linear_relations",
    "detect_truncated_lcg_mod29",
    "babai_nearest_plane",
    "coppersmith_univariate_small_roots",
    "gematria_subset_sum",
]
