"""
Bounded Elliptic Curve Over F_p Keystream & Pairing Audit Engine.

Pure ciphers/ module (zero imports from agents/ or workstation/).
Opt-in diagnostic solver invoked only via `/crack --ecc-stream`.
"""

from __future__ import annotations

import math
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

from ciphers.agrippa import decode_runes, index_to_rune

M = 29
DEFAULT_ECC_PRIME = 3301
HARD_MAX_STEPS = 100_000
HARD_MAX_PRIME_BITS = 64
HARD_MAX_EMBEDDING_DEGREE = 6
HARD_MAX_TIMEOUT = 60.0

Point = Optional[Tuple[int, int]]
_MR_BASES_64 = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)


def is_probable_prime_bpsw(n: int) -> bool:
    """Deterministic Miller-Rabin for all n < 2^64 (plus Lucas check above)."""
    if n < 2:
        return False
    for p in _MR_BASES_64:
        if n == p:
            return True
        if n % p == 0:
            return False
    if n < _MR_BASES_64[-1] * _MR_BASES_64[-1]:
        return True

    d = n - 1
    s = 0
    while (d & 1) == 0:
        d >>= 1
        s += 1

    for a in _MR_BASES_64:
        if a >= n:
            break
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        composite = True
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                composite = False
                break
        if composite:
            return False
    return True


def tonelli_shanks(n: int, p: int) -> Optional[int]:
    """Compute square root r mod odd prime p such that r^2 == n (mod p), or None."""
    n_mod = n % p
    if n_mod == 0:
        return 0
    if p == 2:
        return n_mod
    if pow(n_mod, (p - 1) // 2, p) != 1:
        return None
    if (p & 3) == 3:
        r = pow(n_mod, (p + 1) // 4, p)
        return min(r, p - r)

    q = p - 1
    s = 0
    while (q & 1) == 0:
        q >>= 1
        s += 1
    z = 2
    while pow(z, (p - 1) // 2, p) != p - 1:
        z += 1
    m = s
    c = pow(z, q, p)
    t = pow(n_mod, q, p)
    r = pow(n_mod, (q + 1) // 2, p)
    while t != 1:
        i = 1
        t2i = (t * t) % p
        while t2i != 1:
            t2i = (t2i * t2i) % p
            i += 1
        b = pow(c, 1 << (m - i - 1), p)
        m = i
        c = (b * b) % p
        t = (t * c) % p
        r = (r * b) % p
    return min(r, p - r)


class EllipticCurveFp:
    """Short Weierstrass elliptic curve E(F_p): y^2 = x^3 + ax + b (mod p)."""

    def __init__(self, p: int, a: int, b: int) -> None:
        if isinstance(p, bool) or not isinstance(p, int) or p <= 2:
            raise ValueError(f"ECC prime must be an integer > 2, got {p!r}")
        if p.bit_length() > HARD_MAX_PRIME_BITS:
            raise ValueError(f"ECC prime exceeds {HARD_MAX_PRIME_BITS}-bit limit ({p.bit_length()} bits)")
        if not is_probable_prime_bpsw(p):
            raise ValueError(f"ECC prime candidate {p} failed primality check")
        self.p = p
        self.a = int(a) % p
        self.b = int(b) % p
        disc = (4 * pow(self.a, 3, p) + 27 * pow(self.b, 2, p)) % p
        if disc == 0:
            raise ValueError(f"Singular Weierstrass curve over F_{p}: 4a^3 + 27b^2 == 0")

    def is_on_curve(self, pt: Point) -> bool:
        if pt is None:
            return True
        x, y = pt
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0

    def neg(self, pt: Point) -> Point:
        if pt is None:
            return None
        return (pt[0] % self.p, (-pt[1]) % self.p)

    def add(self, P: Point, Q: Point) -> Point:
        if P is None:
            return Q
        if Q is None:
            return P
        p = self.p
        x1, y1 = P[0] % p, P[1] % p
        x2, y2 = Q[0] % p, Q[1] % p
        if x1 == x2:
            if (y1 + y2) % p == 0:
                return None
            num = (3 * x1 * x1 + self.a) % p
            den = (2 * y1) % p
        else:
            num = (y2 - y1) % p
            den = (x2 - x1) % p
        lam = (num * pow(den, -1, p)) % p
        x3 = (lam * lam - x1 - x2) % p
        y3 = (lam * (x1 - x3) - y1) % p
        return (x3, y3)

    def mul(self, k: int, P: Point) -> Point:
        if k < 0:
            return self.mul(-k, self.neg(P))
        res: Point = None
        addend: Point = P
        kk = k
        while kk > 0 and addend is not None:
            if kk & 1:
                res = self.add(res, addend)
            addend = self.add(addend, addend)
            kk >>= 1
        return res

    def hasse_bounds(self) -> Tuple[int, int]:
        """Return Hasse interval (lower, upper) for #E(F_p)."""
        two_sqrt_p = math.isqrt(4 * self.p)
        return (self.p + 1 - two_sqrt_p, self.p + 1 + two_sqrt_p)

    def first_point(self, min_x: int = 0) -> Point:
        """Deterministically return the first point on E(F_p) ordered by x >= min_x."""
        p = self.p
        for x in range(min_x, p):
            rhs = (pow(x, 3, p) + self.a * x + self.b) % p
            y = tonelli_shanks(rhs, p)
            if y is not None:
                return (x, y)
        return None


def _line_eval(curve: EllipticCurveFp, T: Tuple[int, int], P: Tuple[int, int], R: Tuple[int, int]) -> Tuple[int, int]:
    """Evaluate chord/tangent line through T and P and vertical line through T+P at point R as (num, den)."""
    p = curve.p
    tx, ty = T
    px, py = P
    rx, ry = R
    if tx == px and (ty + py) % p == 0:
        return ((rx - tx) % p, 1)
    if tx == px and ty == py:
        lam = ((3 * tx * tx + curve.a) * pow((2 * ty) % p, -1, p)) % p
    else:
        lam = ((py - ty) * pow((px - tx) % p, -1, p)) % p
    x3 = (lam * lam - tx - px) % p
    num = (ry - ty - lam * (rx - tx)) % p
    den = (rx - x3) % p
    return (num, den)


def _miller_fn(curve: EllipticCurveFp, P: Tuple[int, int], R: Tuple[int, int], n: int) -> Optional[int]:
    """Compute Miller function f_{n, P}(R) mod p, returning None if a divisor singularity hits."""
    p = curve.p
    f_num = 1
    f_den = 1
    T: Point = P
    for bit_idx in range(n.bit_length() - 2, -1, -1):
        if T is None:
            return None
        l_n, l_d = _line_eval(curve, T, T, R)
        if l_d == 0 or l_n == 0:
            return None
        f_num = (f_num * f_num % p) * l_n % p
        f_den = (f_den * f_den % p) * l_d % p
        T = curve.add(T, T)
        if (n >> bit_idx) & 1:
            if T is None:
                return None
            l_n, l_d = _line_eval(curve, T, P, R)
            if l_d == 0:
                return None
            # At final step when T + P == O, l_n corresponds to vertical line (rx - tx); den=1 already
            if l_n == 0:
                return None
            f_num = (f_num * l_n) % p
            f_den = (f_den * l_d) % p
            T = curve.add(T, P)
    if f_den == 0:
        return None
    return (f_num * pow(f_den, -1, p)) % p


def miller_weil_pairing(
    curve: EllipticCurveFp,
    P: Point,
    Q: Point,
    order_n: int,
) -> int:
    """
    Compute bounded Weil pairing e_n(P, Q) in F_p^* for F_p-rational n-torsion points.
    Returns 1 on trivial/degenerate inputs or when P, Q are linearly dependent over F_p.
    """
    if P is None or Q is None or P == Q or order_n <= 1:
        return 1
    if not curve.is_on_curve(P) or not curve.is_on_curve(Q):
        raise ValueError("Points P and Q must lie on curve")
    if curve.mul(order_n, P) is not None or curve.mul(order_n, Q) is not None:
        raise ValueError(f"Points must have order dividing {order_n}")

    p = curve.p
    # Find deterministic auxiliary F_p point S avoiding poles/zeros in Miller's divisor
    for sx in range(p):
        S = curve.first_point(min_x=sx)
        if S is None:
            break
        q_plus_s = curve.add(Q, S)
        p_minus_s = curve.add(P, curve.neg(S))
        neg_s = curve.neg(S)
        if None in (q_plus_s, p_minus_s, neg_s):
            continue
        fp_qs = _miller_fn(curve, P, q_plus_s, order_n)
        fp_s = _miller_fn(curve, P, S, order_n)
        fq_ps = _miller_fn(curve, Q, p_minus_s, order_n)
        fq_ns = _miller_fn(curve, Q, neg_s, order_n)
        if None in (fp_qs, fp_s, fq_ps, fq_ns) or fp_s == 0 or fq_ps == 0 or fq_ns == 0:
            continue
        num = (fp_qs * fq_ns) % p  # type: ignore[operator]
        den = (fp_s * fq_ps) % p  # type: ignore[operator]
        return (num * pow(den, -1, p)) % p
    return 1


def check_mov_embedding_degree(
    p: int,
    order_n: int,
    max_k: int = 6,
) -> Optional[int]:
    """Return smallest embedding degree 1 <= k <= min(max_k, 6) with p^k == 1 (mod order_n), or None."""
    if order_n <= 1:
        return None
    cap = min(max(1, int(max_k)), HARD_MAX_EMBEDDING_DEGREE)
    p_pow = 1
    for k in range(1, cap + 1):
        p_pow = (p_pow * p) % order_n
        if p_pow == 1:
            return k
    return None


def _build_scorer():
    from ciphers.taxonomy import score_composite_runes

    try:
        from ciphers.rust_accel import is_rust_available
        from ciphers.spectral_masc import build_high_order_z29_lm

        rust_lm = None
        if is_rust_available():
            lm = build_high_order_z29_lm(order=5, cache_dir=None)
            rust_lm = getattr(lm, "_rust_lm", None)
    except Exception:
        rust_lm = None

    def _score(dec: List[int]) -> float:
        base = float(score_composite_runes(dec))
        if rust_lm is not None and hasattr(rust_lm, "score_batch_par") and dec:
            try:
                return float(rust_lm.score_batch_par([dec])[0])
            except Exception:
                pass
        return base

    return _score


def _decrypt_stream(cipher: Sequence[int], ks: Sequence[int], mode: str) -> List[int]:
    if mode == "sub":
        return [(c - k) % M for c, k in zip(cipher, ks)]
    if mode == "add":
        return [(c + k) % M for c, k in zip(cipher, ks)]
    return [(k - c) % M for c, k in zip(cipher, ks)]


def sweep_ecc_keystreams(
    cipher_indices: Sequence[int],
    prime: int = DEFAULT_ECC_PRIME,
    curve: Optional[EllipticCurveFp] = None,
    max_steps: int = 10_000,
    timeout: float = 10.0,
    cancel_event: Optional[Any] = None,
) -> Dict[str, Any]:
    """
    Test E(F_p) scalar-multiple coordinate keystreams (x(tP) mod 29, y(tP) mod 29)
    across sub / add / beaufort, bounded by max_steps total additions and timeout <= 60s.
    """
    c_idx = [int(x) % M for x in cipher_indices]
    if not c_idx:
        raise ValueError("cipher_indices must be non-empty for --ecc-stream")
    p_val = curve.p if curve is not None else int(prime)
    if p_val <= 2 or p_val.bit_length() > HARD_MAX_PRIME_BITS or not is_probable_prime_bpsw(p_val):
        raise ValueError(f"ECC prime must be a prime > 2 and <= 64 bits, got {p_val}")

    eff_max_steps = min(max(1, int(max_steps)), HARD_MAX_STEPS)
    eff_timeout = min(max(0.001, float(timeout)), HARD_MAX_TIMEOUT)
    deadline = time.monotonic() + eff_timeout
    score_fn = _build_scorer()

    def _iter_curves():
        if curve is not None:
            yield curve
            return
        for a in range(p_val):
            for b in range(1 if a == 0 else 0, p_val):
                try:
                    yield EllipticCurveFp(p_val, a, b)
                except ValueError:
                    continue

    per_curve_cap = eff_max_steps if curve is not None else min(eff_max_steps, 200)
    steps_used = 0
    curves_tested = 0
    top_candidates: List[Dict[str, Any]] = []
    status = "completed"

    for cur in _iter_curves():
        if steps_used >= eff_max_steps:
            status = "capped"
            break
        if cancel_event is not None and cancel_event.is_set():
            status = "cancelled"
            break
        if time.monotonic() >= deadline:
            status = "timed_out"
            break

        pt0 = cur.first_point()
        curves_tested += 1
        if pt0 is None:
            continue

        xs: List[int] = []
        ys: List[int] = []
        cur_pt: Point = pt0
        local_steps = min(len(c_idx), per_curve_cap, eff_max_steps - steps_used)
        aborted = False
        for _ in range(local_steps):
            if cur_pt is None:
                break
            xs.append(cur_pt[0] % M)
            ys.append(cur_pt[1] % M)
            steps_used += 1
            if (steps_used & 255) == 0:
                if cancel_event is not None and cancel_event.is_set():
                    status = "cancelled"
                    aborted = True
                    break
                if time.monotonic() >= deadline:
                    status = "timed_out"
                    aborted = True
                    break
            cur_pt = cur.add(cur_pt, pt0)

        if aborted:
            break

        if len(xs) >= min(len(c_idx), 1):
            c_slice = c_idx[: len(xs)]
            for coord_name, ks in (("x", xs), ("y", ys)):
                for mode in ("sub", "add", "beaufort"):
                    dec = _decrypt_stream(c_slice, ks, mode)
                    sc = round(score_fn(dec), 4)
                    pt_runes = "".join(index_to_rune(val) for val in dec)
                    cand = {
                        "curve": {"p": cur.p, "a": cur.a, "b": cur.b},
                        "base_point": [pt0[0], pt0[1]],
                        "coord": coord_name,
                        "mode": mode,
                        "score": sc,
                        "keystream_len": len(ks),
                        "plaintext_runes": pt_runes,
                        "plaintext_latin": decode_runes(pt_runes),
                    }
                    top_candidates.append(cand)
            top_candidates.sort(key=lambda item: -item["score"])
            del top_candidates[5:]

        if steps_used >= eff_max_steps:
            # Stopped due to budget ceiling before exhausting curve enumeration or len(c_idx)
            if curve is None or len(xs) < len(c_idx):
                status = "capped"
            break

    best_score = top_candidates[0]["score"] if top_candidates else None
    return {
        "status": status,
        "prime": p_val,
        "curves_tested": curves_tested,
        "steps_used": steps_used,
        "best_score": best_score,
        "top_candidates": top_candidates,
    }
