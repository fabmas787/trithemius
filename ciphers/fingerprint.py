"""
Fingerprint — Statistical Fingerprint & Likelihood-Free Forward Simulation for Z29 Ciphertexts.
Standard library only: math, random, collections. Zero external dependencies.

Enables Likelihood-Free Inference (Analysis by Synthesis):
Instead of decrypting and scoring every hypothesis, forward-simulate each cipher family
on known plaintexts and compare summary statistic vectors (doublet rate, Z-score,
IoC*N, consecutive difference distributions) against the empirical manuscript fingerprint.
"""

from __future__ import annotations
import math
import random
from collections import Counter
from typing import Dict, List, Any, Optional, Sequence, Tuple

EMPIRICAL_UNSOLVED_LP = {
    "doublet_rate": 0.00663785,   # 86 doublets / 12,955 transitions = 0.66%
    "doublet_z": -17.4,           # Extreme negative deviation
    "ioc_n": 1.000,               # Flat unigram distribution
    "diff_zero_ratio": 0.1924,    # Severe suppression at Delta = 0
}


def doublet_rate(c: Sequence[int]) -> float:
    """Fraction of consecutive identical symbols: sum(c[i] == c[i+1]) / (len(c) - 1)."""
    if len(c) < 2:
        return 0.0
    return sum(1 for a, b in zip(c, c[1:]) if a == b) / (len(c) - 1)


def doublet_z(c: Sequence[int], n: int = 29) -> float:
    """
    Standard score of observed doublets against null hypothesis of uniform independent symbols.
    Expected mean = (L - 1) / n; variance = (L - 1) * (1/n) * (1 - 1/n).
    """
    pairs = len(c) - 1
    if pairs < 1:
        return 0.0
    p = 1.0 / n
    observed = sum(1 for a, b in zip(c, c[1:]) if a == b)
    expected = pairs * p
    std_dev = math.sqrt(pairs * p * (1.0 - p))
    return (observed - expected) / std_dev


def ioc_n(c: Sequence[int], n: int = 29) -> float:
    """
    Normalized Index of Coincidence scaled by alphabet size n:
    IoC * n = n * sum(f_i * (f_i - 1)) / (L * (L - 1)).
    Flat random text approaches 1.00; natural English text reaches ~1.7 - 2.0.
    """
    L = len(c)
    if L < 2:
        return 0.0
    counts = Counter(c)
    numerator = sum(v * (v - 1) for v in counts.values())
    return (n * numerator) / (L * (L - 1))


def diff_hist(c: Sequence[int], n: int = 29) -> List[int]:
    """Histogram of modular consecutive differences Delta_i = (c_{i+1} - c_i) mod n."""
    if len(c) < 2:
        return [0] * n
    h = Counter((b - a) % n for a, b in zip(c, c[1:]))
    return [h.get(d, 0) for d in range(n)]


def fingerprint(c: Sequence[int], n: int = 29) -> Dict[str, Any]:
    """Extract comprehensive 4D summary statistical fingerprint vector."""
    L = len(c)
    if L < 2:
        return {
            "length": L,
            "ioc_n": 0.0,
            "doublet_rate": 0.0,
            "doublet_z": 0.0,
            "diff_zero_ratio": 0.0,
            "diff_histogram": [0] * n,
        }

    h = diff_hist(c, n)
    pairs = L - 1
    expected_bin_count = pairs / n

    diff_zero_ratio = (h[0] / expected_bin_count) if expected_bin_count > 0 else 0.0

    return {
        "length": L,
        "ioc_n": ioc_n(c, n),
        "doublet_rate": doublet_rate(c),
        "doublet_z": doublet_z(c, n),
        "diff_zero_ratio": diff_zero_ratio,
        "diff_histogram": h,
    }


def simulate(family: str, plaintext: Sequence[int], rng: Optional[random.Random] = None, n: int = 29, **kw) -> List[int]:
    """
    Forward-simulate a cipher family over an integer plaintext sequence [0..n-1].
    Supported families:
    - 'vigenere': Periodic key of specified 'period'
    - 'otp': Uniform unconstrained one-time pad
    - 'otp_norepeat': One-time pad with strict no-consecutive-duplicate ciphertext rule
    - 'chain_mod29': c_i = (c_{i-1} + k_i) mod n with non-zero increments k_i in 1..n-1
    """
    if rng is None:
        rng = random.Random()

    fam = family.lower()

    if fam == "vigenere":
        m = kw.get("period", 8)
        k = [rng.randrange(n) for _ in range(m)]
        return [(x + k[i % m]) % n for i, x in enumerate(plaintext)]

    if fam == "otp":
        return [(x + rng.randrange(n)) % n for x in plaintext]

    if fam == "otp_norepeat":
        if n <= 1:
            raise ValueError("otp_norepeat requires alphabet size n >= 2")
        out = []
        prev = None
        for x in plaintext:
            while True:
                c = (x + rng.randrange(n)) % n
                if c != prev:
                    break
            out.append(c)
            prev = c
        return out

    if fam == "chain_mod29":
        # Chain cipher where difference is non-zero
        if not plaintext:
            return []
        if n <= 1:
            raise ValueError("chain_mod29 requires alphabet size n >= 2")
        out = []
        prev = rng.randrange(n)
        out.append(prev)
        for _ in plaintext[1:]:
            step = rng.randrange(1, n)  # 1 to n-1 (no step 0)
            c = (prev + step) % n
            out.append(c)
            prev = c
        return out

    if fam == "markov_copy_t":
        # First-order Markov process calibrated to EMPIRICAL_UNSOLVED_LP doublet suppression
        if not plaintext:
            return []
        p_same = float(kw.get("doublet_prob", EMPIRICAL_UNSOLVED_LP["doublet_rate"]))
        p_same = max(0.0, min(1.0, p_same))
        out = [rng.randrange(n)]
        for _ in plaintext[1:]:
            prev = out[-1]
            if n > 1 and rng.random() >= p_same:
                c = (prev + rng.randrange(1, n)) % n
            else:
                c = prev
            out.append(c)
        return out

    if fam == "edge_coupled_pseudotext":
        # Word-length-matched synthetic tokens with inter-word boundary transitions
        # last(w_{t-1}) -> first(w_t) and doublet-suppressed interior runes r_j != r_{j-1}.
        total = len(plaintext)
        if total == 0:
            return []
        word_lengths = kw.get("word_lengths")
        if word_lengths is None:
            word_lengths = []
            rem = total
            while rem > 0:
                wl = min(rem, rng.randint(2, 6))
                word_lengths.append(wl)
                rem -= wl
        out: List[int] = []
        prev_last: Optional[int] = None
        # Deterministic-per-call boundary coupling table: last(w_{t-1}) -> preferred first(w_t)
        boundary_shift = rng.randrange(1, n) if n > 1 else 0
        for wl in word_lengths:
            if wl <= 0:
                continue
            if prev_last is None:
                first = rng.randrange(n)
            else:
                # 65% edge-coupled transition, 35% uniform fallback
                if rng.random() < 0.65:
                    first = (prev_last + boundary_shift) % n
                else:
                    first = rng.randrange(n)
            word = [first]
            for _ in range(1, wl):
                prev = word[-1]
                nxt = (prev + rng.randrange(1, n)) % n if n > 1 else prev
                word.append(nxt)
            out.extend(word)
            prev_last = word[-1]
        return out[:total]

    if fam == "quasigroup_loop":
        if not plaintext:
            return []
        e = int(kw.get("right_identity", 14)) % n
        sigma = list(range(n))
        beta = list(range(n))
        rng.shuffle(sigma)
        rng.shuffle(beta)
        inv_sigma = [0] * n
        for idx_s, val_s in enumerate(sigma):
            inv_sigma[val_s] = idx_s
        be = beta[e]
        prev = int(kw.get("iv", rng.randrange(n))) % n
        out = []
        for p_raw in plaintext:
            p = int(p_raw) % n
            c_val = sigma[(inv_sigma[prev] + beta[p] - be) % n]
            out.append(c_val)
            prev = c_val
        return out

    if fam == "chaocipher29":
        if not plaintext:
            return []
        left = list(range(n))
        right = list(range(n))
        rng.shuffle(left)
        rng.shuffle(right)
        nadir = n // 2
        out = []
        for p_raw in plaintext:
            p = int(p_raw) % n
            idx = right.index(p)
            c_val = left[idx]
            out.append(c_val)
            # Left wheel permute: bring idx to zenith, extract idx+1, insert at nadir
            left = left[idx:] + left[:idx]
            extracted_l = left.pop(1)
            left.insert(nadir, extracted_l)
            # Right wheel permute: bring idx to zenith, shift 1, extract idx+2 (now 2), insert at nadir
            right = right[idx:] + right[:idx]
            right = right[1:] + right[:1]
            extracted_r = right.pop(2)
            right.insert(nadir, extracted_r)
        return out

    if fam == "gromark_z29":
        if not plaintext:
            return []
        lags = tuple(kw.get("lags", (5, 4)))
        a, b = int(lags[0]), int(lags[1])
        p_len = max(a, b)
        ks = [rng.randrange(n) for _ in range(p_len)]
        while len(ks) < len(plaintext):
            ks.append((ks[-a] + ks[-b]) % n)
        if kw.get("mixed"):
            perm = list(range(n))
            rng.shuffle(perm)
            return [perm[(int(p) + ks[i]) % n] for i, p in enumerate(plaintext)]
        return [(int(p) + ks[i]) % n for i, p in enumerate(plaintext)]

    if fam == "quagmire3":
        if not plaintext:
            return []
        period = max(1, int(kw.get("period", 7)))
        perm = list(range(n))
        rng.shuffle(perm)
        inv_perm = [0] * n
        for idx_p, val_p in enumerate(perm):
            inv_perm[val_p] = idx_p
        shifts = [rng.randrange(n) for _ in range(period)]
        return [perm[(inv_perm[int(p) % n] + shifts[i % period]) % n] for i, p in enumerate(plaintext)]

    raise ValueError(f"Unknown cipher family: {family}")


def boundary_preserving_word_shuffle(
    words: Sequence[Sequence[int]],
    rng: Optional[random.Random] = None,
) -> Tuple[List[List[int]], Dict[str, Any]]:
    """
    Permute words strictly within buckets sharing (w[0], w[-1]).
    Returns (shuffled_words, diagnostics) where diagnostics reports:
    moved_fraction, singleton_fraction, and low_mobility_warning (singleton_fraction > 0.70).
    """
    if rng is None:
        rng = random.Random()
    n_words = len(words)
    if n_words == 0:
        return [], {
            "moved_fraction": 0.0,
            "singleton_fraction": 0.0,
            "low_mobility_warning": False,
        }

    buckets: Dict[Optional[Tuple[int, int]], List[int]] = {}
    for idx, w in enumerate(words):
        key = (w[0], w[-1]) if len(w) > 0 else None
        buckets.setdefault(key, []).append(idx)

    perm = list(range(n_words))
    singleton_count = 0
    for indices in buckets.values():
        if len(indices) == 1:
            singleton_count += 1
        else:
            shuffled_indices = list(indices)
            rng.shuffle(shuffled_indices)
            for orig_i, new_i in zip(indices, shuffled_indices):
                perm[orig_i] = new_i

    shuffled_words = [list(words[perm[i]]) for i in range(n_words)]
    moved_count = sum(1 for i in range(n_words) if perm[i] != i)
    singleton_fraction = singleton_count / n_words
    return shuffled_words, {
        "moved_fraction": moved_count / n_words,
        "singleton_fraction": singleton_fraction,
        "low_mobility_warning": singleton_fraction > 0.70,
    }


def compare_fingerprints(fp1: Dict[str, Any], fp2: Dict[str, Any] = EMPIRICAL_UNSOLVED_LP) -> float:
    """
    Compute Euclidean distance between summary statistical features:
    Weights: IoC*N (1.0), Doublet Rate (10.0), Diff-0 Ratio (1.0).
    """
    d_ioc = fp1.get("ioc_n", 1.0) - fp2.get("ioc_n", 1.0)
    d_dbl = (fp1.get("doublet_rate", 0.0) - fp2.get("doublet_rate", 0.0)) * 10.0
    d_diff0 = fp1.get("diff_zero_ratio", 1.0) - fp2.get("diff_zero_ratio", 1.0)
    return math.sqrt(d_ioc**2 + d_dbl**2 + d_diff0**2)
