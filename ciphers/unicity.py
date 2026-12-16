"""
Unicity — Identifiability Budget and Shannon Unicity Distance for Z29 Ciphertexts.
Standard library only: math. Zero external dependencies.

Calculates the information-theoretic identifiability limits of candidate ciphers:
- Language redundancy D = log2(n) - H_L
- Unicity distance U = H(K) / D
- Maximum resolvable periodic key length m_max = N * D / log2(n)
"""

from __future__ import annotations
import math
from typing import Dict, Any, Optional

DEFAULT_LANGUAGE_ENTROPY_BITS: float = 2.5
_LOG2_29 = math.log2(29)


def _require_pos_int(params: Dict[str, Any], key: str, default: Optional[int] = None) -> int:
    val = params.get(key, default)
    if isinstance(val, bool) or not isinstance(val, int) or val < 1:
        raise ValueError(f"{key} must be a positive integer, got {val!r}")
    return val


def estimate_keyspace_entropy_bits(family: str, **params: Any) -> float:
    """Estimate keyspace entropy H(K) in bits for a given GF(29)/Z29 cipher family."""
    fam = str(family).strip().lower()
    if fam in ("vigenere_periodic", "progressive", "word_reset"):
        return _require_pos_int(params, "period") * _LOG2_29
    if fam == "autokey":
        return _require_pos_int(params, "primer_len") * _LOG2_29
    if fam == "hill":
        dim = _require_pos_int(params, "dim")
        affine = bool(params.get("affine", False))
        gl_bits = math.fsum(math.log2((29 ** dim) - (29 ** i)) for i in range(dim))
        return gl_bits + (dim * _LOG2_29 if affine else 0.0)
    if fam == "masc":
        return math.fsum(math.log2(k) for k in range(1, 30))
    if fam == "sbox_affine_inv":
        return math.log2(28 * 29)
    if fam == "sbox_mobius":
        return math.log2(29 * 28 * 30)
    if fam == "sbox_power":
        return math.log2(12)
    if fam == "sbox_power_affine":
        return math.log2(12 * 28 * 29)
    if fam == "transposition_2d":
        if params.get("width") is not None:
            w = _require_pos_int(params, "width")
            return math.fsum(math.log2(k) for k in range(1, w + 1))
        if params.get("route_count") is not None:
            rc = _require_pos_int(params, "route_count")
            return math.log2(rc)
        raise ValueError("transposition_2d requires 'width' or 'route_count'")
    if fam in ("dictionary_sweep", "compound_dictionary"):
        vocab_size = _require_pos_int(params, "vocab_size")
        compound_k = _require_pos_int(params, "compound_k", default=1)
        return compound_k * math.log2(max(1, vocab_size))
    if fam == "atbash":
        return 0.0
    if fam == "affine_z29":
        return math.log2(28 * 29)
    if fam == "totient_stream":
        offset_count = _require_pos_int(params, "offset_count", default=1024)
        return math.log2(max(1, offset_count))
    if fam == "running_key":
        corpus_positions = _require_pos_int(params, "corpus_positions")
        return math.log2(max(1, corpus_positions))
    if fam == "truncated_lcg":
        return 3.0 * _LOG2_29
    if fam == "anti_repeat_stream":
        return 2.0 * _LOG2_29
    if fam in ("quagmire_1", "quagmire_2", "quagmire_3"):
        period = _require_pos_int(params, "period")
        perm_bits = (
            math.log2(_require_pos_int(params, "vocab_size"))
            if params.get("vocab_size") is not None
            else math.fsum(math.log2(k) for k in range(1, 30))
        )
        return perm_bits + period * _LOG2_29
    if fam == "quagmire_4":
        period = _require_pos_int(params, "period")
        perm_bits = (
            2.0 * math.log2(_require_pos_int(params, "vocab_size"))
            if params.get("vocab_size") is not None
            else 2.0 * math.fsum(math.log2(k) for k in range(1, 30))
        )
        return perm_bits + period * _LOG2_29
    if fam == "gromark_z29":
        primer_len = _require_pos_int(params, "primer_len")
        base_raw = params.get("base", 29)
        if isinstance(base_raw, bool) or not isinstance(base_raw, int) or base_raw < 2:
            raise ValueError(f"base must be an integer >= 2, got {base_raw!r}")
        primer_bits = primer_len * math.log2(base_raw)
        if params.get("arbitrary_alphabet"):
            alpha_bits = math.fsum(math.log2(k) for k in range(1, 30))
        elif params.get("vocab_size") is not None:
            alpha_bits = math.log2(_require_pos_int(params, "vocab_size"))
        else:
            alpha_bits = 0.0
        return primer_bits + alpha_bits
    if fam == "homophonic_reduced":
        k_plain = _require_pos_int(params, "k_plain", default=26)
        if k_plain < 2 or k_plain > 29:
            raise ValueError(f"k_plain must be in 2..29, got {k_plain!r}")
        return 29.0 * math.log2(k_plain)
    if fam == "prng_sweep":
        seed_count = _require_pos_int(params, "seed_count", default=1000)
        api_count = _require_pos_int(params, "api_count", default=4)
        mapping_count = _require_pos_int(params, "mapping_count", default=3)
        return math.log2(max(1, seed_count * api_count * mapping_count))
    if fam == "quasigroup_isotopic":
        perm_count = _require_pos_int(params, "perm_count", default=2)
        return perm_count * math.fsum(math.log2(k) for k in range(1, 30))
    if fam == "quasigroup_general":
        return 1510.0
    if fam == "chaocipher29":
        return 2.0 * math.fsum(math.log2(k) for k in range(1, 30))
    raise ValueError(f"Unknown cipher family: {family!r}")


def classify_unicity(
    family: str,
    n_symbols: int,
    language_entropy_bits: float = DEFAULT_LANGUAGE_ENTROPY_BITS,
    n: int = 29,
    **params: Any,
) -> Dict[str, Any]:
    """Classify ciphertext identifiability as IDENTIFIABLE or UNDERDETERMINED."""
    n_sym = max(0, int(n_symbols))
    d = redundancy(language_entropy_bits, n=n)
    budget_bits = n_sym * d
    try:
        key_bits = estimate_keyspace_entropy_bits(family, **params)
    except ValueError:
        return {
            "status": "UNDERDETERMINED",
            "family": family,
            "n_symbols": n_sym,
            "key_entropy_bits": None,
            "budget_bits": budget_bits,
            "unicity_distance": float("inf"),
            "spurious_keys_log2": float("inf"),
            "language_entropy_bits": language_entropy_bits,
            "reason": "unknown_family_or_params",
        }

    if key_bits == 0.0:
        u_dist = 0.0
    elif d <= 0.0:
        u_dist = float("inf")
    else:
        u_dist = key_bits / d

    status = "UNDERDETERMINED" if key_bits > budget_bits else "IDENTIFIABLE"
    return {
        "status": status,
        "family": family,
        "n_symbols": n_sym,
        "key_entropy_bits": key_bits,
        "budget_bits": budget_bits,
        "unicity_distance": u_dist,
        "spurious_keys_log2": max(0.0, key_bits - budget_bits),
        "language_entropy_bits": language_entropy_bits,
    }


def redundancy(language_entropy_bits: float, n: int = 29) -> float:
    """Compute per-symbol redundancy D = log2(n) - H_L in bits per symbol."""
    return math.log2(n) - language_entropy_bits


def unicity_distance(key_entropy_bits: float, language_entropy_bits: float, n: int = 29) -> float:
    """
    Shannon unicity distance: minimum ciphertext length required to uniquely determine the key.
    U = H(K) / D.
    """
    d = redundancy(language_entropy_bits, n=n)
    if d <= 0:
        return float("inf")
    return key_entropy_bits / d


def max_periodic_key_length(n_symbols: int, language_entropy_bits: float, n: int = 29) -> float:
    """
    Longest uniformly random periodic key (m symbols, entropy m * log2(n))
    resolvable from an observed ciphertext of n_symbols.
    m_max = n_symbols * D / log2(n).
    """
    d = redundancy(language_entropy_bits, n=n)
    if d <= 0:
        return 0.0
    return (n_symbols * d) / math.log2(n)


def max_unconstrained_periodic_key_length(
    n_symbols: int,
    min_runes_per_col: int = 16,
    hard_cap: int = 16,
) -> int:
    """
    Maximum periodic key length resolvable by unconstrained per-column/bigram solvers,
    requiring at least min_runes_per_col symbols per column and capped by hard_cap.
    """
    if n_symbols <= 0:
        return 1
    return min(hard_cap, max(1, n_symbols // max(1, min_runes_per_col)))


def identifiability_report(
    n_symbols: int,
    assumed_entropies: Optional[Dict[str, float]] = None,
    n: int = 29
) -> Dict[str, Any]:
    """
    Generate an identifiability budget report for an observed ciphertext of length n_symbols.
    Default entropy scenarios for English mapped to Z29:
    - Conservative (low redundancy, high entropy): 3.3 bits/symbol
    - Moderate (empirical bigram): 2.5 bits/symbol
    - Ideal (long-range English Shannon): 1.5 bits/symbol
    """
    if assumed_entropies is None:
        assumed_entropies = {
            "conservative_3_3": 3.3,
            "moderate_2_5": 2.5,
            "ideal_1_5": 1.5,
        }

    alphabet_entropy = math.log2(n)
    scenarios = {}

    for label, h_l in assumed_entropies.items():
        red = redundancy(h_l, n=n)
        max_m = max_periodic_key_length(n_symbols, h_l, n=n)
        scenarios[label] = {
            "assumed_entropy_bits": h_l,
            "redundancy_bits": red,
            "max_resolvable_periodic_key_len": round(max_m, 1),
        }

    return {
        "n_symbols": n_symbols,
        "alphabet_size": n,
        "max_symbol_entropy_bits": alphabet_entropy,
        "max_unconstrained_periodic_key_len": max_unconstrained_periodic_key_length(n_symbols),
        "scenarios": scenarios,
    }
