"""
Free Structural Falsifiers (A8+) & Dynamic Permutation Simulators over GF(29).

Implements zero-search algebraic/statistical falsification tests:
1. Playfair / digraph even-odd boundary doublet parity under stream, word, and Fehu reset rules.
2. Absent-symbol / grid-capacity depletion tests (5x5=25, 26, Trifid/Morse=27, 28, 5x6=30).
3. Rare-right-identity quasigroup loop (c_i = Q(c_{i-1}, p_i), Q(x, e)=x) word-slot compatibility.
4. Forward/inverse simulators for Chaocipher-29 and isotopic quasigroups, plus 4D fingerprint comparison.

Pure ciphers/ module (zero imports from agents/ or workstation/, numpy optional).
"""

from __future__ import annotations

from collections import Counter
import functools
import math
import random
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

M = 29

_ALLOWED_SINGLETON_RUNES = frozenset({24, 10, 3, 21})  # A, I, O, ING


def _to_indices_and_words(raw_text_or_indices: Union[str, Sequence[int]]) -> Tuple[List[int], List[List[int]]]:
    from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune
    from ciphers.oracle_eval import canonical_punctuation_normalize

    if isinstance(raw_text_or_indices, str):
        norm = canonical_punctuation_normalize(raw_text_or_indices)
        has_rune = any(ch in INDEX_BY_RUNE for ch in norm)
        src = norm if has_rune else latin_to_rune(norm)
        flat = [INDEX_BY_RUNE[ch] for ch in src if ch in INDEX_BY_RUNE]
        words: List[List[int]] = []
        cur: List[int] = []
        for ch in src:
            if ch in INDEX_BY_RUNE:
                cur.append(INDEX_BY_RUNE[ch])
            elif ch in ("•", " ", "\t", "\n", "\r"):
                if cur:
                    words.append(cur)
                    cur = []
        if cur:
            words.append(cur)
        if not words and flat:
            words = [flat]
        return flat, words

    flat = [int(x) % M for x in raw_text_or_indices]
    return flat, ([flat] if flat else [])


def _parity_counts_for_mode(
    flat: Sequence[int],
    words: Sequence[Sequence[int]],
    mode: str,
) -> Tuple[int, int, int]:
    """Return (even_start_doublets, odd_start_doublets, total_doublets) under reset mode."""
    even_d = 0
    odd_d = 0
    if mode == "stream":
        for i in range(len(flat) - 1):
            if flat[i] == flat[i + 1]:
                if (i % 2) == 0:
                    even_d += 1
                else:
                    odd_d += 1
    elif mode == "word":
        for w in words:
            for j in range(len(w) - 1):
                if w[j] == w[j + 1]:
                    if (j % 2) == 0:
                        even_d += 1
                    else:
                        odd_d += 1
    elif mode == "fehu":
        pos = 0
        for i in range(len(flat) - 1):
            if flat[i] == flat[i + 1]:
                if (pos % 2) == 0:
                    even_d += 1
                else:
                    odd_d += 1
            pos = 0 if flat[i] == 0 else (pos + 1)
    else:
        raise ValueError(f"Unsupported Playfair parity reset mode: {mode!r}")
    return even_d, odd_d, even_d + odd_d


def playfair_parity_test(
    raw_text_or_indices: Union[str, Sequence[int]],
    *,
    reset_modes: Sequence[str] = ("stream", "word", "fehu"),
    n_perm: int = 200,
    seed: int = 3301,
) -> Dict[str, Any]:
    """
    Test Playfair / Two-Square / Four-Square digraph boundary doublet parity.
    Under strict digraph encryption, no doublet occurs inside a pair (even-start pos % 2 == 0),
    so doublets can only appear at odd-start boundaries (pos % 2 == 1).
    """
    from ciphers.nist_f29 import exact_binomial_pvalue

    flat, words = _to_indices_and_words(raw_text_or_indices)
    n = len(flat)
    if n < 8:
        return {
            "length": n,
            "modes": {},
            "playfair_compatible": False,
            "verdict": "insufficient_data",
        }

    rng = random.Random(seed)
    mode_results: Dict[str, Dict[str, Any]] = {}
    any_compatible = False

    # Pre-build shuffled flat streams for permutation null
    perms: List[List[int]] = []
    if "stream" in reset_modes or "fehu" in reset_modes:
        buf = list(flat)
        for _ in range(max(10, n_perm)):
            rng.shuffle(buf)
            perms.append(list(buf))

    for mode in reset_modes:
        even_d, odd_d, tot_d = _parity_counts_for_mode(flat, words, mode)
        if tot_d < 4:
            mode_results[mode] = {
                "even_start_doublets": even_d,
                "odd_start_doublets": odd_d,
                "total_doublets": tot_d,
                "odd_fraction": (odd_d / tot_d) if tot_d > 0 else 0.0,
                "binomial_p_value": 1.0,
                "perm_p_value": 1.0,
                "verdict": "insufficient_doublets",
            }
            continue

        p_binom = float(exact_binomial_pvalue(even_d, tot_d, 0.5))
        obs_asym = (odd_d - even_d) / tot_d

        if mode == "word":
            word_lens = [len(w) for w in words]
            ge_count = 0
            trials = max(10, n_perm)
            buf = list(flat)
            for _ in range(trials):
                rng.shuffle(buf)
                s_words: List[List[int]] = []
                idx = 0
                for wl in word_lens:
                    s_words.append(buf[idx : idx + wl])
                    idx += wl
                pe, po, pt = _parity_counts_for_mode(buf, s_words, "word")
                p_asym = ((po - pe) / pt) if pt > 0 else 0.0
                if p_asym >= obs_asym - 1e-12:
                    ge_count += 1
            p_perm = (ge_count + 1) / (trials + 1)
        else:
            ge_count = 0
            for pseq in perms:
                pe, po, pt = _parity_counts_for_mode(pseq, words, mode)
                p_asym = ((po - pe) / pt) if pt > 0 else 0.0
                if p_asym >= obs_asym - 1e-12:
                    ge_count += 1
            p_perm = (ge_count + 1) / (len(perms) + 1)

        # Playfair requires overwhelming odd-start excess (even_d ~ 0 or strong asymmetry p < 0.01)
        if odd_d > even_d and p_binom < 0.01 and p_perm < 0.05:
            verdict = "compatible_parity_asymmetry"
            any_compatible = True
        else:
            verdict = "excluded_playfair_parity"

        mode_results[mode] = {
            "even_start_doublets": even_d,
            "odd_start_doublets": odd_d,
            "total_doublets": tot_d,
            "odd_fraction": round(odd_d / tot_d, 4),
            "binomial_p_value": round(p_binom, 6),
            "perm_p_value": round(p_perm, 6),
            "verdict": verdict,
        }

    if any_compatible:
        overall_verdict = "compatible_parity_asymmetry"
    elif all(r["verdict"] == "insufficient_doublets" for r in mode_results.values()):
        overall_verdict = "insufficient_doublets"
    else:
        overall_verdict = "excluded_playfair_parity"

    return {
        "length": n,
        "modes": mode_results,
        "playfair_compatible": any_compatible,
        "verdict": overall_verdict,
    }


def absent_symbol_depletion_test(
    indices: Sequence[int],
    *,
    grid_hypotheses: Sequence[int] = (25, 26, 27, 28, 30),
) -> Dict[str, Any]:
    """
    Check active symbol count and depletion against reduced-alphabet grid hypotheses
    (e.g. 5x5=25 Playfair, 26 Latin, 27 Trifid/Fractionated Morse, 30=5x6).
    """
    seq = [int(x) % M for x in indices]
    n = len(seq)
    if n == 0:
        return {"length": 0, "active_symbols": 0, "absent_symbols": list(range(M)), "hypotheses": {}}

    counts = Counter(seq)
    active = sorted(counts.keys())
    absent = [r for r in range(M) if r not in counts]
    k_active = len(active)
    min_sym = min(active, key=lambda r: counts[r])
    min_cnt = counts[min_sym]

    # Exact probability that a single uniform symbol has <= min_cnt occurrences
    p_rare = 0.0
    p_1 = 1.0 / M
    q_1 = 1.0 - p_rare
    _ = q_1
    log_q = math.log(1.0 - p_1)
    log_p = math.log(p_1)
    for k in range(min_cnt + 1):
        p_rare += math.exp(math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1) + k * log_p + (n - k) * log_q)

    hyp_out: Dict[str, Dict[str, Any]] = {}
    for g in grid_hypotheses:
        if g < M:
            if k_active > g:
                hyp_out[f"grid_{g}"] = {
                    "capacity": g,
                    "compatible": False,
                    "verdict": "excluded_exceeds_grid_capacity",
                }
            else:
                hyp_out[f"grid_{g}"] = {
                    "capacity": g,
                    "compatible": True,
                    "verdict": "compatible_capacity",
                }
        else:
            hyp_out[f"grid_{g}"] = {
                "capacity": g,
                "compatible": True,
                "verdict": "compatible_superset_grid",
            }

    return {
        "length": n,
        "active_symbols": k_active,
        "absent_symbols": absent,
        "min_symbol": min_sym,
        "min_count": min_cnt,
        "min_symbol_tail_p": round(min(1.0, p_rare * M), 6),
        "hypotheses": hyp_out,
    }


@functools.lru_cache(maxsize=1)
def _build_futhorc_word_slot_tables() -> Tuple[List[float], List[float], List[float], List[float]]:
    """
    Build empirical Futhorc unigram, word-initial, word-internal, and word-final
    probabilities from solved LP plaintexts and master dictionary.
    """
    from ciphers.agrippa import INDEX_BY_RUNE, latin_to_rune
    from ciphers.lexicon import get_master_dictionary
    from ciphers.taxonomy import RUNIC_UNIGRAM_LOGP, SOLVED_LP_PLAINTEXTS

    uni_prob = [math.exp(x) for x in RUNIC_UNIGRAM_LOGP]
    s_u = sum(uni_prob)
    uni_prob = [x / s_u for x in uni_prob]

    init_cnt = [0.5] * M
    mid_cnt = [0.5] * M
    fin_cnt = [0.5] * M

    texts: List[str] = list(SOLVED_LP_PLAINTEXTS)
    try:
        texts.append(" ".join(get_master_dictionary()[:1500]))
    except Exception:
        pass

    for txt in texts:
        for word in txt.split():
            r_str = latin_to_rune(word)
            idx = [INDEX_BY_RUNE[ch] for ch in r_str if ch in INDEX_BY_RUNE]
            if not idx:
                continue
            init_cnt[idx[0]] += 1.0
            fin_cnt[idx[-1]] += 1.0
            for m_sym in idx[1:-1]:
                mid_cnt[m_sym] += 1.0

    def _norm(arr: List[float]) -> List[float]:
        tot = sum(arr)
        return [v / tot for v in arr]

    return uni_prob, _norm(init_cnt), _norm(mid_cnt), _norm(fin_cnt)


def quasigroup_doublet_slot_test(
    raw_text: str,
    *,
    seed: int = 3301,
) -> Dict[str, Any]:
    """
    Zero-search algebraic word-slot test for any right-identity quasigroup loop
    c_i = Q(c_{i-1}, p_i) where Q(x, e) = x.
    Under such a loop, every adjacent ciphertext doublet c_{i-1} == c_i forces p_i == e.
    Checks every candidate e in 0..28 against observed doublet word-slot positions.
    """
    from ciphers.agrippa import RUNE_TABLE
    from ciphers.oracle_eval import build_futhorc_2rune_english_set

    _ = seed
    flat, words = _to_indices_and_words(raw_text)
    if len(flat) < 4:
        return {
            "length": len(flat),
            "observed_doublets": 0,
            "doublet_rate": 0.0,
            "per_rune_compatibility": [],
            "any_zero_violation_rare_rune": False,
            "verdict": "insufficient_data",
        }

    slots: List[Tuple[int, int, bool]] = []  # (word_len, pos_in_word, crosses_boundary)
    prev_sym: Optional[int] = None
    for w in words:
        wl = len(w)
        for pos, sym in enumerate(w):
            if prev_sym is not None and sym == prev_sym:
                slots.append((wl, pos, pos == 0))
            prev_sym = sym

    n_doublets = len(slots)
    doublet_rate = n_doublets / max(1, len(flat) - 1)
    if n_doublets == 0:
        return {
            "length": len(flat),
            "observed_doublets": 0,
            "doublet_rate": 0.0,
            "singleton_doublets": 0,
            "per_rune_compatibility": [],
            "any_zero_violation_rare_rune": False,
            "verdict": "no_doublets_observed",
        }

    uni_p, init_p, mid_p, fin_p = _build_futhorc_word_slot_tables()
    valid_2rune = build_futhorc_2rune_english_set()
    valid_2_pos0 = frozenset(a for a, _ in valid_2rune)
    valid_2_pos1 = frozenset(b for _, b in valid_2rune)

    singleton_doublets = sum(1 for wl, _, _ in slots if wl == 1)
    per_rune: List[Dict[str, Any]] = []

    for e in range(M):
        hard_viol = 0
        slot_ll = 0.0
        for wl, pos, _ in slots:
            if wl == 1:
                if e not in _ALLOWED_SINGLETON_RUNES:
                    hard_viol += 1
                    slot_ll -= 12.0
                else:
                    slot_ll += math.log(max(1e-6, uni_p[e]))
            elif wl == 2:
                if pos == 0:
                    if e not in valid_2_pos0:
                        hard_viol += 1
                        slot_ll -= 6.0
                    else:
                        slot_ll += math.log(max(1e-6, init_p[e]))
                else:
                    if e not in valid_2_pos1:
                        hard_viol += 1
                        slot_ll -= 6.0
                    else:
                        slot_ll += math.log(max(1e-6, fin_p[e]))
            else:
                if pos == 0:
                    slot_ll += math.log(max(1e-6, init_p[e]))
                elif pos == wl - 1:
                    slot_ll += math.log(max(1e-6, fin_p[e]))
                else:
                    slot_ll += math.log(max(1e-6, mid_p[e]))

        expected_d = (len(flat) - 1) * uni_p[e]
        sd_d = math.sqrt(max(1e-9, (len(flat) - 1) * uni_p[e] * (1.0 - uni_p[e])))
        rate_z = (n_doublets - expected_d) / sd_d

        per_rune.append({
            "rune_index": e,
            "rune": RUNE_TABLE[e][0],
            "latin": RUNE_TABLE[e][1],
            "expected_rate": round(uni_p[e], 5),
            "rate_z": round(rate_z, 3),
            "hard_violations": hard_viol,
            "slot_log_likelihood": round(slot_ll, 3),
            "compatible": hard_viol == 0 and abs(rate_z) <= 3.5,
        })

    per_rune.sort(key=lambda r: (r["hard_violations"], abs(r["rate_z"]), -r["slot_log_likelihood"]))
    any_compat = any(r["compatible"] for r in per_rune)
    verdict = "compatible_rare_identity_candidate" if any_compat else "excluded_quasigroup_loop_slots"

    return {
        "length": len(flat),
        "observed_doublets": n_doublets,
        "doublet_rate": round(doublet_rate, 6),
        "singleton_doublets": singleton_doublets,
        "per_rune_compatibility": per_rune[:6],
        "any_zero_violation_rare_rune": any_compat,
        "verdict": verdict,
    }


def simulate_chaocipher29(
    plaintext: Sequence[int],
    left_alpha: Sequence[int],
    right_alpha: Sequence[int],
) -> List[int]:
    """Encrypt plaintext indices using 29-symbol Chaocipher (zenith=0, nadir=14)."""
    if len(left_alpha) != M or len(right_alpha) != M:
        raise ValueError("Chaocipher alphabets must have length 29")
    left = [int(x) % M for x in left_alpha]
    right = [int(x) % M for x in right_alpha]
    nadir = M // 2
    out: List[int] = []
    for p_raw in plaintext:
        p = int(p_raw) % M
        idx = right.index(p)
        out.append(left[idx])
        left = left[idx:] + left[:idx]
        ex_l = left.pop(1)
        left.insert(nadir, ex_l)
        right = right[idx:] + right[:idx]
        right = right[1:] + right[:1]
        ex_r = right.pop(2)
        right.insert(nadir, ex_r)
    return out


def decrypt_chaocipher29(
    ciphertext: Sequence[int],
    left_alpha: Sequence[int],
    right_alpha: Sequence[int],
) -> List[int]:
    """Exact inverse of simulate_chaocipher29."""
    if len(left_alpha) != M or len(right_alpha) != M:
        raise ValueError("Chaocipher alphabets must have length 29")
    left = [int(x) % M for x in left_alpha]
    right = [int(x) % M for x in right_alpha]
    nadir = M // 2
    out: List[int] = []
    for c_raw in ciphertext:
        c = int(c_raw) % M
        idx = left.index(c)
        out.append(right[idx])
        left = left[idx:] + left[:idx]
        ex_l = left.pop(1)
        left.insert(nadir, ex_l)
        right = right[idx:] + right[:idx]
        right = right[1:] + right[:1]
        ex_r = right.pop(2)
        right.insert(nadir, ex_r)
    return out


def simulate_isotopic_quasigroup(
    plaintext: Sequence[int],
    alpha: Sequence[int],
    beta: Sequence[int],
    sigma: Sequence[int],
    iv: int = 0,
) -> List[int]:
    """Encrypt via isotopic quasigroup c_i = sigma((alpha(c_{i-1}) + beta(p_i)) mod 29)."""
    if len(alpha) != M or len(beta) != M or len(sigma) != M:
        raise ValueError("Isotopy permutations must have length 29")
    prev = int(iv) % M
    out: List[int] = []
    for p_raw in plaintext:
        p = int(p_raw) % M
        c_val = int(sigma[(int(alpha[prev]) + int(beta[p])) % M]) % M
        out.append(c_val)
        prev = c_val
    return out


def decrypt_isotopic_quasigroup(
    ciphertext: Sequence[int],
    alpha: Sequence[int],
    beta: Sequence[int],
    sigma: Sequence[int],
    iv: int = 0,
) -> List[int]:
    """Exact inverse of simulate_isotopic_quasigroup."""
    if len(alpha) != M or len(beta) != M or len(sigma) != M:
        raise ValueError("Isotopy permutations must have length 29")
    inv_sigma = [0] * M
    inv_beta = [0] * M
    for i in range(M):
        inv_sigma[int(sigma[i]) % M] = i
        inv_beta[int(beta[i]) % M] = i
    prev = int(iv) % M
    out: List[int] = []
    for c_raw in ciphertext:
        c_val = int(c_raw) % M
        p_val = inv_beta[(inv_sigma[c_val] - int(alpha[prev])) % M]
        out.append(p_val)
        prev = c_val
    return out


def compare_dynamic_fingerprints(
    target_indices: Sequence[int],
    *,
    n_trials: int = 16,
    seed: int = 3301,
) -> Dict[str, Any]:
    """
    Compare 4D statistical fingerprint of target_indices against forward-simulated
    dynamic families (quasigroup_loop, chaocipher29, gromark_z29, quagmire3, markov_copy_t).
    """
    from ciphers.fingerprint import compare_fingerprints, fingerprint, simulate
    from ciphers.oracle_eval import _to_indices
    from ciphers.taxonomy import SOLVED_LP_PLAINTEXTS

    seq = [int(x) % M for x in target_indices]
    if len(seq) < 12:
        return {"length": len(seq), "families": {}}

    target_fp = fingerprint(seq, n=M)
    pool: List[int] = []
    for t in SOLVED_LP_PLAINTEXTS:
        pool.extend(_to_indices(t))
    while len(pool) < len(seq):
        pool.extend(pool)
    pt = pool[: len(seq)]

    rng = random.Random(seed)
    families = ("quasigroup_loop", "chaocipher29", "gromark_z29", "quagmire3", "markov_copy_t")
    summary: Dict[str, Dict[str, Any]] = {}
    for fam in families:
        dists: List[float] = []
        drates: List[float] = []
        iocs: List[float] = []
        for _ in range(max(4, n_trials)):
            sim = simulate(fam, pt, rng=rng, n=M)
            sfp = fingerprint(sim, n=M)
            comp = compare_fingerprints(target_fp, sfp)
            dists.append(float(comp))
            drates.append(float(sfp["doublet_rate"]))
            iocs.append(float(sfp["ioc_n"]))
        summary[fam] = {
            "mean_distance": round(sum(dists) / len(dists), 4),
            "mean_doublet_rate": round(sum(drates) / len(drates), 6),
            "mean_ioc_n": round(sum(iocs) / len(iocs), 4),
        }

    return {
        "length": len(seq),
        "target_doublet_rate": round(float(target_fp["doublet_rate"]), 6),
        "target_ioc_n": round(float(target_fp["ioc_n"]), 4),
        "families": summary,
    }


def run_free_falsification_suite(
    raw_text: Union[str, Sequence[int]],
    *,
    seed: int = 3301,
) -> Dict[str, Any]:
    """Run all A8+ free structural falsifiers and return a unified summary dict."""
    flat, _ = _to_indices_and_words(raw_text)
    playfair = playfair_parity_test(raw_text, seed=seed)
    absent = absent_symbol_depletion_test(flat)
    quasigroup = (
        quasigroup_doublet_slot_test(raw_text, seed=seed)
        if isinstance(raw_text, str)
        else {"verdict": "skipped_no_word_boundaries", "observed_doublets": 0}
    )
    dyn_fp = compare_dynamic_fingerprints(flat, n_trials=12, seed=seed)
    return {
        "length": len(flat),
        "playfair_parity": playfair,
        "absent_symbols": absent,
        "quasigroup_slots": quasigroup,
        "dynamic_fingerprints": dyn_fp,
    }


__all__ = [
    "playfair_parity_test",
    "absent_symbol_depletion_test",
    "quasigroup_doublet_slot_test",
    "simulate_chaocipher29",
    "decrypt_chaocipher29",
    "simulate_isotopic_quasigroup",
    "decrypt_isotopic_quasigroup",
    "compare_dynamic_fingerprints",
    "run_free_falsification_suite",
]
