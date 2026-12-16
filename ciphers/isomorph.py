"""
Pattern-Isomorph Scanner & Skip/Mismatch-Tolerant Fuzzy Crib Dragging (A6).

Detects repeated internal repetition skeletons (e.g. ABCA -> (0,1,2,0)) independent
of unigram frequencies, calibrated against anti-doublet Markov nulls.
Extends crib dragging to survive anti-repeat pointer skips and Fehu skips.

Pure ciphers/ module (zero imports from agents/ or workstation/, numpy optional).
"""

from __future__ import annotations

from collections import Counter
from itertools import combinations
import math
import random
from typing import Any, Dict, List, Optional, Sequence, Tuple

M = 29


def canonical_pattern(seq: Sequence[int]) -> Tuple[int, ...]:
    """Map sequence elements to first-occurrence canonical integer pattern."""
    seen: Dict[int, int] = {}
    out: List[int] = []
    nxt = 0
    for x in seq:
        v = int(x)
        code = seen.get(v)
        if code is None:
            code = nxt
            seen[v] = code
            nxt += 1
        out.append(code)
    return tuple(out)


def _excess_isomorph_pairs(seq: Sequence[int], length: int) -> int:
    n = len(seq)
    if n < length or length < 3:
        return 0
    counts: Counter[Tuple[int, ...]] = Counter()
    for i in range(n - length + 1):
        win = seq[i : i + length]
        if len(set(win)) < length:
            counts[canonical_pattern(win)] += 1
    return sum((c * (c - 1)) // 2 for c in counts.values() if c >= 2)


def isomorph_scan(
    indices: Sequence[int],
    *,
    min_len: int = 4,
    max_len: int = 10,
    word_token_spans: Optional[Sequence[Tuple[int, int]]] = None,
    n_perm: int = 120,
    seed: int = 3301,
) -> Dict[str, Any]:
    """
    Scan for excess repeated non-trivial pattern isomorphs across lengths min_len..max_len,
    calibrated against anti-doublet markov_copy_t nulls with Sidak multiplicity correction.
    """
    from ciphers.fingerprint import doublet_rate, simulate
    from ciphers.lexicon import get_master_dictionary, word_to_rune_indices
    from ciphers.taxonomy import _sidak_or_bonferroni_padj

    seq = [int(x) % M for x in indices]
    n = len(seq)
    if n < max(6, min_len):
        return {
            "length": n,
            "by_length": {},
            "max_z_score": 0.0,
            "min_p_adj": 1.0,
            "is_significant": False,
            "word_isomorph_matches": [],
        }

    eff_max = min(max_len, max(min_len, n // 4))
    obs_dr = doublet_rate(seq)
    rng = random.Random(seed)
    null_seqs = [
        simulate("markov_copy_t", seq, rng=rng, n=M, doublet_prob=obs_dr)
        for _ in range(max(12, n_perm))
    ]

    n_tests = max(1, eff_max - min_len + 1)
    by_len: Dict[int, Dict[str, Any]] = {}
    max_z = -1e9
    min_padj = 1.0

    for L in range(min_len, eff_max + 1):
        obs = _excess_isomorph_pairs(seq, L)
        null_vals = [_excess_isomorph_pairs(ns, L) for ns in null_seqs]
        mu = sum(null_vals) / len(null_vals)
        var = sum((v - mu) ** 2 for v in null_vals) / max(1, len(null_vals) - 1)
        sd = math.sqrt(var) if var > 1e-9 else 0.5
        z_sc = (obs - mu) / max(0.5, sd)
        ge = sum(1 for v in null_vals if v >= obs)
        p_raw = (ge + 1) / (len(null_vals) + 1)
        p_adj = float(_sidak_or_bonferroni_padj(p_raw, n_tests))
        by_len[L] = {
            "observed_pairs": obs,
            "null_mean": round(mu, 4),
            "null_std": round(sd, 4),
            "z_score": round(z_sc, 4),
            "p_value": round(p_raw, 6),
            "p_adj": round(p_adj, 6),
        }
        if z_sc > max_z:
            max_z = z_sc
        if p_adj < min_padj:
            min_padj = p_adj

    word_matches: List[Dict[str, Any]] = []
    if word_token_spans:
        pat_dict: Dict[Tuple[int, ...], List[str]] = {}
        for w in get_master_dictionary():
            w_idx = word_to_rune_indices(w)
            if len(w_idx) >= 7 and len(set(w_idx)) < len(w_idx):
                pat_dict.setdefault(canonical_pattern(w_idx), []).append(w)
        for pos, wlen in word_token_spans:
            if wlen >= 7 and pos + wlen <= n:
                tok = seq[pos : pos + wlen]
                if len(set(tok)) < wlen:
                    cands = pat_dict.get(canonical_pattern(tok))
                    if cands:
                        word_matches.append({
                            "position": pos,
                            "length": wlen,
                            "pattern": list(canonical_pattern(tok)),
                            "lexicon_matches": cands[:5],
                        })

    return {
        "length": n,
        "doublet_rate": round(obs_dr, 6),
        "by_length": by_len,
        "max_z_score": round(max_z if max_z > -1e8 else 0.0, 4),
        "min_p_adj": round(min_padj, 6),
        "is_significant": bool(min_padj < 0.05 and max_z >= 3.0),
        "word_isomorph_matches": word_matches[:20],
    }


def _min_hamming_lexicon_match(
    implied_k: Sequence[int],
    max_mismatches: int,
    canon_words_idx: Sequence[Tuple[str, List[int]]],
) -> Optional[str]:
    k_len = len(implied_k)
    for w_str, w_idx in canon_words_idx:
        if len(w_idx) == k_len:
            mm = sum(1 for a, b in zip(implied_k, w_idx) if a != b)
            if mm <= max_mismatches:
                return w_str
    return None


def drag_crib_fuzzy(
    ciphertext_indices: Sequence[int],
    crib_text_or_runes: str,
    *,
    modes: Sequence[str] = ("sub",),
    max_skips: int = 2,
    max_mismatches: int = 0,
    word_token_spans: Optional[Sequence[Tuple[int, int]]] = None,
    aligned_only: bool = True,
    max_hits: int = 100,
) -> List[Dict[str, Any]]:
    """
    Skip-tolerant and mismatch-tolerant crib dragging over Z_29.
    Allows up to `max_skips` monotonic skipped positions inside the ciphertext window
    (modeling anti-repeat rejection sampling or cleartext Fehu pauses).
    """
    from ciphers.taxonomy import (
        CANONICAL_RUNE_WORDS,
        HASH_BANK,
        LEXICON_INDEX,
        berlekamp_massey_gf29,
        clean_runes_to_indices,
        detect_finite_differences,
        indices_to_runes,
    )

    c_seq = [int(x) % M for x in ciphertext_indices]
    crib_indices = clean_runes_to_indices(crib_text_or_runes)
    c_len = len(crib_indices)
    n = len(c_seq)
    if c_len < 3 or n < c_len or max_skips < 0:
        return []

    eff_skips = min(int(max_skips), 4)
    is_phrase = any(ch.isspace() or ch in "•⁘⁚⁖⁜᛫᛬᛭·" for ch in str(crib_text_or_runes))

    candidate_spans: List[Tuple[int, int]] = []  # (start_pos, n_skips)
    if aligned_only and word_token_spans and not is_phrase:
        for pos, tok_len in word_token_spans:
            diff = tok_len - c_len
            if 0 <= diff <= eff_skips and pos + tok_len <= n:
                candidate_spans.append((pos, diff))
    else:
        for s_cnt in range(eff_skips + 1):
            win_len = c_len + s_cnt
            if win_len > n:
                break
            for pos in range(n - win_len + 1):
                candidate_spans.append((pos, s_cnt))

    canon_words_idx: List[Tuple[str, List[int]]] = []
    if max_mismatches > 0:
        for cw in CANONICAL_RUNE_WORDS:
            canon_words_idx.append((cw, clean_runes_to_indices(cw)))

    hits: List[Dict[str, Any]] = []
    sub_enabled = "sub" in modes
    alignments_tested = 0

    for pos, s_cnt in candidate_spans:
        win_len = c_len + s_cnt
        window = c_seq[pos : pos + win_len]
        # Skip positions within [1, win_len - 1] (position 0 cannot be a skip)
        skip_choices = [()] if s_cnt == 0 else list(combinations(range(1, win_len), s_cnt))
        for skip_rel in skip_choices:
            alignments_tested += 1
            skip_set = set(skip_rel)
            aligned_c = [window[idx] for idx in range(win_len) if idx not in skip_set]
            if len(aligned_c) != c_len:
                continue

            for mode in modes:
                if mode == "beaufort":
                    implied_k = [(aligned_c[i] + crib_indices[i]) % M for i in range(c_len)]
                elif mode == "add":
                    implied_k = [(crib_indices[i] - aligned_c[i]) % M for i in range(c_len)]
                else:
                    implied_k = [(aligned_c[i] - crib_indices[i]) % M for i in range(c_len)]

                if mode == "add" and sub_enabled:
                    lc = c_len
                    is_linear = False
                    poly_order = None
                else:
                    lc, _ = berlekamp_massey_gf29(implied_k)
                    is_linear = lc <= (c_len // 2)
                    poly_order = detect_finite_differences(implied_k)

                bank_match = HASH_BANK.query_fragment(implied_k)
                implied_runes = indices_to_runes(implied_k)
                if LEXICON_INDEX is not None:
                    is_word = LEXICON_INDEX.is_word(implied_runes) or LEXICON_INDEX.is_prefix(implied_runes)
                else:
                    is_word = any(
                        (w == implied_runes or w.startswith(implied_runes) or implied_runes.startswith(w))
                        for w in CANONICAL_RUNE_WORDS
                    )

                mm_used = 0
                if not is_word and max_mismatches > 0:
                    mm_word = _min_hamming_lexicon_match(implied_k, max_mismatches, canon_words_idx)
                    if mm_word is not None:
                        is_word = True
                        mm_used = max_mismatches

                if is_linear or (poly_order is not None) or bank_match or is_word:
                    hits.append({
                        "position": pos,
                        "crib": crib_text_or_runes,
                        "cipher_mode": mode,
                        "implied_key_indices": implied_k,
                        "implied_key_runes": implied_runes,
                        "linear_complexity": lc,
                        "algebraic_order": poly_order,
                        "bank_match": bank_match,
                        "is_lexicon_word": is_word,
                        "skips_used": s_cnt,
                        "skip_positions": [pos + r for r in skip_rel],
                        "mismatches": mm_used,
                        "n_alignments_tested": alignments_tested,
                    })
                    if len(hits) >= max_hits:
                        break
            if len(hits) >= max_hits:
                break
        if len(hits) >= max_hits:
            break

    hits.sort(key=lambda h: (h["skips_used"], h["mismatches"], h["linear_complexity"], h["position"]))
    return hits


__all__ = [
    "canonical_pattern",
    "isomorph_scan",
    "drag_crib_fuzzy",
]
